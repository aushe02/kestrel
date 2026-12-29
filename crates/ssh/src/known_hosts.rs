//! OpenSSH `known_hosts` verification with a Kestrel-managed trust file.
//!
//! The user's `~/.ssh/known_hosts` is only ever read; newly trusted host keys are written to the
//! Kestrel-managed file supplied at construction time.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use kestrel_core::{CoreError, CoreResult, SshHostKey, SshHostKeyStore, SshStage};
use russh::keys::ssh_key::known_hosts::{Entry, HostPatterns, Marker};
use russh::keys::ssh_key::{Algorithm, HashAlg, PublicKey};

use ring::hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Host-key verifier backed by the user's `known_hosts` plus a Kestrel-managed file.
pub struct KnownHostsStore {
    user_path: Option<PathBuf>,
    managed_path: PathBuf,
    fail_closed: bool,
    write_lock: Mutex<()>,
}

impl KnownHostsStore {
    /// Creates a store that reads the current user's `~/.ssh/known_hosts` (when resolvable) and
    /// writes trusted keys to `managed_path`.
    pub fn new(managed_path: impl Into<PathBuf>) -> Self {
        Self {
            user_path: default_user_known_hosts_path(),
            managed_path: managed_path.into(),
            fail_closed: false,
            write_lock: Mutex::new(()),
        }
    }

    /// Creates a store with explicit paths. Passing `None` for `user_path` disables reading the
    /// user's `~/.ssh/known_hosts` (useful for tests and deterministic environments).
    pub fn with_paths(user_path: Option<PathBuf>, managed_path: impl Into<PathBuf>) -> Self {
        Self {
            user_path,
            managed_path: managed_path.into(),
            fail_closed: false,
            write_lock: Mutex::new(()),
        }
    }

    /// Creates a store that rejects every host-key lookup and trust operation.
    ///
    /// Used when no private configuration directory is available so host keys are never read
    /// from or written to a shared location.
    pub fn fail_closed() -> Self {
        Self {
            user_path: None,
            managed_path: PathBuf::new(),
            fail_closed: true,
            write_lock: Mutex::new(()),
        }
    }

    /// Creates a store that only uses the Kestrel-managed file.
    pub fn without_user_known_hosts(managed_path: impl Into<PathBuf>) -> Self {
        Self::with_paths(None, managed_path)
    }

    /// Default Kestrel-managed known_hosts file inside the platform configuration directory.
    pub fn default_managed_path() -> CoreResult<PathBuf> {
        let project_dirs = directories::ProjectDirs::from("dev", "kestrel", "kestrel")
            .ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(project_dirs.config_dir().join("known_hosts"))
    }

    /// Path of the Kestrel-managed known_hosts file.
    pub fn managed_path(&self) -> &Path {
        &self.managed_path
    }

    /// Path of the read-only user known_hosts file, when one is configured.
    pub fn user_path(&self) -> Option<&Path> {
        self.user_path.as_deref()
    }

    /// Verifies `presented` against all matching entries in both files.
    ///
    /// Decision order:
    /// 1. a matching `@revoked` entry for this key refuses the connection,
    /// 2. an exact key match in either file accepts,
    /// 3. an unmarked host entry has a different key (including a different algorithm) refuses
    ///    with the file and line of the conflicting entry,
    /// 4. no entry yields [`CoreError::SshHostKeyUnknown`] carrying the presented key details.
    pub fn verify(&self, host: &str, port: u16, presented: &PublicKey) -> CoreResult<()> {
        let normalized_host = normalize_host(host);
        let entries = self.load_entries()?;
        let matching: Vec<&KnownHostsRecord> = entries
            .iter()
            .filter(|record| {
                record.entry.marker() != Some(&Marker::CertAuthority)
                    && entry_matches(&record.entry, &normalized_host, port)
            })
            .collect();

        if let Some(record) = matching.iter().find(|record| {
            record.entry.marker() == Some(&Marker::Revoked)
                && record.entry.public_key().key_data() == presented.key_data()
        }) {
            return Err(CoreError::SshHostKeyChanged {
                file: record.file.clone(),
                line: record.line,
            });
        }

        if matching.iter().any(|record| {
            record.entry.marker().is_none()
                && record.entry.public_key().key_data() == presented.key_data()
        }) {
            return Ok(());
        }

        if let Some(record) = matching.iter().find(|record| {
            record.entry.marker().is_none()
                && record.entry.public_key().key_data() != presented.key_data()
        }) {
            return Err(CoreError::SshHostKeyChanged {
                file: record.file.clone(),
                line: record.line,
            });
        }

        Err(CoreError::SshHostKeyUnknown(Box::new(describe_host_key(
            host, port, presented,
        ))))
    }

    /// Algorithms already recorded for `host`/`port`, most useful first for host-key negotiation.
    ///
    /// Revoked and CA entries are skipped. The caller can prepend these to
    /// [`russh::Preferred::key`] so a server with multiple host keys presents the already-known
    /// key type.
    pub fn known_algorithms(&self, host: &str, port: u16) -> CoreResult<Vec<Algorithm>> {
        let normalized_host = normalize_host(host);
        let entries = self.load_entries()?;
        let mut algorithms = Vec::new();
        for record in entries {
            if matches!(
                record.entry.marker(),
                Some(Marker::CertAuthority | Marker::Revoked)
            ) {
                continue;
            }
            if !entry_matches(&record.entry, &normalized_host, port) {
                continue;
            }
            let algorithm = record.entry.public_key().algorithm();
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        Ok(algorithms)
    }

    /// Records `host_key` in the Kestrel-managed known_hosts file.
    pub fn trust(&self, host_key: &SshHostKey) -> CoreResult<()> {
        if self.fail_closed {
            return Err(CoreError::ConfigDirUnavailable);
        }
        let parsed =
            PublicKey::from_openssh(host_key.public_key_openssh.trim()).map_err(|err| {
                CoreError::Ssh {
                    stage: SshStage::Handshake,
                    message: format!("invalid SSH host key: {err}"),
                }
            })?;
        // Drop any comment so the stored line stays canonical.
        let public_key = PublicKey::new(parsed.key_data().clone(), "");
        let host = normalize_host(&host_key.host);
        let host_field = host_field(&host, host_key.port);
        let openssh = public_key.to_openssh().map_err(|err| CoreError::Ssh {
            stage: SshStage::Handshake,
            message: format!("failed to encode SSH host key: {err}"),
        })?;
        let new_line = format!("{host_field} {openssh}");

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let existing = match std::fs::read_to_string(&self.managed_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(CoreError::Io(err)),
        };
        if existing.lines().any(|line| line.trim() == new_line) {
            return Ok(());
        }

        if let Some(parent) = self.managed_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut content = existing;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&new_line);
        content.push('\n');
        write_atomic(&self.managed_path, content.as_bytes())
    }

    fn load_entries(&self) -> CoreResult<Vec<KnownHostsRecord>> {
        if self.fail_closed {
            return Err(CoreError::ConfigDirUnavailable);
        }
        let mut entries = Vec::new();
        if let Some(path) = &self.user_path {
            read_known_hosts_file(path, &mut entries)?;
        }
        read_known_hosts_file(&self.managed_path, &mut entries)?;
        Ok(entries)
    }
}

impl SshHostKeyStore for KnownHostsStore {
    fn trust(&self, key: &SshHostKey) -> CoreResult<()> {
        KnownHostsStore::trust(self, key)
    }
}

/// Builds the public description of a presented host key, used for user verification prompts.
pub fn describe_host_key(host: &str, port: u16, key: &PublicKey) -> SshHostKey {
    SshHostKey {
        host: host.trim().to_string(),
        port,
        algorithm: key.algorithm().as_str().to_string(),
        fingerprint_sha256: key.fingerprint(HashAlg::Sha256).to_string(),
        public_key_openssh: key
            .to_openssh()
            .unwrap_or_else(|_| key.algorithm().as_str().to_string()),
    }
}

struct KnownHostsRecord {
    file: String,
    line: usize,
    entry: Entry,
}

fn read_known_hosts_file(path: &Path, out: &mut Vec<KnownHostsRecord>) -> CoreResult<()> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(CoreError::Ssh {
                stage: SshStage::Handshake,
                message: format!("failed to read known_hosts file {}: {err}", path.display()),
            });
        }
    };
    let file_name = path.display().to_string();
    for (index, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match trimmed.parse::<Entry>() {
            Ok(entry) => out.push(KnownHostsRecord {
                file: file_name.clone(),
                line: index + 1,
                entry,
            }),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    line = index + 1,
                    error = %err,
                    "skipping malformed known_hosts line"
                );
            }
        }
    }
    Ok(())
}

fn default_user_known_hosts_path() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().join(".ssh").join("known_hosts"))
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

fn host_field(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

fn entry_matches(entry: &Entry, normalized_host: &str, port: u16) -> bool {
    match entry.host_patterns() {
        HostPatterns::HashedName { salt, hash } => {
            let canonical = host_field(normalized_host, port);
            let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
            hmac::verify(&key, canonical.as_bytes(), hash).is_ok()
        }
        HostPatterns::Patterns(patterns) => {
            let mut matched = false;
            for pattern in patterns {
                let (negated, raw) = match pattern.strip_prefix('!') {
                    Some(rest) => (true, rest),
                    None => (false, pattern.as_str()),
                };
                let pattern = raw.to_ascii_lowercase();
                let is_match = pattern_matches(&pattern, normalized_host, port);
                if is_match {
                    if negated {
                        return false;
                    }
                    matched = true;
                }
            }
            matched
        }
    }
}

fn pattern_matches(pattern: &str, normalized_host: &str, port: u16) -> bool {
    wildcard_match(pattern, &host_field(normalized_host, port))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            star_match = ti;
            pi += 1;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            star_match += 1;
            ti = star_match;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("known_hosts");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));

    let write_result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp_path)?;
        #[cfg(unix)]
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)
    })();

    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::{EcdsaCurve, PrivateKey};

    fn test_key() -> PrivateKey {
        let mut rng = russh::keys::key::safe_rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
    }

    fn test_ecdsa_key() -> PrivateKey {
        let mut rng = russh::keys::key::safe_rng();
        PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap()
    }

    fn write_entries(path: &Path, lines: &[String]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    fn plain_line(host_field: &str, key: &PublicKey) -> String {
        format!("{host_field} {}", key.to_openssh().unwrap())
    }

    #[test]
    fn exact_match_from_managed_file() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        write_entries(&managed, &[plain_line("db.example.test", &public)]);
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(store.verify("db.example.test", 22, &public).is_ok());
        assert!(store.verify("DB.EXAMPLE.TEST", 22, &public).is_ok());
    }

    #[test]
    fn fail_closed_store_rejects_lookup_and_trust() {
        let store = KnownHostsStore::fail_closed();
        let key = test_key();
        let public = key.public_key();
        let host_key = describe_host_key("db.example.test", 22, public);

        assert!(matches!(
            store.verify("db.example.test", 22, public),
            Err(CoreError::ConfigDirUnavailable)
        ));
        assert!(matches!(
            store.trust(&host_key),
            Err(CoreError::ConfigDirUnavailable)
        ));
        assert!(matches!(
            store.known_algorithms("db.example.test", 22),
            Err(CoreError::ConfigDirUnavailable)
        ));
    }

    #[test]
    fn exact_match_ignores_key_comment_in_known_hosts_and_case() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        write_entries(
            &managed,
            &[format!(
                "db.example.test {} user@example.test",
                public.to_openssh().unwrap()
            )],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(store.verify("db.example.test", 22, &public).is_ok());
    }

    #[test]
    fn hashed_host_entry_matches() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        let host = "hashed.example.test";
        let salt = b"01234567890123456789";
        let hmac_key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
        let tag = hmac::sign(&hmac_key, host.as_bytes());
        let hash: [u8; 20] = tag.as_ref().try_into().unwrap();
        let patterns = HostPatterns::HashedName {
            salt: salt.to_vec(),
            hash,
        };
        write_entries(
            &managed,
            &[format!(
                "{} {}",
                patterns.to_string(),
                public.to_openssh().unwrap()
            )],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(store.verify(host, 22, &public).is_ok());
        assert!(matches!(
            store.verify(host, 2222, &public),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
    }

    #[test]
    fn nonstandard_port_uses_bracketed_host_field() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        write_entries(&managed, &[plain_line("[db.example.test]:2222", &public)]);
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(store.verify("db.example.test", 2222, &public).is_ok());
        assert!(matches!(
            store.verify("db.example.test", 22, &public),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
        assert!(matches!(
            store.verify("db.example.test", 2223, &public),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
    }

    #[test]
    fn revoked_entry_is_refused_even_if_another_file_trusts_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        write_entries(
            &user,
            &[format!(
                "@revoked db.example.test {}",
                public.to_openssh().unwrap()
            )],
        );
        write_entries(&managed, &[plain_line("db.example.test", &public)]);
        let store = KnownHostsStore::with_paths(Some(user), &managed);
        let error = store.verify("db.example.test", 22, &public).unwrap_err();
        match error {
            CoreError::SshHostKeyChanged { file, line } => {
                assert!(file.ends_with("user_known_hosts"), "{file}");
                assert_eq!(line, 1);
            }
            other => panic!("expected changed/revoked host key error, got {other:?}"),
        }
    }

    #[test]
    fn changed_key_is_refused_with_file_and_line() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let trusted = test_key();
        let presented = test_key();
        write_entries(
            &managed,
            &[
                "# a comment".to_string(),
                plain_line("db.example.test", trusted.public_key()),
            ],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        let error = store
            .verify("db.example.test", 22, presented.public_key())
            .unwrap_err();
        match error {
            CoreError::SshHostKeyChanged { file, line } => {
                assert_eq!(file, managed.display().to_string());
                assert_eq!(line, 2);
            }
            other => panic!("expected changed host key error, got {other:?}"),
        }
    }

    #[test]
    fn different_key_type_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let ed25519 = test_key();
        let ecdsa = test_ecdsa_key();
        write_entries(
            &managed,
            &[plain_line("db.example.test", ed25519.public_key())],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(matches!(
            store.verify("db.example.test", 22, ecdsa.public_key()),
            Err(CoreError::SshHostKeyChanged { .. })
        ));
    }

    #[test]
    fn unknown_host_returns_unknown_error_with_key_details() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        let error = store.verify("new.example.test", 2222, &public).unwrap_err();
        match error {
            CoreError::SshHostKeyUnknown(details) => {
                assert_eq!(details.host, "new.example.test");
                assert_eq!(details.port, 2222);
                assert_eq!(details.algorithm, "ssh-ed25519");
                assert!(details.fingerprint_sha256.starts_with("SHA256:"));
                assert_eq!(details.public_key_openssh, public.to_openssh().unwrap());
            }
            other => panic!("expected unknown host key error, got {other:?}"),
        }
    }

    #[test]
    fn trust_writes_atomic_0600_file_and_subsequent_verification_passes() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("kestrel").join("known_hosts");
        let user = dir.path().join("user_known_hosts");
        let original_user = "# user file must never be modified\n";
        std::fs::write(&user, original_user).unwrap();
        let key = test_key();
        let public = key.public_key().clone();
        let store = KnownHostsStore::with_paths(Some(user.clone()), &managed);

        assert!(matches!(
            store.verify("DB.Example.Test", 2222, &public),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
        let host_key = describe_host_key("DB.Example.Test", 2222, &public);
        SshHostKeyStore::trust(&store, &host_key).unwrap();

        let raw = std::fs::read_to_string(&managed).unwrap();
        assert!(raw.contains("[db.example.test]:2222 "), "{raw}");
        assert_eq!(std::fs::read_to_string(&user).unwrap(), original_user);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&managed).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let files: Vec<String> = std::fs::read_dir(managed.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files, vec!["known_hosts".to_string()]);

        assert!(store.verify("db.example.test", 2222, &public).is_ok());
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        let public = key.public_key().clone();
        write_entries(
            &managed,
            &[
                "# comment".to_string(),
                "this is not a valid known_hosts line".to_string(),
                "   ".to_string(),
                plain_line("db.example.test", &public),
            ],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(store.verify("db.example.test", 22, &public).is_ok());
    }

    #[test]
    fn missing_files_are_ok_but_unreadable_files_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("missing");
        let key = test_key();
        let public = key.public_key().clone();
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        assert!(matches!(
            store.verify("db.example.test", 22, &public),
            Err(CoreError::SshHostKeyUnknown(_))
        ));

        let unreadable = dir.path().join("a-directory");
        std::fs::create_dir_all(&unreadable).unwrap();
        let store = KnownHostsStore::with_paths(Some(unreadable), &managed);
        let error = store.verify("db.example.test", 22, &public).unwrap_err();
        assert!(matches!(
            error,
            CoreError::Ssh {
                stage: SshStage::Handshake,
                ..
            }
        ));
    }

    #[test]
    fn revoked_wildcard_applies_on_custom_ports() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let old_key = test_key();
        let public = old_key.public_key().clone();
        write_entries(
            &managed,
            &[format!("@revoked * {}", public.to_openssh().unwrap())],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);

        assert!(matches!(
            store.verify("db.example.test", 2222, &public),
            Err(CoreError::SshHostKeyChanged { .. })
        ));
        assert!(matches!(
            store.verify("db.example.test", 22, &public),
            Err(CoreError::SshHostKeyChanged { .. })
        ));
    }

    #[test]
    fn revoked_entry_for_a_different_key_leaves_unknown_hosts_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let old_key = test_key();
        let presented = test_key();
        write_entries(
            &managed,
            &[format!(
                "@revoked * {}",
                old_key.public_key().to_openssh().unwrap()
            )],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);

        assert!(matches!(
            store.verify("unknown.example.test", 22, presented.public_key()),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
        assert!(matches!(
            store.verify("unknown.example.test", 2222, presented.public_key()),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
    }

    #[test]
    fn wildcard_patterns_match_hosts_and_custom_port_fields() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let wildcard_key = test_key();
        let port_key = test_key();
        write_entries(
            &managed,
            &[
                plain_line("*.example.com", wildcard_key.public_key()),
                plain_line("[db.example.test]:*", port_key.public_key()),
            ],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);

        assert!(
            store
                .verify("db.example.com", 22, wildcard_key.public_key())
                .is_ok()
        );
        assert!(matches!(
            store.verify("db.example.com", 2222, wildcard_key.public_key()),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
        assert!(
            store
                .verify("db.example.test", 2222, port_key.public_key())
                .is_ok()
        );
        assert!(
            store
                .verify("db.example.test", 2200, port_key.public_key())
                .is_ok()
        );
        assert!(matches!(
            store.verify("db.example.test", 22, port_key.public_key()),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
    }

    #[test]
    fn negated_pattern_applies_to_custom_ports() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let key = test_key();
        write_entries(
            &managed,
            &[plain_line("![db.example.test]:2222,*", key.public_key())],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);

        assert!(matches!(
            store.verify("db.example.test", 2222, key.public_key()),
            Err(CoreError::SshHostKeyUnknown(_))
        ));
        assert!(
            store
                .verify("other.example.test", 2222, key.public_key())
                .is_ok()
        );
        assert!(
            store
                .verify("db.example.test", 2223, key.public_key())
                .is_ok()
        );
    }

    #[test]
    fn known_algorithms_lists_matching_entries_without_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("known_hosts");
        let ed25519 = test_key();
        let revoked = test_key();
        let ecdsa = test_ecdsa_key();
        write_entries(
            &managed,
            &[
                plain_line("db.example.test", ed25519.public_key()),
                plain_line("[db.example.test]:2222", ecdsa.public_key()),
                format!(
                    "@revoked db.example.test {}",
                    revoked.public_key().to_openssh().unwrap()
                ),
            ],
        );
        let store = KnownHostsStore::without_user_known_hosts(&managed);
        let algorithms = store.known_algorithms("DB.example.test", 22).unwrap();
        assert_eq!(algorithms, vec![Algorithm::Ed25519]);
        let algorithms = store.known_algorithms("db.example.test", 2222).unwrap();
        assert_eq!(
            algorithms,
            vec![Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }]
        );
    }
}
