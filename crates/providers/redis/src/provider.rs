//! Live Redis connection, key/value browsing and thin resource browsing.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use kestrel_core::{
    CellValue, ConnectionProvider, CoreError, CoreResult, KeyScanPage, KeyValueProvider,
    KvDatabase, KvTtl, KvValue, ResourceDetail, ResourceKind, ResourceProvider, ResourceRef,
    ResourceSummary, ServiceKind, StatusLevel, ensure_writable,
};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{Client, FromRedisValue};
use serde_json::Value;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::{DEFAULT_DATABASES, RedisEndpoint};
use crate::value::{
    COLLECTION_PAGE, DEFAULT_MAX_BYTES, RANGE_LAST, RANGE_PAGE, STREAM_PAGE, array_json,
    collection_length_command, count_to_u64, key_text, member_text, normalize_cursor,
    normalize_info_section, object_json, parse_cursor, parse_keyspace, pretty_json, string_value,
    ttl_seconds,
};

/// Deadline for establishing a Redis connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for a single Redis command/response exchange.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Reconnection attempts performed by a [`ConnectionManager`] after a dropped connection.
const CONNECTION_RETRIES: usize = 2;

/// Label of the single [`ResourceKind`] exposed by the thin resource browser.
const DATABASE_LABEL: &str = "Database";

static ROOT_KINDS: LazyLock<Vec<ResourceKind>> =
    LazyLock::new(|| vec![ResourceKind::Other(DATABASE_LABEL.to_string())]);

/// Connection managers keyed by logical database index.
///
/// A `ConnectionManager` multiplexes commands over one physical connection, so switching
/// databases with `SELECT` would leak the selection into concurrent callers. Each logical database
/// therefore gets its own manager, while handles returned by
/// [`KeyValueProvider::for_database`] share this map.
struct ConnectionPool {
    endpoint: Arc<RedisEndpoint>,
    managers: Arc<Mutex<HashMap<u32, ConnectionManager>>>,
}

impl ConnectionPool {
    fn new(endpoint: RedisEndpoint) -> Self {
        Self {
            endpoint: Arc::new(endpoint),
            managers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Drops every cached manager, closing the physical connections when the last clone is gone.
    async fn clear(&self) {
        self.managers.lock().await.clear();
    }
}

/// Redis connection provider.
///
/// The provider is lazy: constructing it (and `ProviderFactory::connect`) performs no network I/O.
/// Commands open a [`ConnectionManager`] on first use and reuse it afterwards.
pub struct RedisProvider {
    id: Uuid,
    read_only: bool,
    db: u32,
    pool: ConnectionPool,
    closed: Arc<AtomicBool>,
}

impl RedisProvider {
    /// Creates a provider that connects to `endpoint` on first use.
    pub fn new(id: Uuid, read_only: bool, endpoint: RedisEndpoint) -> Self {
        let db = endpoint.database();
        Self {
            id,
            read_only,
            db,
            pool: ConnectionPool::new(endpoint),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns a handle scoped to `db` that shares this provider's connection pool.
    fn with_database(&self, db: u32) -> Self {
        Self {
            id: self.id,
            read_only: self.read_only,
            db,
            pool: ConnectionPool {
                endpoint: Arc::clone(&self.pool.endpoint),
                managers: Arc::clone(&self.pool.managers),
            },
            closed: Arc::clone(&self.closed),
        }
    }

    /// Fails closed once this provider (or any database-scoped handle) has been disconnected.
    fn ensure_open(&self) -> CoreResult<()> {
        if self.closed.load(Ordering::SeqCst) {
            Err(CoreError::Connection(
                "Redis connection is closed".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    /// Returns a manager connected to `db`, creating and caching it on first use.
    async fn manager(&self, db: u32) -> CoreResult<ConnectionManager> {
        self.ensure_open()?;
        let mut managers = self.pool.managers.lock().await;
        self.ensure_open()?;

        if let Some(manager) = managers.get(&db) {
            return Ok(manager.clone());
        }

        let client = Client::open(self.pool.endpoint.connection_info(db))
            .map_err(|err| map_redis_error("could not build the Redis client", err))?;
        // A tunneled manager must never redial its loopback port after the tunnel lease is
        // released: a new process could have taken that port over.
        let retries = if self.pool.endpoint.dial_addr().is_some() {
            0
        } else {
            CONNECTION_RETRIES
        };
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(CONNECTION_TIMEOUT))
            .set_response_timeout(Some(RESPONSE_TIMEOUT))
            .set_min_delay(Duration::from_millis(100))
            .set_max_delay(Duration::from_millis(250))
            .set_number_of_retries(retries);
        let manager = ConnectionManager::new_with_config(client, config)
            .await
            .map_err(|err| map_redis_error("could not connect to Redis", err))?;

        managers.insert(db, manager.clone());
        Ok(manager)
    }

    /// Logical database this handle is bound to.
    pub fn database(&self) -> u32 {
        self.db
    }

    /// Resolved endpoint, without the password in its `Display`/`Debug` form.
    pub fn endpoint(&self) -> &RedisEndpoint {
        self.pool.endpoint.as_ref()
    }

    /// Password-free URL of the connection, useful for UI headers and logs.
    pub fn display_url(&self) -> String {
        self.endpoint().url_for(self.db)
    }

    /// Runs `command` against logical database `db`.
    async fn query<T: FromRedisValue>(&self, db: u32, command: &redis::Cmd) -> CoreResult<T> {
        self.ensure_open()?;
        let mut manager = self.manager(db).await?;
        self.ensure_open()?;
        command
            .query_async(&mut manager)
            .await
            .map_err(|err| map_redis_error("Redis command failed", err))
    }

    /// Runs `command` against this handle's database.
    async fn query_here<T: FromRedisValue>(&self, command: &redis::Cmd) -> CoreResult<T> {
        self.query(self.db, command).await
    }

    /// Reads the number of configured logical databases (`CONFIG GET databases`).
    async fn configured_databases(&self) -> CoreResult<u32> {
        let values: Vec<String> = self
            .query_here(redis::cmd("CONFIG").arg("GET").arg("databases"))
            .await?;

        for pair in values.as_chunks::<2>().0 {
            if pair[0].eq_ignore_ascii_case("databases") {
                return pair[1].parse::<u32>().map_err(|_| {
                    CoreError::Provider(format!(
                        "Redis reported an invalid database count `{}`",
                        pair[1]
                    ))
                });
            }
        }

        Err(CoreError::Provider(
            "Redis CONFIG GET databases returned no value".to_string(),
        ))
    }

    /// Reads `INFO keyspace` and parses the key count of every non-empty database.
    async fn keyspace_usage(&self) -> CoreResult<BTreeMap<u32, u64>> {
        let info: String = self.query_here(redis::cmd("INFO").arg("keyspace")).await?;
        Ok(parse_keyspace(&info))
    }
}

#[async_trait]
impl ConnectionProvider for RedisProvider {
    fn id(&self) -> Uuid {
        self.id
    }

    fn kind(&self) -> ServiceKind {
        ServiceKind::Redis
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    async fn test_connection(&self) -> CoreResult<()> {
        let pong: String = self.query_here(&redis::cmd("PING")).await?;
        if pong.eq_ignore_ascii_case("PONG") {
            Ok(())
        } else {
            Err(CoreError::Provider(format!(
                "unexpected PING response from Redis: {pong}"
            )))
        }
    }

    async fn disconnect(&self) -> CoreResult<()> {
        self.closed.store(true, Ordering::SeqCst);
        self.pool.clear().await;
        Ok(())
    }

    fn as_kv(self: Arc<Self>) -> Option<Arc<dyn KeyValueProvider>> {
        Some(self)
    }

    fn as_resources(self: Arc<Self>) -> Option<Arc<dyn ResourceProvider>> {
        Some(self)
    }
}

#[async_trait]
impl KeyValueProvider for RedisProvider {
    async fn list_databases(&self) -> CoreResult<Vec<KvDatabase>> {
        let configured = match self.configured_databases().await {
            Ok(count) if count > 0 => count,
            Ok(_) => DEFAULT_DATABASES,
            Err(err) => {
                // `CONFIG` is disabled on many managed services; a database listing must still
                // work there, so fall back to the historical default instead of failing.
                tracing::debug!(
                    error = %err,
                    "CONFIG GET databases failed; assuming {DEFAULT_DATABASES} databases"
                );
                DEFAULT_DATABASES
            }
        };

        let usage = match self.keyspace_usage().await {
            Ok(usage) => usage,
            Err(err) => {
                tracing::debug!(error = %err, "INFO keyspace failed; key counts are unavailable");
                BTreeMap::new()
            }
        };

        let highest_used = usage
            .keys()
            .next_back()
            .map(|index| index.saturating_add(1))
            .unwrap_or(0);
        let count = configured.max(highest_used).max(1);

        Ok((0..count)
            .map(|index| KvDatabase {
                index,
                keys: usage.get(&index).copied(),
            })
            .collect())
    }

    async fn for_database(&self, index: u32) -> CoreResult<Arc<dyn KeyValueProvider>> {
        Ok(Arc::new(self.with_database(index)))
    }

    async fn scan(
        &self,
        pattern: &str,
        cursor: Option<String>,
        limit: usize,
    ) -> CoreResult<KeyScanPage> {
        let start = parse_cursor(cursor.as_deref())?;
        let pattern = pattern.trim();
        let pattern = if pattern.is_empty() { "*" } else { pattern };
        let count = limit.clamp(1, 10_000);

        let mut command = redis::cmd("SCAN");
        command
            .arg(start)
            .arg("MATCH")
            .arg(pattern)
            .arg("COUNT")
            .arg(count);
        let (next, raw_keys): (String, Vec<Vec<u8>>) = self.query_here(&command).await?;
        let keys = raw_keys.iter().map(|key| key_text(key)).collect();

        Ok(KeyScanPage {
            keys,
            cursor: normalize_cursor(&next),
        })
    }

    async fn get(&self, key: &str, max_bytes: Option<usize>) -> CoreResult<Option<KvValue>> {
        let type_name: String = self.query_here(redis::cmd("TYPE").arg(key)).await?;
        if type_name == "none" {
            return Ok(None);
        }

        let pttl: i64 = self.query_here(redis::cmd("PTTL").arg(key)).await?;
        if pttl == -2 {
            return Ok(None);
        }
        let ttl_secs = ttl_seconds(pttl);
        let item_count = match collection_length_command(&type_name) {
            Some(command) => match self.query_here::<i64>(redis::cmd(command).arg(key)).await {
                Ok(count) => Some(count_to_u64(count)),
                Err(err) => {
                    // Restricted ACLs may deny HLEN/SCARD/ZCARD/LLEN/XLEN; the value itself is
                    // still readable, so report the missing count as unknown instead of failing.
                    tracing::debug!(
                        error = %err,
                        command,
                        "Redis collection length command failed; item count unavailable"
                    );
                    None
                }
            },
            None => None,
        };

        let (value, truncated, size) = match type_name.as_str() {
            "string" => {
                let len: i64 = self.query_here(redis::cmd("STRLEN").arg(key)).await?;
                let requested = max_bytes.unwrap_or(DEFAULT_MAX_BYTES).max(1);
                let cap = requested.min(usize::try_from(i64::MAX).unwrap_or(usize::MAX));
                let end = i64::try_from(cap - 1).unwrap_or(i64::MAX);

                let bytes: Vec<u8> = self
                    .query_here(redis::cmd("GETRANGE").arg(key).arg(0).arg(end))
                    .await?;
                let size = u64::try_from(len).unwrap_or(0);
                (string_value(bytes), size > cap as u64, Some(size))
            }
            "hash" => {
                let (cursor, raw_fields): (String, Vec<Vec<u8>>) = self
                    .query_here(
                        redis::cmd("HSCAN")
                            .arg(key)
                            .arg(0)
                            .arg("COUNT")
                            .arg(COLLECTION_PAGE),
                    )
                    .await?;
                let mut fields = BTreeMap::new();
                for pair in raw_fields.as_chunks::<2>().0 {
                    fields.insert(member_text(pair[0].clone()), member_text(pair[1].clone()));
                }
                let json = pretty_json(&object_json(fields))?;
                (
                    CellValue::text(json),
                    normalize_cursor(&cursor).is_some(),
                    None,
                )
            }
            "list" => {
                let raw_members: Vec<Vec<u8>> = self
                    .query_here(redis::cmd("LRANGE").arg(key).arg(0).arg(RANGE_LAST))
                    .await?;
                let members: Vec<String> = raw_members.into_iter().map(member_text).collect();
                let truncated = members.len() >= RANGE_PAGE;
                (
                    CellValue::text(pretty_json(&array_json(members))?),
                    truncated,
                    None,
                )
            }
            "set" => {
                let (cursor, raw_members): (String, Vec<Vec<u8>>) = self
                    .query_here(
                        redis::cmd("SSCAN")
                            .arg(key)
                            .arg(0)
                            .arg("COUNT")
                            .arg(COLLECTION_PAGE),
                    )
                    .await?;
                let members: Vec<String> = raw_members.into_iter().map(member_text).collect();
                (
                    CellValue::text(pretty_json(&array_json(members))?),
                    normalize_cursor(&cursor).is_some(),
                    None,
                )
            }
            "zset" => {
                let entries: Vec<Vec<u8>> = self
                    .query_here(
                        redis::cmd("ZRANGE")
                            .arg(key)
                            .arg(0)
                            .arg(RANGE_LAST)
                            .arg("WITHSCORES"),
                    )
                    .await?;
                let truncated = entries.len() >= RANGE_PAGE * 2;

                let mut members = Vec::with_capacity(entries.len() / 2);
                for pair in entries.as_chunks::<2>().0 {
                    let member = member_text(pair[0].clone());
                    let raw_score = member_text(pair[1].clone());
                    let score = match raw_score.parse::<f64>() {
                        Ok(score) => serde_json::Number::from_f64(score)
                            .map(Value::Number)
                            .unwrap_or_else(|| Value::String(raw_score.clone())),
                        Err(_) => Value::String(raw_score),
                    };
                    members.push(serde_json::json!({
                        "member": member,
                        "score": score,
                    }));
                }

                (
                    CellValue::text(pretty_json(&Value::Array(members))?),
                    truncated,
                    None,
                )
            }
            "stream" => {
                let entries: Vec<(Vec<u8>, Vec<Vec<u8>>)> = self
                    .query_here(
                        redis::cmd("XRANGE")
                            .arg(key)
                            .arg("-")
                            .arg("+")
                            .arg("COUNT")
                            .arg(STREAM_PAGE),
                    )
                    .await?;
                let truncated = entries.len() >= STREAM_PAGE;

                let mut messages = Vec::with_capacity(entries.len());
                for (id, fields) in entries {
                    let mut object = serde_json::Map::with_capacity(fields.len() / 2);
                    for pair in fields.as_chunks::<2>().0 {
                        object.insert(
                            member_text(pair[0].clone()),
                            Value::String(member_text(pair[1].clone())),
                        );
                    }
                    messages.push(serde_json::json!({
                        "id": key_text(&id),
                        "fields": Value::Object(object),
                    }));
                }

                (
                    CellValue::text(pretty_json(&Value::Array(messages))?),
                    truncated,
                    None,
                )
            }
            _ => return Err(CoreError::Unsupported("unsupported Redis key type")),
        };

        Ok(Some(KvValue {
            value,
            ttl_secs,
            type_name,
            truncated,
            size,
            item_count,
        }))
    }

    async fn set(&self, key: &str, value: String, ttl: KvTtl) -> CoreResult<()> {
        // Enforce the read-only policy before any network I/O, so a read-only connection never
        // even resolves a connection manager.
        ensure_writable(self.read_only)?;

        let existing: String = self.query_here(redis::cmd("TYPE").arg(key)).await?;
        if existing != "none" && existing != "string" {
            return Err(CoreError::Unsupported(
                "only string keys can be written through the key/value editor",
            ));
        }

        let mut command = redis::cmd("SET");
        command.arg(key).arg(value);
        match ttl {
            KvTtl::Keep => {
                command.arg("KEEPTTL");
            }
            // A plain SET drops the existing TTL, which is exactly `PERSIST`. Redis rejects
            // `EX 0`, so a zero-second expiry is treated as "no expiry" as well.
            KvTtl::Persist | KvTtl::ExpireIn(0) => {}
            KvTtl::ExpireIn(secs) => {
                command.arg("EX").arg(secs);
            }
        }

        let _: () = self.query_here(&command).await?;
        Ok(())
    }

    async fn delete(&self, keys: &[String]) -> CoreResult<u64> {
        // Enforced before any network I/O; see `set`.
        ensure_writable(self.read_only)?;
        if keys.is_empty() {
            return Ok(0);
        }

        let mut command = redis::cmd("UNLINK");
        for key in keys {
            command.arg(key);
        }
        let removed: i64 = self.query_here(&command).await?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    async fn server_info(&self, section: Option<&str>) -> CoreResult<String> {
        let section = normalize_info_section(section)?;
        let mut command = redis::cmd("INFO");
        if let Some(section) = section {
            command.arg(section);
        }
        self.query_here(&command).await
    }
}

#[async_trait]
impl ResourceProvider for RedisProvider {
    fn root_kinds(&self) -> &[ResourceKind] {
        ROOT_KINDS.as_slice()
    }

    fn child_kinds(&self, _parent: &ResourceKind) -> &[ResourceKind] {
        &[]
    }

    async fn list(
        &self,
        kind: &ResourceKind,
        _namespace: Option<&str>,
    ) -> CoreResult<Vec<ResourceSummary>> {
        if kind != &ResourceKind::Other(DATABASE_LABEL.to_string()) {
            return Ok(Vec::new());
        }

        let databases = KeyValueProvider::list_databases(self).await?;
        Ok(databases
            .into_iter()
            .map(|database| ResourceSummary {
                reference: ResourceRef {
                    kind: ResourceKind::Other(DATABASE_LABEL.to_string()),
                    namespace: None,
                    name: format!("db{}", database.index),
                },
                status: None,
                level: StatusLevel::Ok,
                detail: Some(match database.keys {
                    Some(1) => "1 key".to_string(),
                    Some(keys) => format!("{keys} keys"),
                    None => "key count unavailable".to_string(),
                }),
                age: None,
                containers: Vec::new(),
            })
            .collect())
    }

    async fn inspect(&self, reference: &ResourceRef) -> CoreResult<ResourceDetail> {
        if reference.kind != ResourceKind::Other(DATABASE_LABEL.to_string()) {
            return Err(CoreError::Unsupported(
                "Redis only exposes database resources for inspection",
            ));
        }

        let index = reference
            .name
            .strip_prefix("db")
            .and_then(|index| index.parse::<u32>().ok())
            .ok_or_else(|| {
                CoreError::Provider(format!(
                    "invalid Redis database reference `{}`",
                    reference.name
                ))
            })?;

        let info: String = self.query_here(redis::cmd("INFO").arg("keyspace")).await?;
        let prefix = format!("db{index}:");
        let describe = info
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(&prefix))
            .map(str::to_string)
            .unwrap_or_else(|| format!("db{index} has no keys"));

        Ok(ResourceDetail {
            yaml: format!("database: {index}\n"),
            describe,
        })
    }
}

/// Maps a driver error to the closest [`CoreError`] variant.
fn map_redis_error(context: &str, err: redis::RedisError) -> CoreError {
    let message = format!("{context}: {err}");
    let is_auth_error = err.kind() == redis::ErrorKind::AuthenticationFailed
        || matches!(err.code(), Some("NOAUTH") | Some("WRONGPASS"))
        // Non-zero `SELECT` failures surface as a plain `AUTH` error with the code dropped.
        || message.contains("Authentication required");
    if is_auth_error {
        return CoreError::Auth(message);
    }
    match err.kind() {
        redis::ErrorKind::Io | redis::ErrorKind::Client => CoreError::Connection(message),
        redis::ErrorKind::InvalidClientConfig => CoreError::Internal(message),
        _ => CoreError::Provider(message),
    }
}

#[cfg(test)]
mod tests {
    use kestrel_core::{
        AuthMethod, ConnectionProfile, Environment, InMemorySecretStore, KeyValueProvider,
        ProviderFactory, SecretKey, SecretStore, ServiceKind, SshAuth, SshTunnel,
    };
    use redis::ConnectionAddr;

    use super::*;
    use crate::RedisProviderFactory;
    use crate::config::RedisAuth;

    fn offline(read_only: bool) -> RedisProvider {
        RedisProvider::new(
            Uuid::new_v4(),
            read_only,
            RedisEndpoint::new("127.0.0.1", 1, 0, RedisAuth::new(None, None)),
        )
    }

    fn profile(read_only: bool) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "cache",
            ServiceKind::Redis,
            Environment::Dev,
            "127.0.0.1",
            AuthMethod::Credentials {
                username: String::new(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        );
        profile.port = Some(1);
        profile.read_only = read_only;
        profile
    }

    #[test]
    fn metadata_is_exposed_without_connecting() {
        let provider = offline(true);
        assert_eq!(provider.kind(), ServiceKind::Redis);
        assert!(provider.read_only());
        assert_ne!(provider.id(), Uuid::nil());
        assert_eq!(provider.database(), 0);
        assert_eq!(provider.display_url(), "redis://127.0.0.1:1/0");
    }

    #[test]
    fn capabilities_are_advertised() {
        let provider = Arc::new(offline(false));
        assert!(provider.clone().as_kv().is_some());
        assert!(provider.clone().as_resources().is_some());
        assert!(provider.clone().as_sql().is_none());
        assert!(provider.clone().as_logs().is_none());
        assert!(provider.clone().as_object().is_none());
        assert!(provider.as_queue().is_none());
    }

    #[test]
    fn resource_root_is_the_database_kind() {
        let provider = offline(true);
        assert_eq!(
            ResourceProvider::root_kinds(&provider),
            &[ResourceKind::Other("Database".to_string())]
        );
        assert!(ResourceProvider::child_kinds(&provider, &ResourceKind::Namespace).is_empty());
    }

    #[test]
    fn database_handles_share_the_connection_pool() {
        let provider = offline(false);
        let scoped = provider.with_database(4);

        assert_eq!(scoped.database(), 4);
        assert!(Arc::ptr_eq(&provider.pool.managers, &scoped.pool.managers));
        assert!(Arc::ptr_eq(&provider.pool.endpoint, &scoped.pool.endpoint));
        assert!(Arc::ptr_eq(&provider.closed, &scoped.closed));
    }

    #[tokio::test]
    async fn for_database_is_lazy() {
        let provider = offline(false);
        // Creating the handle must not contact the server: nothing listens on port 1.
        assert!(provider.for_database(3).await.is_ok());
    }

    #[tokio::test]
    async fn scoped_database_handle_fails_after_disconnect() {
        let provider = offline(false);
        let scoped = provider
            .for_database(3)
            .await
            .expect("for_database is lazy");
        provider.disconnect().await.expect("disconnect succeeds");

        let err = scoped
            .scan("*", None, 10)
            .await
            .expect_err("a scoped handle must not reconnect after disconnect");
        assert!(
            matches!(err, CoreError::Connection(ref message) if message == "Redis connection is closed"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn for_database_preserves_tunnel_dial_addr() {
        let mut tunneled = profile(false);
        tunneled.host = "redis.internal".to_string();
        tunneled.port = Some(6379);
        tunneled.ssh = Some(SshTunnel {
            host: "bastion.internal".to_string(),
            port: 22,
            username: "ops".to_string(),
            auth: SshAuth::Agent,
        });
        let dial_addr: std::net::SocketAddr = "127.0.0.1:46379".parse().expect("loopback");
        tunneled.dial_addr = Some(dial_addr);
        let secrets = InMemorySecretStore::new();
        let endpoint = RedisEndpoint::from_profile(&tunneled, &secrets).expect("endpoint");
        let provider = RedisProvider::new(tunneled.id, false, endpoint);

        // `for_database` delegates to `with_database`, which shares the endpoint including its
        // tunnel dial address with every database-scoped handle.
        let scoped = provider.with_database(5);
        assert_eq!(scoped.endpoint().dial_addr(), Some(dial_addr));
        assert_eq!(
            scoped.endpoint().url_for(5),
            "redis://redis.internal:6379/5"
        );
        assert_eq!(
            scoped.endpoint().connection_info(5).addr(),
            &ConnectionAddr::Tcp("127.0.0.1".to_string(), 46379)
        );

        let _handle = provider.for_database(5).await.expect("lazy handle");
    }

    #[tokio::test]
    async fn set_and_delete_are_rejected_before_networking() {
        let provider = offline(true);

        let err = provider
            .set("key", "value".to_string(), KvTtl::Persist)
            .await
            .expect_err("read-only connections must reject writes");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
        assert_eq!(
            err.to_string(),
            "operation blocked: Connection is read-only"
        );

        let err = provider
            .delete(&["key".to_string()])
            .await
            .expect_err("read-only connections must reject deletes");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));

        // Even an empty delete is rejected, proving the check runs before key handling.
        let err = provider
            .delete(&[])
            .await
            .expect_err("read-only connections must reject deletes");
        assert!(matches!(err, CoreError::ReadOnlyViolation(_)));
    }

    #[tokio::test]
    async fn read_only_get_is_allowed_to_attempt_a_connection() {
        let provider = offline(true);
        let err = provider
            .get("key", Some(16))
            .await
            .expect_err("nothing listens on port 1");
        assert!(
            matches!(err, CoreError::Connection(_) | CoreError::Provider(_)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn factory_supports_redis_credential_profiles() {
        let factory = RedisProviderFactory;
        assert_eq!(factory.kind(), ServiceKind::Redis);
        assert!(factory.supports(&profile(false)));

        let mut postgres = profile(false);
        postgres.kind = ServiceKind::Postgres;
        assert!(!factory.supports(&postgres));
    }

    fn server_error(line: &str) -> redis::RedisError {
        let value = redis::parse_redis_value(line.as_bytes()).expect("valid RESP error");
        let redis::Value::ServerError(server_error) = value else {
            panic!("expected a server error");
        };
        server_error.into()
    }

    #[test]
    fn noauth_and_authentication_failures_map_to_auth_errors() {
        let mapped = map_redis_error(
            "Redis command failed",
            server_error("-NOAUTH Authentication required.\r\n"),
        );
        assert!(
            matches!(mapped, CoreError::Auth(ref message) if message.contains("NOAUTH")),
            "unexpected mapping: {mapped:?}"
        );

        let err = redis::RedisError::from((
            redis::ErrorKind::AuthenticationFailed,
            "authentication failed",
        ));
        let mapped = map_redis_error("could not connect to Redis", err);
        assert!(
            matches!(mapped, CoreError::Auth(_)),
            "unexpected mapping: {mapped:?}"
        );
    }

    #[test]
    fn wrongpass_maps_to_an_auth_error() {
        let mapped = map_redis_error(
            "Redis command failed",
            server_error("-WRONGPASS invalid username-password pair\r\n"),
        );
        assert!(
            matches!(mapped, CoreError::Auth(ref message) if message.contains("WRONGPASS")),
            "unexpected mapping: {mapped:?}"
        );
    }

    #[test]
    fn authentication_required_text_maps_to_an_auth_error() {
        let err = redis::RedisError::from((redis::ErrorKind::Extension, "Authentication required"));
        let mapped = map_redis_error("Redis command failed", err);
        assert!(
            matches!(mapped, CoreError::Auth(_)),
            "unexpected mapping: {mapped:?}"
        );
    }

    #[test]
    fn echoed_noauth_text_is_not_misclassified_as_an_auth_error() {
        let err = redis::RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError),
            "NOAUTH appears in this response",
        ));
        let mapped = map_redis_error("Redis command failed", err);
        assert!(
            matches!(mapped, CoreError::Provider(_)),
            "unexpected mapping: {mapped:?}"
        );
    }

    #[tokio::test]
    async fn factory_connects_lazily_and_keeps_read_only() {
        let factory = RedisProviderFactory;
        let secrets = InMemorySecretStore::new();
        let profile = profile(true);
        secrets
            .set(
                profile.auth.secret_key().expect("secret key"),
                "not-used-before-connect",
            )
            .unwrap();
        let provider = factory
            .connect(&profile, Arc::new(secrets))
            .await
            .expect("lazy connect");
        assert!(provider.read_only());
        assert_eq!(provider.kind(), ServiceKind::Redis);
        assert_eq!(provider.id(), profile.id);
    }
}
