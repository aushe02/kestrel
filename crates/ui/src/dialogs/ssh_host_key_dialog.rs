//! SSH host key confirmation dialog and pending prompt queue.
//!
//! A host key is never trusted automatically: unknown keys raise a prompt showing the bastion,
//! algorithm and SHA-256 fingerprint, and only an explicit confirmation records the exact key.
//! Duplicate failures for the same `(host, port, fingerprint_sha256)` are merged into one prompt
//! so restoring many panels in parallel does not open a stack of identical modals.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::dialog::{DialogFooter, DialogId};
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, StyledExt as _, Theme, WindowExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use kestrel_core::SshHostKey;
use uuid::Uuid;

use crate::icons::Lucide;

/// One connection attempt waiting on a host key confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHostKeyRetry {
    /// Profile whose connection attempt was refused.
    pub profile_id: Uuid,
    /// Database of the refused secondary session, or `None` for the primary session.
    pub database: Option<String>,
}

/// Connection attempts waiting on one host key confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHostKeyPrompt {
    /// Exact host key that must be displayed and trusted.
    pub host_key: SshHostKey,
    /// Deduplicated attempts whose connections failed for this key.
    pub retries: Vec<PendingHostKeyRetry>,
}

impl PendingHostKeyPrompt {
    /// Creates a prompt for one attempt and host key.
    pub fn new(profile_id: Uuid, database: Option<String>, host_key: SshHostKey) -> Self {
        Self {
            host_key,
            retries: vec![PendingHostKeyRetry {
                profile_id,
                database,
            }],
        }
    }

    fn normalized_host(&self) -> String {
        self.host_key.host.to_ascii_lowercase()
    }

    fn matches(&self, host_key: &SshHostKey) -> bool {
        self.normalized_host() == host_key.host.to_ascii_lowercase()
            && self.host_key.port == host_key.port
            && self.host_key.fingerprint_sha256 == host_key.fingerprint_sha256
    }

    fn matches_endpoint(&self, host: &str, port: u16) -> bool {
        self.normalized_host() == host.to_ascii_lowercase() && self.host_key.port == port
    }

    fn add_retry(&mut self, profile_id: Uuid, database: Option<String>) {
        let retry = PendingHostKeyRetry {
            profile_id,
            database,
        };
        if !self.retries.contains(&retry) {
            self.retries.push(retry);
        }
    }
}

/// FIFO queue that merges duplicate host key prompts into the active one.
#[derive(Debug, Default)]
pub struct HostKeyPromptQueue {
    active: Option<PendingHostKeyPrompt>,
    queued: Vec<PendingHostKeyPrompt>,
}

impl HostKeyPromptQueue {
    /// Queues a connection failure for `host_key`.
    ///
    /// Returns `true` when there was no active prompt and the caller must open the dialog for the
    /// newly active prompt. Duplicate keys for the active or a queued prompt only gain a retry
    /// entry; different keys queue behind the active prompt. Host names are matched
    /// case-insensitively.
    pub fn enqueue(
        &mut self,
        profile_id: Uuid,
        database: Option<String>,
        host_key: SshHostKey,
    ) -> bool {
        if let Some(active) = self.active.as_mut()
            && active.matches(&host_key)
        {
            active.add_retry(profile_id, database);
            return false;
        }
        if let Some(queued) = self
            .queued
            .iter_mut()
            .find(|queued| queued.matches(&host_key))
        {
            queued.add_retry(profile_id, database);
            return false;
        }

        let pending = PendingHostKeyPrompt::new(profile_id, database, host_key);
        if self.active.is_none() {
            self.active = Some(pending);
            true
        } else {
            self.queued.push(pending);
            false
        }
    }

    /// The prompt currently shown to the user.
    pub fn active(&self) -> Option<&PendingHostKeyPrompt> {
        self.active.as_ref()
    }

    /// Removes the active prompt, usually after the user trusts or cancels it.
    pub fn take_active(&mut self) -> Option<PendingHostKeyPrompt> {
        self.active.take()
    }

    /// Promotes the next queued prompt when no prompt is active.
    pub fn promote_next(&mut self) -> Option<&PendingHostKeyPrompt> {
        if self.active.is_none() && !self.queued.is_empty() {
            self.active = Some(self.queued.remove(0));
        }
        self.active.as_ref()
    }

    /// Removes every queued prompt for the same normalized `(host, port)`.
    ///
    /// Trusting a key for a bastion invalidates queued prompts for other fingerprints of that
    /// same endpoint: retrying them lets the host-key store refuse the changed key instead of
    /// offering another trust prompt.
    pub fn take_queued_for_endpoint(&mut self, host: &str, port: u16) -> Vec<PendingHostKeyPrompt> {
        let mut removed = Vec::new();
        self.queued.retain(|prompt| {
            if prompt.matches_endpoint(host, port) {
                removed.push(prompt.clone());
                false
            } else {
                true
            }
        });
        removed
    }

    /// Number of prompts waiting behind the active one.
    pub fn queued_len(&self) -> usize {
        self.queued.len()
    }
}

/// Callback invoked by the host key dialog buttons.
pub type HostKeyDialogAction = Rc<dyn Fn(&mut Window, &mut App)>;

/// Modal content for confirming an unknown SSH host key.
pub struct SshHostKeyDialogView {
    host_key: SshHostKey,
    error: Option<String>,
    on_trust: HostKeyDialogAction,
    on_cancel: HostKeyDialogAction,
}

impl SshHostKeyDialogView {
    /// Builds the dialog content for `host_key`.
    pub fn new(
        host_key: SshHostKey,
        on_trust: HostKeyDialogAction,
        on_cancel: HostKeyDialogAction,
    ) -> Self {
        Self {
            host_key,
            error: None,
            on_trust,
            on_cancel,
        }
    }

    /// The host key currently displayed.
    pub fn host_key(&self) -> &SshHostKey {
        &self.host_key
    }

    /// Shows or clears a trust failure without dismissing the prompt.
    pub fn set_error(&mut self, error: Option<String>, cx: &mut Context<Self>) {
        self.error = error;
        cx.notify();
    }

    /// Current trust error shown under the host key details, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

fn detail_row(
    selector: &'static str,
    label: &'static str,
    value: String,
    theme: &Theme,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .min_w_0()
        .items_start()
        .gap_2()
        .child(
            div()
                .w(px(128.))
                .flex_none()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(
            div()
                .id(selector)
                .debug_selector(move || selector.to_string())
                .flex_1()
                .min_w_0()
                .whitespace_normal()
                .font_family(theme.mono_font_family.clone())
                .text_xs()
                .text_color(theme.foreground)
                .child(value),
        )
}

impl Render for SshHostKeyDialogView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let host_key = &self.host_key;
        let on_cancel = self.on_cancel.clone();
        let on_trust = self.on_trust.clone();

        v_flex()
            .id("ssh-host-key-dialog")
            .debug_selector(|| "ssh-host-key-dialog".to_string())
            .w_full()
            .min_w_0()
            .gap_3()
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .whitespace_normal()
                    .text_sm()
                    .text_color(theme.foreground)
                    .child(
                        "This SSH server presented a host key that is not in your known_hosts \
                         files. Verify the fingerprint out of band with your server \
                         administrator before trusting it.",
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .p_3()
                    .rounded(theme.radius)
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.secondary.opacity(0.35))
                    .child(detail_row(
                        "ssh-host-key-bastion",
                        "Bastion",
                        format!("{}:{}", host_key.host, host_key.port),
                        &theme,
                    ))
                    .child(detail_row(
                        "ssh-host-key-algorithm",
                        "Algorithm",
                        host_key.algorithm.clone(),
                        &theme,
                    ))
                    .child(detail_row(
                        "ssh-host-key-fingerprint",
                        "SHA-256 fingerprint",
                        host_key.fingerprint_sha256.clone(),
                        &theme,
                    )),
            )
            .when_some(self.error.clone(), |this, error| {
                this.child(
                    div()
                        .id("ssh-host-key-error")
                        .debug_selector(|| "ssh-host-key-error".to_string())
                        .w_full()
                        .min_w_0()
                        .whitespace_normal()
                        .p_3()
                        .rounded(theme.radius)
                        .bg(theme.danger.opacity(0.1))
                        .border_1()
                        .border_color(theme.danger.opacity(0.4))
                        .text_xs()
                        .text_color(theme.danger)
                        .child(error),
                )
            })
            .child(
                DialogFooter::new()
                    .child(
                        Button::new("ssh-host-key-cancel")
                            .debug_selector(|| "ssh-host-key-cancel".to_string())
                            .primary()
                            .label("Cancel")
                            .on_click(move |_, window, cx| on_cancel(window, cx)),
                    )
                    .child(
                        Button::new("ssh-host-key-trust")
                            .debug_selector(|| "ssh-host-key-trust".to_string())
                            .danger()
                            .label("Trust and connect")
                            .on_click(move |event, window, cx| {
                                if event.click_count() > 1 {
                                    return;
                                }
                                on_trust(window, cx);
                            }),
                    ),
            )
    }
}

/// Opens the SSH host key confirmation modal.
///
/// The trust and cancel callbacks run when their buttons are activated. `on_close` runs when the
/// modal is dismissed another way (Escape, backdrop press or the title-bar close button) and must
/// discard the active prompt. The dialog itself leaves closing or promoting the next queued
/// prompt to the caller.
pub fn open_ssh_host_key_dialog(
    host_key: SshHostKey,
    on_trust: impl Fn(&mut Window, &mut App) + 'static,
    on_cancel: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + 'static,
    window: &mut Window,
    cx: &mut App,
) -> (DialogId, Entity<SshHostKeyDialogView>) {
    let view =
        cx.new(|_| SshHostKeyDialogView::new(host_key, Rc::new(on_trust), Rc::new(on_cancel)));
    let on_close: HostKeyDialogAction = Rc::new(on_close);
    let dialog_view = view.clone();
    let dialog_id = window.open_dialog(cx, move |dialog, _window, cx| {
        let theme = cx.theme().clone();
        let on_close = Rc::clone(&on_close);
        dialog
            .title(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Icon::from(Lucide::TriangleAlert)
                            .small()
                            .text_color(theme.danger),
                    )
                    .child(div().font_semibold().child("SSH Host Key Verification")),
            )
            .w(px(540.))
            .on_close(move |_, window, cx| on_close(window, cx))
            .child(dialog_view.clone())
    });
    (dialog_id, view)
}

#[cfg(test)]
mod tests {
    use super::{HostKeyPromptQueue, PendingHostKeyRetry};
    use kestrel_core::SshHostKey;
    use uuid::Uuid;

    fn key(host: &str, fingerprint: &str) -> SshHostKey {
        SshHostKey {
            host: host.to_string(),
            port: 2222,
            algorithm: "ssh-ed25519".to_string(),
            fingerprint_sha256: fingerprint.to_string(),
            public_key_openssh: "ssh-ed25519 AAAA".to_string(),
        }
    }

    #[test]
    fn enqueue_deduplicates_hosts_case_insensitively_and_keeps_database_retries() {
        let mut queue = HostKeyPromptQueue::default();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();

        assert!(queue.enqueue(
            first,
            Some("analytics".to_string()),
            key("Bastion.Internal", "SHA256:one")
        ));
        assert!(!queue.enqueue(second, None, key("bastion.internal", "SHA256:one")));
        assert_eq!(queue.queued_len(), 0);
        let active = queue.active().expect("active prompt");
        assert_eq!(
            active.retries,
            vec![
                PendingHostKeyRetry {
                    profile_id: first,
                    database: Some("analytics".to_string()),
                },
                PendingHostKeyRetry {
                    profile_id: second,
                    database: None,
                },
            ]
        );
    }

    #[test]
    fn take_queued_for_endpoint_removes_all_queued_fingerprints_for_that_host_and_port() {
        let mut queue = HostKeyPromptQueue::default();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let other = Uuid::new_v4();

        assert!(queue.enqueue(first, None, key("bastion.internal", "SHA256:first")));
        assert!(!queue.enqueue(
            second,
            Some("analytics".to_string()),
            key("BASTION.internal", "SHA256:second")
        ));
        assert!(!queue.enqueue(other, None, key("other.internal", "SHA256:third")));
        assert_eq!(queue.queued_len(), 2);

        let removed = queue.take_queued_for_endpoint("Bastion.Internal", 2222);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].host_key.fingerprint_sha256, "SHA256:second");
        assert_eq!(removed[0].retries[0].profile_id, second);
        assert_eq!(queue.queued_len(), 1, "other endpoints stay queued");
    }
}
