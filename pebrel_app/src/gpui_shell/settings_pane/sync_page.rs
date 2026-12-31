//! Settings → Sync: WebDAV / GitHub Gist configuration, actions and checks.
//!
//! Persistence stays in `sync::SyncConfig`; secrets go straight to the OS
//! credential manager through `sync` / `sync_gist` and never enter UI state
//! beyond the pending input that is cleared once stored.

use super::*;
use crate::i18n::Message;
use crate::sync::{self, SyncBackend, SyncConfig};

const URL: usize = 0;
const USERNAME: usize = 1;
const WEBDAV_PASSWORD: usize = 2;
const WEBDAV_PASSPHRASE: usize = 3;
const GIST_ID: usize = 4;
const GIST_TOKEN: usize = 5;
const GIST_PASSPHRASE: usize = 6;
const GIST_SECRETS_PASSPHRASE: usize = 7;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncAction {
    Push,
    Pull,
    Check,
    RemoveSecrets,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncToggle {
    AutoPull,
    PublicGist,
    SyncCredentials,
}

enum SyncResult {
    Outcome(Result<sync::SyncOutcome, String>),
    Check(Result<crate::sync_gist::GistInspection, String>),
}

#[derive(Clone)]
pub(super) enum SyncStatus {
    Saved,
    CredentialSaved,
    Message { text: String, error: bool },
    Check(crate::sync_gist::GistInspection),
    CheckError(String),
}

impl SyncStatus {
    fn is_error(&self) -> bool {
        matches!(self, Self::Message { error: true, .. } | Self::CheckError(_))
    }

    fn lines(&self, language: crate::display::UiLanguage) -> (String, Option<String>) {
        match self {
            Self::Saved => (language.text(Message::CommonSaved).to_owned(), None),
            Self::CredentialSaved => {
                (language.text(Message::SettingsSyncCredentialSaved).to_owned(), None)
            },
            Self::Message { text, .. } => (text.clone(), None),
            Self::CheckError(error) => (error.clone(), None),
            Self::Check(inspection) => {
                let remote_ahead = inspection
                    .remote_entries
                    .is_some_and(|remote| remote > inspection.local_entries);
                let state = if inspection.gist_id.is_empty() {
                    language.text(Message::SettingsSyncNoGist)
                } else if inspection.in_sync {
                    language.text(Message::SettingsSyncInSync)
                } else if remote_ahead || inspection.remote_secrets_pending == Some(true) {
                    language.text(Message::SettingsSyncRemotePending)
                } else {
                    language.text(Message::SettingsSyncPending)
                };
                (state.to_owned(), Some(inspection.report()))
            },
        }
    }
}

pub(in crate::gpui_shell) struct SyncUiState {
    config: SyncConfig,
    inputs: Vec<Entity<InputState>>,
    status: Option<SyncStatus>,
    busy: bool,
    seq: u64,
    task: Option<Task<()>>,
}

impl SyncUiState {
    pub(super) fn new(window: &mut Window, cx: &mut Context<SettingsPane>) -> Self {
        let config = SyncConfig::load();
        let inputs = vec![
            sync_input(window, cx, &config.url, "https://dav.example.com/pebrel", false),
            sync_input(window, cx, &config.username, "", false),
            sync_input(window, cx, "", "", true),
            sync_input(window, cx, "", "", true),
            sync_input(window, cx, &config.gist_id, "Gist ID", false),
            sync_input(window, cx, "", "ghp_…", true),
            sync_input(window, cx, "", "", true),
            sync_input(window, cx, "", "", true),
        ];
        Self { config, inputs, status: None, busy: false, seq: 0, task: None }
    }
}

fn sync_input(
    window: &mut Window,
    cx: &mut Context<SettingsPane>,
    value: &str,
    placeholder: &'static str,
    masked: bool,
) -> Entity<InputState> {
    let value = value.to_owned();
    cx.new(|cx| {
        let input = InputState::new(window, cx).placeholder(placeholder);
        let input = if masked { input.masked(true) } else { input };
        input.default_value(value)
    })
}

/// A Gist's visibility is chosen at creation; GitHub cannot change it later.
fn gist_visibility_locked(gist_id: &str) -> bool {
    !gist_id.trim().is_empty()
}

impl SettingsPane {
    fn sync_input_value(&self, index: usize, cx: &App) -> String {
        self.sync_ui.inputs[index].read(cx).value().trim().to_owned()
    }

    fn read_sync_config(&self, cx: &App) -> SyncConfig {
        let mut config = self.sync_ui.config.clone();
        config.url = self.sync_input_value(URL, cx);
        config.username = self.sync_input_value(USERNAME, cx);
        config.gist_id = self.sync_input_value(GIST_ID, cx);
        config
    }

    fn reload_sync_fields(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let config = SyncConfig::load();
        for (index, value) in [
            (URL, config.url.clone()),
            (USERNAME, config.username.clone()),
            (GIST_ID, config.gist_id.clone()),
        ] {
            self.sync_ui.inputs[index].update(cx, |input, cx| input.set_value(value, window, cx));
        }
        self.sync_ui.config = config;
    }

    /// Save text fields and any newly typed credentials. Returns whether a
    /// credential was stored. Secret drafts are cleared after success only.
    fn apply_sync_fields(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<bool, String> {
        let mut config = self.read_sync_config(cx);
        let mut stored = false;
        let mut clear = Vec::new();

        match config.backend {
            SyncBackend::WebDav => {
                let webdav_password = self.sync_input_value(WEBDAV_PASSWORD, cx);
                if !webdav_password.is_empty() {
                    sync::store_password(&config.username, &webdav_password)?;
                    clear.push(WEBDAV_PASSWORD);
                    stored = true;
                }
                let webdav_passphrase = self.sync_input_value(WEBDAV_PASSPHRASE, cx);
                if !webdav_passphrase.is_empty() {
                    sync::store_passphrase(&config.username, &webdav_passphrase)?;
                    clear.push(WEBDAV_PASSPHRASE);
                    stored = true;
                }
            },
            SyncBackend::Gist => {
                let token = self.sync_input_value(GIST_TOKEN, cx);
                if !token.is_empty() {
                    crate::sync_gist::store_token(&token)?;
                    clear.push(GIST_TOKEN);
                    stored = true;
                }
                let gist_passphrase = self.sync_input_value(GIST_PASSPHRASE, cx);
                if !gist_passphrase.is_empty() {
                    crate::sync_gist::store_passphrase(&gist_passphrase)?;
                    clear.push(GIST_PASSPHRASE);
                    stored = true;
                }
                let secrets_passphrase = self.sync_input_value(GIST_SECRETS_PASSPHRASE, cx);
                if !secrets_passphrase.is_empty() {
                    crate::sync_gist::store_secrets_passphrase(&secrets_passphrase)?;
                    clear.push(GIST_SECRETS_PASSPHRASE);
                    stored = true;
                }
            },
        }

        config.allow_http = self.sync_ui.config.allow_http;
        config.save()?;
        for index in clear {
            self.sync_ui.inputs[index].update(cx, |input, cx| input.set_value("", window, cx));
        }
        self.sync_ui.config = config;
        Ok(stored)
    }

    fn save_sync_fields(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sync_ui.busy {
            return;
        }
        self.sync_ui.status = Some(match self.apply_sync_fields(window, cx) {
            Ok(true) => SyncStatus::CredentialSaved,
            Ok(false) => SyncStatus::Saved,
            Err(error) => SyncStatus::Message { text: error, error: true },
        });
        cx.notify();
    }

    fn set_sync_backend(&mut self, backend: SyncBackend, cx: &mut Context<Self>) {
        if self.sync_ui.busy || self.sync_ui.config.backend == backend {
            return;
        }
        self.sync_ui.config = self.read_sync_config(cx);
        self.sync_ui.config.backend = backend;
        self.sync_ui.status = Some(match self.sync_ui.config.save() {
            Ok(()) => SyncStatus::Saved,
            Err(error) => SyncStatus::Message { text: error, error: true },
        });
        cx.notify();
    }

    fn set_sync_toggle(&mut self, toggle: SyncToggle, value: bool, cx: &mut Context<Self>) {
        if self.sync_ui.busy {
            return;
        }
        self.sync_ui.config = self.read_sync_config(cx);
        if toggle == SyncToggle::PublicGist && gist_visibility_locked(&self.sync_ui.config.gist_id)
        {
            let language = crate::gpui_shell::config::ui_language(cx);
            self.sync_ui.status = Some(SyncStatus::Message {
                text: language.text(Message::SettingsSyncVisibilityLocked).to_owned(),
                error: true,
            });
            cx.notify();
            return;
        }
        match toggle {
            SyncToggle::AutoPull => self.sync_ui.config.auto_pull = value,
            SyncToggle::PublicGist => self.sync_ui.config.gist_public = value,
            SyncToggle::SyncCredentials => self.sync_ui.config.gist_secrets = value,
        }
        self.sync_ui.status = Some(match self.sync_ui.config.save() {
            Ok(()) => SyncStatus::Saved,
            Err(error) => SyncStatus::Message { text: error, error: true },
        });
        cx.notify();
    }

    fn run_sync_action(&mut self, action: SyncAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.sync_ui.busy {
            return;
        }
        if let Err(error) = self.apply_sync_fields(window, cx) {
            self.sync_ui.status = Some(SyncStatus::Message { text: error, error: true });
            cx.notify();
            return;
        }
        let config = self.sync_ui.config.clone();
        self.sync_ui.seq = self.sync_ui.seq.wrapping_add(1);
        let seq = self.sync_ui.seq;
        self.sync_ui.status = None;
        let (tx, rx) = futures::channel::oneshot::channel();
        let spawned =
            std::thread::Builder::new().name("pebrel-sync-action".into()).spawn(move || {
                let result = match action {
                    SyncAction::Push => SyncResult::Outcome(sync::push()),
                    SyncAction::Pull => SyncResult::Outcome(sync::pull()),
                    SyncAction::Check => SyncResult::Check(crate::sync_gist::inspect(&config)),
                    SyncAction::RemoveSecrets => SyncResult::Outcome(
                        crate::sync_gist::remove_remote_secrets(&config)
                            .map(|message| sync::SyncOutcome { message, history_changed: false }),
                    ),
                };
                let _ = tx.send(result);
            });
        if let Err(error) = spawned {
            let language = crate::gpui_shell::config::ui_language(cx);
            self.sync_ui.busy = false;
            self.sync_ui.status = Some(SyncStatus::Message {
                text: format!("{}：{error}", language.text(Message::SettingsSyncActionInterrupted)),
                error: true,
            });
            cx.notify();
            return;
        }
        self.sync_ui.busy = true;
        self.sync_ui.task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = match rx.await {
                Ok(result) => result,
                Err(_) => {
                    let _ = this.update_in(cx, |this, _window, cx| {
                        if seq != this.sync_ui.seq {
                            return;
                        }
                        this.sync_ui.busy = false;
                        let language = crate::gpui_shell::config::ui_language(cx);
                        this.sync_ui.status = Some(SyncStatus::Message {
                            text: language.text(Message::SettingsSyncActionInterrupted).to_owned(),
                            error: true,
                        });
                        cx.notify();
                    });
                    return;
                },
            };
            let _ = this.update_in(cx, |this, window, cx| {
                if seq != this.sync_ui.seq {
                    return;
                }
                this.sync_ui.busy = false;
                match result {
                    SyncResult::Outcome(Ok(outcome)) => {
                        this.sync_ui.status =
                            Some(SyncStatus::Message { text: outcome.message, error: false });
                        this.reload_sync_fields(window, cx);
                        cx.emit(SettingsPaneEvent::Changed);
                    },
                    SyncResult::Outcome(Err(error)) => {
                        this.sync_ui.status =
                            Some(SyncStatus::Message { text: error, error: true });
                    },
                    SyncResult::Check(Ok(inspection)) => {
                        this.sync_ui.status = Some(SyncStatus::Check(inspection));
                    },
                    SyncResult::Check(Err(error)) => {
                        this.sync_ui.status = Some(SyncStatus::CheckError(error));
                    },
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn confirm_remove_remote_secrets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sync_ui.busy {
            return;
        }
        let language = crate::gpui_shell::config::ui_language(cx);
        let pane = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let pane = pane.clone();
            confirm_dialog(
                dialog,
                window,
                language.text(Message::SettingsSyncRemoveRemoteSecrets),
                language.text(Message::SettingsSyncRemoveRemoteSecretsConfirm),
                language.text(Message::SettingsSyncRemoveRemoteSecrets),
                language.text(Message::CommonCancel),
                ButtonVariant::Danger,
            )
            .on_ok(move |_, window, cx| {
                let _ = pane.update(cx, |this, cx| {
                    this.run_sync_action(SyncAction::RemoveSecrets, window, cx);
                });
                true
            })
        });
        cx.notify();
    }

    fn sync_field_row(
        &self,
        label: &'static str,
        index: usize,
        _cx: &mut Context<Self>,
    ) -> gpui::Div {
        let label: SharedString = label.into();
        v_flex()
            .w_full()
            .gap(px(5.0))
            .child(div().text_size(px(13.0)).font_medium().child(label.clone()))
            .child(
                Input::new(&self.sync_ui.inputs[index])
                    .aria_label(label)
                    .text_size(px(13.0))
                    .h(px(32.0))
                    .disabled(self.sync_ui.busy),
            )
    }

    fn sync_toggle_row(
        &self,
        id: &'static str,
        label: &'static str,
        checked: bool,
        toggle: SyncToggle,
        enabled: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let switch = crate::gpui_shell::widgets::NebulaSwitch::new(id)
            .checked(checked)
            .disabled(self.sync_ui.busy || !enabled)
            .on_click(cx.listener(move |this, value: &bool, _window, cx| {
                this.set_sync_toggle(toggle, *value, cx);
            }));
        h_flex()
            .w_full()
            .min_h(px(34.0))
            .items_center()
            .justify_between()
            .gap_3()
            .child(div().text_size(px(13.0)).child(label))
            .child(div().debug_selector(move || format!("sync-switch-{id}")).child(switch))
    }

    fn sync_warning(&self, text: &'static str, error: bool, cx: &App) -> gpui::Div {
        div()
            .w_full()
            .text_size(px(11.5))
            .line_height(gpui::relative(1.5))
            .text_color(if error { cx.theme().danger } else { cx.theme().muted_foreground })
            .child(text)
    }

    fn sync_backend_button(
        &self,
        backend: SyncBackend,
        label: &'static str,
        active: bool,
        cx: &mut Context<Self>,
    ) -> Button {
        let id = match backend {
            SyncBackend::WebDav => "sync-backend-webdav",
            SyncBackend::Gist => "sync-backend-gist",
        };
        let button = Button::new(id)
            .label(label)
            .disabled(self.sync_ui.busy)
            .on_click(cx.listener(move |this, _, _, cx| this.set_sync_backend(backend, cx)));
        if active {
            button.primary().h(px(30.0)).px(px(12.0)).rounded(px(6.0)).text_size(px(12.0))
        } else {
            crate::gpui_shell::widgets::settings_button(button, true, cx)
                .h(px(30.0))
                .text_size(px(12.0))
        }
    }

    fn sync_action_button(
        &self,
        id: &'static str,
        label: &'static str,
        action: SyncAction,
        primary: bool,
        cx: &mut Context<Self>,
    ) -> Button {
        let button = Button::new(id).label(label).disabled(self.sync_ui.busy).on_click(
            cx.listener(move |this, _, window, cx| this.run_sync_action(action, window, cx)),
        );
        if primary {
            button.primary().h(px(32.0)).px(px(12.0)).rounded(px(6.0)).text_size(px(12.5))
        } else {
            crate::gpui_shell::widgets::settings_button(button, true, cx)
                .h(px(32.0))
                .text_size(px(12.5))
        }
    }

    pub(in crate::gpui_shell::settings_pane) fn section_sync(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let language = crate::gpui_shell::config::ui_language(cx);
        let backend = self.sync_ui.config.backend;
        let busy = self.sync_ui.busy;
        let gist_id = self.sync_input_value(GIST_ID, cx);
        let visibility_locked = gist_visibility_locked(&gist_id);
        let mut card = design::settings_card(cx).px(px(16.0)).py(px(14.0)).gap(px(12.0));
        card = card.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_medium()
                        .child(language.text(Message::SettingsSyncBackend)),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(self.sync_backend_button(
                            SyncBackend::WebDav,
                            "WebDAV",
                            backend == SyncBackend::WebDav,
                            cx,
                        ))
                        .child(self.sync_backend_button(
                            SyncBackend::Gist,
                            "GitHub Gist",
                            backend == SyncBackend::Gist,
                            cx,
                        )),
                ),
        );
        match backend {
            SyncBackend::WebDav => {
                card = card
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncWebdavUrl),
                        URL,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::CommonUsername),
                        USERNAME,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::CommonPassword),
                        WEBDAV_PASSWORD,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncPassphrase),
                        WEBDAV_PASSPHRASE,
                        cx,
                    ));
            },
            SyncBackend::Gist => {
                card = card
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncGistId),
                        GIST_ID,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncGistToken),
                        GIST_TOKEN,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncPassphrase),
                        GIST_PASSPHRASE,
                        cx,
                    ))
                    .child(self.sync_field_row(
                        language.text(Message::SettingsSyncSecretsPassphrase),
                        GIST_SECRETS_PASSPHRASE,
                        cx,
                    ))
                    .child(self.sync_toggle_row(
                        "sync-public",
                        language.text(Message::SettingsSyncPublicGist),
                        self.sync_ui.config.gist_public,
                        SyncToggle::PublicGist,
                        !visibility_locked,
                        cx,
                    ))
                    .when(visibility_locked, |column| {
                        column.child(self.sync_warning(
                            language.text(Message::SettingsSyncVisibilityLocked),
                            false,
                            cx,
                        ))
                    })
                    .when(!visibility_locked && self.sync_ui.config.gist_public, |column| {
                        column.child(self.sync_warning(
                            language.text(Message::SettingsSyncPublicGistWarning),
                            true,
                            cx,
                        ))
                    })
                    .child(self.sync_toggle_row(
                        "sync-credentials",
                        language.text(Message::SettingsSyncSyncCredentials),
                        self.sync_ui.config.gist_secrets,
                        SyncToggle::SyncCredentials,
                        true,
                        cx,
                    ))
                    .child(self.sync_warning(
                        language.text(Message::SettingsSyncCredentialsWarning),
                        false,
                        cx,
                    ));
            },
        }
        card = card.child(self.sync_toggle_row(
            "sync-auto-pull",
            language.text(Message::SettingsSyncAutoPull),
            self.sync_ui.config.auto_pull,
            SyncToggle::AutoPull,
            true,
            cx,
        ));

        let save_button = Button::new("sync-save")
            .label(language.text(Message::CommonSave))
            .disabled(busy)
            .on_click(cx.listener(|this, _, window, cx| this.save_sync_fields(window, cx)));
        let save_button = crate::gpui_shell::widgets::settings_button(save_button, true, cx)
            .h(px(32.0))
            .text_size(px(12.5));
        let actions = h_flex()
            .w_full()
            .flex_wrap()
            .gap_2()
            .child(save_button)
            .child(self.sync_action_button(
                "sync-push",
                language.text(Message::SettingsSyncPush),
                SyncAction::Push,
                true,
                cx,
            ))
            .child(self.sync_action_button(
                "sync-pull",
                language.text(Message::SettingsSyncPull),
                SyncAction::Pull,
                false,
                cx,
            ))
            .when(backend == SyncBackend::Gist, |row| {
                row.child(self.sync_action_button(
                    "sync-check",
                    language.text(Message::SettingsSyncCheck),
                    SyncAction::Check,
                    false,
                    cx,
                ))
            })
            .when(
                backend == SyncBackend::Gist
                    && visibility_locked
                    && !self.sync_ui.config.gist_secrets,
                |row| {
                    let remove = Button::new("sync-remove-secrets")
                        .label(language.text(Message::SettingsSyncRemoveRemoteSecrets))
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_remove_remote_secrets(window, cx);
                        }));
                    row.child(
                        crate::gpui_shell::widgets::settings_button(remove, true, cx)
                            .h(px(32.0))
                            .text_size(px(12.5)),
                    )
                },
            );

        let mut page = v_flex()
            .w_full()
            .max_w(px(700.0))
            .gap(px(16.0))
            .text_size(px(13.0))
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(18.0))
                            .font_semibold()
                            .child(language.text(Message::SettingsSyncTitle)),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .line_height(gpui::relative(1.6))
                            .text_color(cx.theme().muted_foreground)
                            .child(language.text(Message::SettingsSyncIntro)),
                    ),
            )
            .child(card.child(actions));
        if let Some(status) = &self.sync_ui.status {
            let (title, detail) = status.lines(language);
            let color =
                if status.is_error() { cx.theme().danger } else { cx.theme().muted_foreground };
            page = page.child(
                v_flex()
                    .w_full()
                    .gap(px(4.0))
                    .child(div().text_size(px(13.0)).text_color(color).child(title))
                    .when_some(detail, |column, detail| {
                        column.child(
                            div()
                                .text_size(px(11.5))
                                .line_height(gpui::relative(1.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(detail),
                        )
                    }),
            );
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::gist_visibility_locked;

    #[test]
    fn gist_visibility_is_only_editable_before_a_gist_exists() {
        assert!(!gist_visibility_locked(""));
        assert!(!gist_visibility_locked("  "));
        assert!(gist_visibility_locked("gist-123"));
    }
}
