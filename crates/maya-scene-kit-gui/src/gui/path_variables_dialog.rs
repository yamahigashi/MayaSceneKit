use super::*;
use crate::model::PersistedPathVariable::{self, Environment, Fixed};

pub(super) struct VariableDraft {
    pub(super) name: Entity<InputState>,
    pub(super) value: Entity<InputState>,
    pub(super) environment: bool,
}

impl VariableDraft {
    fn entry(&self, cx: &App) -> PersistedPathVariable {
        let name = self.name.read(cx).value().to_string();
        if self.environment {
            Environment { name }
        } else {
            Fixed {
                name,
                value: self.value.read(cx).value().to_string(),
            }
        }
    }
}

pub(super) fn draft_errors(entries: &[PersistedPathVariable]) -> Vec<ScenePathVariableError> {
    auto_analyze::build_path_variables(entries, cfg!(windows), |_| None).1
}

impl GuiShell {
    pub(super) fn refresh_variable_settings(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let read = self.variable_reader;
        let values = std::cell::RefCell::new(BTreeMap::new());
        self.apply_path_variables(
            self.variable_user_folder,
            |name| {
                let value = read(name)?;
                values
                    .borrow_mut()
                    .insert(name.to_owned(), value.to_string_lossy().into_owned());
                Some(value)
            },
            window,
            cx,
        );
        self.variable_environment = values.into_inner();
    }

    pub(super) fn variable_disabled_notice(&self) -> Option<String> {
        (!self.variable_user_folder)
            .then(|| self.i18n().text("banner.path_variables_current_folder"))
    }

    pub(super) fn add_variable_draft(
        &mut self,
        name: &str,
        value: &str,
        environment: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let i18n = self.i18n();
        let mut input = |text: &str, key| {
            let entity = cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(text.to_owned())
                    .placeholder(i18n.text(key))
            });
            cx.subscribe(&entity, |_, _, _: &InputEvent, cx| cx.notify())
                .detach();
            entity
        };
        let row = VariableDraft {
            name: input(name, "label.variable_name"),
            value: input(value, "label.variable_fixed"),
            environment,
        };
        self.variable_dialog
            .as_mut()
            .expect("open variable dialog")
            .push(row);
        cx.notify();
    }

    pub(super) fn open_variable_dialog(
        &mut self,
        names: &[String],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if window.has_active_dialog(cx) {
            return;
        }
        self.variable_dialog = Some(Vec::new());
        let mut saved = BTreeSet::new();
        let key = |name: &str| {
            if cfg!(windows) {
                name.to_ascii_lowercase()
            } else {
                name.to_owned()
            }
        };
        for entry in self.state.path_variables.clone() {
            let (name, value, environment) = match entry {
                Environment { name } => (name, String::new(), true),
                Fixed { name, value } => (name, value, false),
            };
            saved.insert(key(&name));
            self.add_variable_draft(&name, &value, environment, window, cx);
        }
        for name in names {
            if saved.insert(key(name)) {
                self.add_variable_draft(name, "", false, window, cx);
            }
        }
        let view = cx.entity();
        window.open_dialog(cx, move |dialog, _, cx| render_dialog(dialog, &view, cx));
        cx.notify();
    }

    pub(super) fn cancel_variable_dialog(&mut self, cx: &mut Context<Self>) {
        self.variable_dialog = None;
        cx.notify();
    }

    pub(super) fn save_variable_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(rows) = &self.variable_dialog else {
            return false;
        };
        let entries = rows.iter().map(|row| row.entry(cx)).collect::<Vec<_>>();
        if !draft_errors(&entries).is_empty() {
            return false;
        }
        self.state.path_variables = entries;
        self.refresh_variable_settings(window, cx);
        self.schedule_persist_flush(window, cx, false);
        self.cancel_variable_dialog(cx);
        true
    }
}

fn render_dialog(dialog: Dialog, view: &Entity<GuiShell>, cx: &mut App) -> Dialog {
    let shell = view.read(cx);
    let i18n = shell.i18n();
    let mut body = div()
        .max_h(px(420.))
        .overflow_y_scrollbar()
        .flex()
        .flex_col()
        .gap_2();
    if let Some(notice) = shell.variable_disabled_notice() {
        body = body.child(notice);
    }
    body = body.child(i18n.text("dialog.variable_hint"));
    let mut entries = Vec::new();
    for (index, row) in shell.variable_dialog.iter().flatten().enumerate() {
        let entry = row.entry(cx);
        let mut line = div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().flex_1().child(Input::new(&row.name).small()));
        if let Environment { name } = &entry {
            if shell.variable_user_folder
                && shell.path_variable_problems.is_empty()
                && shell.state.path_variables.contains(&entry)
            {
                line = line.child(
                    shell
                        .variable_environment
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| i18n.text("label.variable_unset")),
                );
            }
        } else {
            line = line.child(div().flex_1().child(Input::new(&row.value).small()));
        }
        entries.push(entry);
        let toggle = view.clone();
        let remove = view.clone();
        line = line
            .child(
                Button::new(("variable-source", index))
                    .label(i18n.text(if row.environment {
                        "label.variable_environment"
                    } else {
                        "label.variable_fixed"
                    }))
                    .on_click(move |_, _, cx| {
                        toggle.update(cx, |shell, cx| {
                            if let Some(row) = shell
                                .variable_dialog
                                .as_mut()
                                .and_then(|rows| rows.get_mut(index))
                            {
                                row.environment = !row.environment;
                            }
                            cx.notify();
                        });
                    }),
            )
            .child(
                Button::new(("variable-remove", index))
                    .label(i18n.text("action.remove"))
                    .on_click(move |_, _, cx| {
                        remove.update(cx, |shell, cx| {
                            if let Some(rows) = &mut shell.variable_dialog {
                                rows.remove(index);
                            }
                            cx.notify();
                        });
                    }),
            );
        body = body.child(line);
    }
    let errors = draft_errors(&entries);
    let valid = errors.is_empty();
    for error in errors {
        let (key, name) = match error {
            ScenePathVariableError::InvalidName(n) => ("label.path_variable_invalid_name", n),
            ScenePathVariableError::EmptyValue(n) => ("label.path_variable_empty_value", n),
            ScenePathVariableError::NulValue(n) => ("label.path_variable_nul_value", n),
            ScenePathVariableError::NestedVariable(n) => ("label.path_variable_nested_value", n),
            ScenePathVariableError::DuplicateName(n) => ("label.path_variable_duplicate", n),
        };
        body = body.child(i18n.format(key, &[("name", name)]));
    }
    let add = view.clone();
    let cancel = view.clone();
    let save = view.clone();
    let close = view.clone();
    dialog
        .title(i18n.text("settings.path_variables"))
        .width(px(720.))
        .overlay_closable(false)
        .on_cancel(move |_, _, cx| {
            close.update(cx, |shell, cx| shell.cancel_variable_dialog(cx));
            true
        })
        .child(body)
        .child(
            Button::new("variable-add")
                .label(i18n.text("action.add"))
                .on_click(move |_, window, cx| {
                    add.update(cx, |shell, cx| {
                        shell.add_variable_draft("", "", false, window, cx)
                    })
                }),
        )
        .footer(move |_, _, _, _| {
            let cancel = cancel.clone();
            let save = save.clone();
            vec![
                Button::new("variable-cancel")
                    .label(i18n.text("action.cancel"))
                    .on_click(move |_, window, cx| {
                        cancel.update(cx, |shell, cx| shell.cancel_variable_dialog(cx));
                        window.close_dialog(cx);
                    })
                    .into_any_element(),
                Button::new("variable-save")
                    .label(i18n.text("action.apply"))
                    .disabled(!valid)
                    .on_click(move |_, window, cx| {
                        if save.update(cx, |shell, cx| shell.save_variable_dialog(window, cx)) {
                            window.close_dialog(cx);
                        }
                    })
                    .into_any_element(),
            ]
        })
}
