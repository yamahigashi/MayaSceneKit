use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use super::{
    super::*,
    background::{
        DialogCandidate, PathTaskKind, find_missing_path_file_hits, prepare_search_values,
        spawn_path_background,
    },
    helpers::{
        effective_path_value_for_entry, missing_path_entry_file_name,
        path_value_edit_supported_for_entry, shared_workspace_root_for_targets,
    },
    normalize_path_edit_targets,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::gui) struct MissingPathSearchTarget {
    row_id: u64,
    entry_index: usize,
    before_value: String,
    pub(super) file_name: String,
    pub(super) workspace_root: Option<PathBuf>,
    pub(super) style: ScenePathValueStyle,
}

pub(in crate::gui) fn path_search_hit_key(file_name: &str) -> String {
    file_name.to_ascii_lowercase()
}

impl GuiShell {
    pub(in crate::gui) fn search_missing_path_files(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.path_search_in_flight {
            self.status_message = Some(BannerMessage::Raw(
                self.i18n().text("banner.path_search_in_progress"),
            ));
            cx.notify();
            return;
        }

        let search_targets = self.missing_path_search_targets(&edit_targets);
        if search_targets.is_empty() {
            return;
        }

        let initial_directory = self.path_search_initial_directory(&edit_targets, &search_targets);
        let probe = self.probe_dialog_candidates(initial_directory, cx);
        let prompt = self.i18n().text("action.search_missing_files");
        let view = cx.entity();
        self.begin_file_dialog_ui_block(cx);

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let initial_directory = probe.await;
                    let Ok(response) = async_cx.update_window_entity(&view, |_, _, cx| {
                        cx.prompt_for_paths(PathPromptOptions {
                            files: false,
                            directories: true,
                            multiple: false,
                            initial_directory,
                            prompt: Some(prompt.into()),
                        })
                    }) else {
                        return;
                    };
                    match response.await {
                        Ok(Ok(Some(paths))) => {
                            let selected_folder = paths.into_iter().next();
                            let Some(selected_folder) = selected_folder else {
                                let _ = async_cx.update_window_entity(
                                    &view,
                                    |shell: &mut GuiShell,
                                     window: &mut Window,
                                     cx: &mut Context<GuiShell>| {
                                        shell.schedule_file_dialog_ui_unblock(window, cx);
                                    },
                                );
                                return;
                            };

                            let state = async_cx
                                .update_window_entity(
                                    &view,
                                    |shell: &mut GuiShell,
                                     window: &mut Window,
                                     cx: &mut Context<GuiShell>| {
                                        if shell.path_search_in_flight {
                                            shell.schedule_file_dialog_ui_unblock(window, cx);
                                            return None;
                                        }
                                        shell.path_search_in_flight = true;
                                        shell.status_message = Some(BannerMessage::Raw(
                                            shell.i18n().text("banner.path_search_in_progress"),
                                        ));
                                        shell.schedule_file_dialog_ui_unblock(window, cx);
                                        cx.notify();
                                        Some(shell.state.clone())
                                    },
                                )
                                .ok()
                                .flatten();

                            let Some(state) = state else {
                                return;
                            };
                            let wanted = search_targets
                                .iter()
                                .map(|target| target.file_name.clone())
                                .collect::<BTreeSet<_>>();
                            let started_at = Instant::now();
                            let prepared =
                                spawn_path_background(&executor, PathTaskKind::SearchWalk, {
                                    let selected_folder = selected_folder.clone();
                                    move || {
                                        let hits = find_missing_path_file_hits(
                                            &selected_folder,
                                            &wanted,
                                            &state,
                                        );
                                        prepare_search_values(search_targets, hits)
                                    }
                                })
                                .await;
                            let elapsed = started_at.elapsed();

                            let _ = async_cx.update_window_entity(
                                &view,
                                move |shell: &mut GuiShell,
                                      window: &mut Window,
                                      cx: &mut Context<GuiShell>| {
                                    shell.path_search_in_flight = false;
                                    shell.apply_prepared_search_values(
                                        prepared,
                                        selected_folder,
                                        elapsed,
                                        window,
                                        cx,
                                    );
                                },
                            );
                        }
                        Ok(Ok(None)) => {
                            let _ = async_cx.update_window_entity(
                                &view,
                                |shell: &mut GuiShell,
                                 window: &mut Window,
                                 cx: &mut Context<GuiShell>| {
                                    shell.schedule_file_dialog_ui_unblock(window, cx);
                                },
                            );
                        }
                        Ok(Err(err)) => {
                            let message = err.to_string();
                            let _ = async_cx.update_window_entity(
                                &view,
                                move |shell: &mut GuiShell,
                                      window: &mut Window,
                                      cx: &mut Context<GuiShell>| {
                                    shell.status_message = Some(BannerMessage::Raw(message));
                                    shell.schedule_file_dialog_ui_unblock(window, cx);
                                    cx.notify();
                                },
                            );
                        }
                        Err(err) => {
                            let message = format!("Folder selection failed: {err}");
                            let _ = async_cx.update_window_entity(
                                &view,
                                move |shell: &mut GuiShell,
                                      window: &mut Window,
                                      cx: &mut Context<GuiShell>| {
                                    shell.status_message = Some(BannerMessage::Raw(message));
                                    shell.schedule_file_dialog_ui_unblock(window, cx);
                                    cx.notify();
                                },
                            );
                        }
                    }
                }
            })
            .detach();
    }

    pub(in crate::gui) fn missing_path_search_targets(
        &self,
        edit_targets: &PathEditTargets,
    ) -> Vec<MissingPathSearchTarget> {
        normalize_path_edit_targets(edit_targets.clone())
            .into_iter()
            .filter_map(|(row_id, entry_index)| {
                let row = self.rows.iter().find(|row| row.id == row_id)?;
                if !path_value_edit_supported_for_entry(row, entry_index) {
                    return None;
                }
                let before_value = effective_path_value_for_entry(row, entry_index)?;
                Some(MissingPathSearchTarget {
                    workspace_root: row.scene_workspace_root.clone(),
                    style: Self::path_write_back_style(row, entry_index, &before_value),
                    row_id,
                    entry_index,
                    before_value,
                    file_name: missing_path_entry_file_name(row, entry_index)?,
                })
            })
            .collect()
    }

    fn path_search_initial_directory(
        &self,
        edit_targets: &PathEditTargets,
        search_targets: &[MissingPathSearchTarget],
    ) -> Vec<DialogCandidate> {
        let root = shared_workspace_root_for_targets(&self.rows, edit_targets).or_else(|| {
            let targets = search_targets
                .iter()
                .map(|target| (target.row_id, target.entry_index))
                .collect();
            shared_workspace_root_for_targets(&self.rows, &targets)
        });
        let scene_dir = search_targets
            .first()
            .and_then(|target| self.index_of_row_id(target.row_id))
            .and_then(|i| self.rows[i].path.parent())
            .map(Path::to_path_buf);
        root.into_iter()
            .chain(scene_dir)
            .map(DialogCandidate::Directory)
            .collect()
    }

    #[cfg(test)]
    pub(in crate::gui) fn apply_missing_path_file_hits(
        &mut self,
        targets: Vec<MissingPathSearchTarget>,
        search_root: PathBuf,
        hits: BTreeMap<String, PathBuf>,
        elapsed: Duration,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_prepared_search_values(
            prepare_search_values(targets, hits),
            search_root,
            elapsed,
            window,
            cx,
        );
    }

    fn apply_prepared_search_values(
        &mut self,
        targets: Vec<(MissingPathSearchTarget, Option<String>)>,
        search_root: PathBuf,
        elapsed: Duration,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let row_ids = targets.iter().map(|(target, _)| target.row_id).collect();
        self.with_mutation_targets(row_ids, RowMutation::PathEdit, cx, |shell, indices, cx| {
            let accepted = shell
                .row_ids_for_indices(&indices)
                .into_iter()
                .collect::<BTreeSet<_>>();
            let targets = targets
                .into_iter()
                .filter(|(target, _)| accepted.contains(&target.row_id))
                .collect::<Vec<_>>();

            let total = targets.len();
            if total == 0 {
                return;
            }

            let mut row_targets = BTreeMap::<usize, BTreeMap<usize, String>>::new();
            for (target, value) in targets {
                let Some(next_value) = value else {
                    continue;
                };
                let Some(row_index) = shell.index_of_row_id(target.row_id) else {
                    continue;
                };
                let Some(row) = shell.rows.get(row_index) else {
                    continue;
                };
                if !path_value_edit_supported_for_entry(row, target.entry_index) {
                    continue;
                }
                let Some(current_value) = effective_path_value_for_entry(row, target.entry_index)
                else {
                    continue;
                };
                if current_value != target.before_value {
                    continue;
                }
                if missing_path_entry_file_name(row, target.entry_index).as_deref()
                    != Some(target.file_name.as_str())
                {
                    continue;
                }

                if next_value == current_value {
                    continue;
                }
                row_targets
                    .entry(row_index)
                    .or_default()
                    .insert(target.entry_index, next_value);
            }

            let found = row_targets.values().map(BTreeMap::len).sum::<usize>();
            if row_targets.is_empty() {
                shell.status_message = Some(BannerMessage::Raw(shell.i18n().format(
                    "banner.path_search_no_hits",
                    &[("total", total.to_string())],
                )));
                shell.record_job(
                    "path-search",
                    search_root,
                    None,
                    format!(
                        "0/{total} path(s) staged in {}",
                        format_elapsed_seconds(elapsed)
                    ),
                    false,
                );
                shell.persist();
                cx.notify();
                return;
            }

            let planned_edits = row_targets
                .into_iter()
                .map(|(row_index, overrides)| {
                    let mut next_overrides = shell.rows[row_index].staged.overrides().clone();
                    for (entry_index, next_value) in overrides {
                        next_overrides.insert(entry_index, next_value);
                    }
                    (row_index, next_overrides)
                })
                .filter(|(row_index, next_overrides)| {
                    shell.rows[*row_index].staged.overrides() != next_overrides
                })
                .collect::<Vec<_>>();

            if planned_edits.is_empty() {
                shell.status_message = Some(BannerMessage::Raw(shell.i18n().format(
                    "banner.path_search_no_hits",
                    &[("total", total.to_string())],
                )));
                shell.record_job(
                    "path-search",
                    search_root,
                    None,
                    format!(
                        "0/{total} path(s) staged in {}",
                        format_elapsed_seconds(elapsed)
                    ),
                    false,
                );
                shell.persist();
                cx.notify();
                return;
            }

            if let Err(err) = shell.apply_path_override_updates(planned_edits, window, cx) {
                shell.status_message = Some(BannerMessage::InlinePathEditFailed(err));
                return;
            }

            shell.status_message = Some(BannerMessage::Raw(shell.i18n().format(
                "banner.path_search_completed",
                &[("found", found.to_string()), ("total", total.to_string())],
            )));
            shell.record_job(
                "path-search",
                search_root,
                None,
                format!(
                    "{found}/{total} path(s) staged in {}",
                    format_elapsed_seconds(elapsed)
                ),
                false,
            );
            shell.refresh_file_table(cx);
            shell.persist();
            cx.notify();
        });
    }
}
