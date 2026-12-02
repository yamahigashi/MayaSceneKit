use background::{DialogCandidate, PathTaskKind, spawn_path_background};
use maya_scene_kit_edit::scene::OperationMode;
use maya_scene_kit_observe::scene::{scene_path_literal_style, scene_path_value_style};

use super::*;

pub(super) mod background;
mod clipboard;
mod collect;
mod collect_dialog;
mod helpers;
mod search;
mod table_state;

#[cfg(test)]
pub(super) use background::collect_target_files;
#[cfg(test)]
pub(super) use background::find_missing_path_file_hits;
pub(super) use clipboard::*;
pub(super) use collect::*;
pub(super) use helpers::*;
#[cfg(test)]
pub(super) use search::path_search_hit_key;

impl GuiShell {
    pub(super) fn current_path_value(&self, row: &SceneRow, entry_index: usize) -> Option<String> {
        let report = row.display_paths_report()?;
        let entry = report.entries.get(entry_index)?;
        Some(
            row.staged
                .overrides()
                .get(&entry_index)
                .cloned()
                .unwrap_or_else(|| entry.value.clone()),
        )
    }

    fn path_write_back_style(row: &SceneRow, index: usize, value: &str) -> ScenePathValueStyle {
        let style = match row.path_entry_state(index) {
            PathEntryState::Known(entry) => entry.resolution.style,
            PathEntryState::Pending => scene_path_value_style(value),
        };
        match style {
            ScenePathValueStyle::Variable => scene_path_literal_style(value),
            style => style,
        }
    }

    pub(in crate::gui) fn probe_dialog_directory(
        &mut self,
        directory: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) -> gpui::Task<Option<PathBuf>> {
        self.probe_dialog_candidates(
            directory
                .into_iter()
                .map(DialogCandidate::Directory)
                .collect(),
            cx,
        )
    }

    fn probe_dialog_candidates(
        &mut self,
        candidates: Vec<DialogCandidate>,
        cx: &mut Context<Self>,
    ) -> gpui::Task<Option<PathBuf>> {
        const PATH_DIALOG_PROBE_LIMIT: Duration = Duration::from_millis(200);
        if candidates.is_empty() || self.path_resolution_refresh_state.dialog_probe_in_flight {
            return gpui::Task::ready(None);
        }
        self.path_resolution_refresh_state.dialog_probe_in_flight = true;
        let work = spawn_path_background(
            cx.background_executor(),
            PathTaskKind::DialogProbe,
            move || background::probe_dialog_directory(candidates),
        );
        let mut answer = cx.spawn(async move |view, cx| {
            let directory = work.await;
            let _ = view.update(cx, |shell, _| {
                shell.path_resolution_refresh_state.dialog_probe_in_flight = false
            });
            directory
        });
        let mut timer = cx.background_executor().timer(PATH_DIALOG_PROBE_LIMIT);
        cx.spawn(async move |_, _| {
            use std::{future::Future, pin::Pin, task::Poll};
            let result = std::future::poll_fn(|cx| {
                if let Poll::Ready(directory) = Pin::new(&mut answer).poll(cx) {
                    return Poll::Ready(Some(directory));
                }
                Pin::new(&mut timer).poll(cx).map(|()| None)
            })
            .await;
            match result {
                Some(directory) => directory,
                None => {
                    answer.detach();
                    None
                }
            }
        })
    }

    fn apply_selected_path_edit_file(
        &mut self,
        edit_targets: PathEditTargets,
        selected_path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_path_mutations(edit_targets, cx, |shell, targets, cx| {
            if !path_value_edit_supported_for_edit_targets(&shell.rows, &targets) {
                return;
            }
            let before: BTreeMap<_, _> = targets
                .iter()
                .filter_map(|&(id, index)| {
                    let row = &shell.rows[shell.index_of_row_id(id)?];
                    Some(((id, index), shell.current_path_value(row, index)?))
                })
                .collect();
            let Some(&(id, index)) = targets.first() else {
                return;
            };
            let Some((row, value)) = shell.index_of_row_id(id).zip(before.get(&(id, index))) else {
                return;
            };
            let style = Self::path_write_back_style(&shell.rows[row], index, value);
            let root = shared_workspace_root_for_targets(&shell.rows, &targets);
            let work =
                background::pick_file_value(cx.background_executor(), selected_path, root, style);
            let view = cx.entity();
            window
                .spawn(cx, async move |cx| {
                    let next_value = work.await;
                    let _ = cx.update_window_entity(&view, |shell, window, cx| {
                        shell.stage_selected_path_value(before, next_value, window, cx);
                    });
                })
                .detach();
        });
    }

    fn stage_selected_path_value(
        &mut self,
        before: BTreeMap<(u64, usize), String>,
        next_value: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_path_mutations(
            before.keys().copied().collect(),
            cx,
            |shell, targets, cx| {
                let mut planned = BTreeMap::new();
                for (id, index) in targets {
                    let Some(row_index) = shell.index_of_row_id(id) else {
                        continue;
                    };
                    let row = &shell.rows[row_index];
                    if !path_value_edit_supported_for_entry(row, index) {
                        continue;
                    }
                    let expected = &before[&(id, index)];
                    if shell.current_path_value(row, index).as_ref() != Some(expected) {
                        continue;
                    }
                    let overrides = planned
                        .entry(row_index)
                        .or_insert_with(|| row.staged.overrides().clone());
                    if expected == &next_value {
                        overrides.remove(&index);
                    } else {
                        overrides.insert(index, next_value.clone());
                    }
                }
                if planned.is_empty() {
                    return;
                }
                let planned_edits = planned.into_iter().collect();

                if shell
                    .apply_path_override_updates(planned_edits, window, cx)
                    .is_err()
                {
                    return;
                }

                shell.cancel_path_edit(window, cx);
                shell.refresh_file_table(cx);
                shell.persist();
            },
        );
    }

    fn open_path_edit_file_dialog(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if edit_targets.is_empty() {
            return;
        }
        let prompt = self.i18n().text("action.select_file");
        let initial_directory = self.path_edit_initial_directory(&edit_targets);
        let probe = self.probe_dialog_candidates(initial_directory, cx);
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let mut async_cx = cx.clone();
                async move {
                    let initial_directory = probe.await;
                    let Ok(response) = async_cx.update_window_entity(&view, |_, _, cx| {
                        cx.prompt_for_paths(PathPromptOptions {
                            files: true,
                            directories: false,
                            multiple: false,
                            initial_directory,
                            prompt: Some(prompt.into()),
                        })
                    }) else {
                        return;
                    };
                    match response.await {
                        Ok(Ok(Some(paths))) => {
                            let selected_path = paths.into_iter().next();
                            let _ = async_cx.update_window_entity(
                                &view,
                                move |shell: &mut GuiShell,
                                      window: &mut Window,
                                      cx: &mut Context<GuiShell>| {
                                    if let Some(selected_path) = selected_path {
                                        shell.apply_selected_path_edit_file(
                                            edit_targets.clone(),
                                            selected_path,
                                            window,
                                            cx,
                                        );
                                    }
                                    shell.schedule_file_dialog_ui_unblock(window, cx);
                                },
                            );
                        }
                        Ok(Ok(None)) => {
                            let _ = async_cx.update_window_entity(
                                &view,
                                move |shell: &mut GuiShell,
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
                    }
                }
            })
            .detach();
    }

    fn path_edit_initial_directory(&self, edit_targets: &PathEditTargets) -> Vec<DialogCandidate> {
        let Some(&(id, index)) = edit_targets.first() else {
            return Vec::new();
        };
        let Some(row) = self.index_of_row_id(id).map(|i| &self.rows[i]) else {
            return Vec::new();
        };
        let file = match row.path_entry_state(index) {
            PathEntryState::Known(entry) => entry
                .resolution
                .resolved_path
                .clone()
                .map(DialogCandidate::FileParent),
            PathEntryState::Pending => self.current_path_value(row, index).map(|value| {
                DialogCandidate::ResolveFileParent {
                    scene: row.path.clone(),
                    root: row.scene_workspace_root.clone(),
                    value,
                    index,
                }
            }),
        };
        file.into_iter()
            .chain(
                row.scene_workspace_root
                    .clone()
                    .map(DialogCandidate::Directory),
            )
            .collect()
    }

    pub(super) fn select_path_edit_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(edit_targets) = self.active_path_edit.clone() else {
            return;
        };
        if !path_value_input_supported_for_edit_targets(&self.rows, &edit_targets) {
            return;
        }
        let view = cx.entity();
        self.begin_file_dialog_ui_block(cx);
        window.defer(cx, move |window, cx| {
            view.update(cx, |shell, cx| {
                shell.open_path_edit_file_dialog(edit_targets.clone(), window, cx);
            });
        });
    }

    pub(super) fn spawn_replace_artifact_refresh(
        &mut self,
        row_id: u64,
        revision: u64,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            return;
        };
        let Some(row) = self.rows.get(index) else {
            return;
        };
        let Some(report) = row.display_paths_report().cloned() else {
            return;
        };
        let Some(overrides) = replace_overrides_for_row(row) else {
            return;
        };
        if overrides.is_empty() {
            return;
        }

        let options = self.scene_materialize_options(OperationMode::Forensic);
        let work = spawn_path_background(
            cx.background_executor(),
            PathTaskKind::EditCheck,
            move || {
                stage_replace_scene_paths_with_overrides_in_report_with_options(
                    &report, &overrides, &options,
                )
            },
        );
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |shell, cx| {
                shell.apply_replace_artifact_result(row_id, revision, result, cx);
                shell.refresh_file_table(cx);
            });
        })
        .detach();
    }

    pub(super) fn apply_replace_artifact_result(
        &mut self,
        row_id: u64,
        revision: u64,
        result: Result<PathReplaceStageResult, SceneToolError>,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            self.admit_mutation(row_id, RowMutation::ReplaceArtifact, cx);
            return;
        };
        let row = &self.rows[index];
        if row.replace_generation != revision
            || !matches!(row.staged, Staged::Replace { .. })
            || row.staged.overrides().is_empty()
        {
            return;
        }
        if !self.admit_mutation(row_id, RowMutation::ReplaceArtifact, cx) {
            return;
        }
        let pending = self.rows[index].unchecked_replace_edits.is_pending();
        if pending {
            if let Err(error) = &result {
                let unchecked = self.rows[index].reject_replace_check();
                self.discard_unchecked_replace_history(row_id, &unchecked);
                self.request_path_resolution_refresh(row_id, cx);
                if !self.reject_changed_report_source(row_id, error, cx) {
                    let message = error.to_string();
                    self.rows[index].status = FileStatus::Error(message.clone());
                    self.status_message = Some(BannerMessage::InlinePathEditFailed(message));
                }
                cx.notify();
                return;
            }
            self.rows[index].confirm_replace_check();
        }
        if let Err(error) = &result
            && self.reject_changed_report_source(row_id, error, cx)
        {
            return;
        }
        let row = &mut self.rows[index];
        let Staged::Replace {
            preview, artifact, ..
        } = &mut row.staged
        else {
            return;
        };
        match result {
            Ok(staged) => {
                let summary = replace_skip_summary(Some(&staged.changes));
                let job = pending.then(|| {
                    let mut message = format!("{} match(es) staged", staged.preview.matched_count);
                    if staged.preview.applied_count != staged.preview.matched_count {
                        message.push_str(&format!(" ({} applied)", staged.preview.applied_count));
                    }
                    (row.path.clone(), message)
                });
                row.replace_changes = Some(staged.changes);
                *preview = Some(staged.preview);
                *artifact = Some(staged.artifact);
                row.replace_artifact_generation = Some(revision);
                if let Some((path, message)) = job {
                    self.record_job("replace-inline", path, None, message, false);
                }
                if let Some(summary) = summary {
                    self.report_edit_detail(summary);
                }
            }
            Err(error) => {
                let error = error.to_string();
                *artifact = None;
                row.status = FileStatus::Error(error.clone());
                row.replace_changes = None;
                row.replace_artifact_generation = None;
                self.report_edit_detail(error);
            }
        }
        cx.notify();
    }

    pub(super) fn context_path_targets(&self, edit_targets: &PathEditTargets) -> PathEditTargets {
        if self.selected_path_rows.contains(edit_targets) {
            normalize_path_edit_targets(
                self.selected_path_rows
                    .iter()
                    .flat_map(|targets| targets.iter().copied())
                    .collect(),
            )
        } else {
            normalize_path_edit_targets(edit_targets.clone())
        }
    }

    pub(super) fn context_undo_path_targets(
        &self,
        edit_targets: &PathEditTargets,
    ) -> PathEditTargets {
        self.context_path_targets(edit_targets)
    }

    pub(super) fn context_delete_owner_rows(
        &self,
        edit_targets: &PathEditTargets,
    ) -> Vec<PathEditTargets> {
        let rows = if self.selected_path_rows.contains(edit_targets) {
            self.selected_path_rows.iter().cloned().collect()
        } else {
            vec![edit_targets.clone()]
        };
        rows.into_iter()
            .map(normalize_path_edit_targets)
            .filter(|targets| !targets.is_empty())
            .collect()
    }

    pub(super) fn undo_context_path_targets(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            let edit_targets = normalize_path_edit_targets(edit_targets);
            if edit_targets.is_empty() {
                return;
            }

            let mut replace_targets = Vec::new();
            let mut delete_targets_by_row =
                BTreeMap::<usize, BTreeSet<PathOwnerDeleteTarget>>::new();
            for (row_id, entry_index) in edit_targets {
                let Some(row_index) = shell.index_of_row_id(row_id) else {
                    continue;
                };
                match &shell.rows[row_index].staged {
                    Staged::SceneEdits { .. } => {
                        if let Some(target) =
                            path_owner_delete_target_for_entry(&shell.rows[row_index], entry_index)
                                .filter(|target| {
                                    shell.rows[row_index]
                                        .staged
                                        .owner_delete()
                                        .targets
                                        .contains(target)
                                })
                        {
                            delete_targets_by_row
                                .entry(row_index)
                                .or_default()
                                .insert(target);
                        } else if shell.rows[row_index]
                            .staged
                            .overrides()
                            .contains_key(&entry_index)
                        {
                            replace_targets.push((row_id, entry_index));
                        }
                    }
                    _ if shell.rows[row_index]
                        .staged
                        .overrides()
                        .contains_key(&entry_index) =>
                    {
                        replace_targets.push((row_id, entry_index));
                    }
                    _ => {}
                }
            }

            let row_ids = replace_targets
                .iter()
                .map(|(row_id, _)| *row_id)
                .chain(
                    delete_targets_by_row
                        .keys()
                        .map(|index| shell.rows[*index].id),
                )
                .collect::<Vec<_>>();
            if !shell.admit_history_restore(row_ids, cx) {
                return;
            }
            if !replace_targets.is_empty() {
                shell.undo_path_edit_targets(replace_targets, window, cx);
            }
            if !delete_targets_by_row.is_empty() {
                shell.undo_staged_path_owner_delete_targets(delete_targets_by_row, window, cx);
            }
        })
    }

    pub(super) fn copy_path_target_files_to_clipboard(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let resolved_paths = resolved_target_file_paths_for_edit_targets(&self.rows, &edit_targets);
        if resolved_paths.is_empty() {
            return;
        }

        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let result =
                        executor
                            .spawn(async move {
                                copy_file_drop_paths_to_system_clipboard(&resolved_paths)
                            })
                            .await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        move |shell: &mut GuiShell,
                              _window: &mut Window,
                              cx: &mut Context<GuiShell>| {
                            if let Err(err) = result {
                                shell.status_message = Some(BannerMessage::Raw(err));
                            }
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn copy_file_rows_to_clipboard(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(paths) = build_file_operation_paths(&self.rows, row_id) else {
            return;
        };

        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let result = executor
                        .spawn(async move { copy_file_drop_paths_to_system_clipboard(&paths) })
                        .await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        move |shell: &mut GuiShell,
                              _window: &mut Window,
                              cx: &mut Context<GuiShell>| {
                            if let Err(err) = result {
                                shell.status_message = Some(BannerMessage::Raw(err));
                            }
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn reveal_file_rows_in_explorer(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(paths) = build_file_operation_paths(&self.rows, row_id) else {
            return;
        };

        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let result = executor
                        .spawn(async move { reveal_file_paths_in_system_file_manager(&paths) })
                        .await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        move |shell: &mut GuiShell,
                              _window: &mut Window,
                              cx: &mut Context<GuiShell>| {
                            if let Err(err) = result {
                                shell.status_message = Some(BannerMessage::Raw(err));
                            }
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn convert_path_targets_to_workspace_relative(
        &mut self,
        edit_targets: PathEditTargets,
        rewrite_mode: PathCollectRewriteMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.convert_path_targets(edit_targets, rewrite_mode, window, cx);
    }

    pub(super) fn convert_path_targets_to_absolute(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.convert_path_targets(edit_targets, PathCollectRewriteMode::Absolute, window, cx);
    }

    fn convert_path_targets(
        &mut self,
        targets: PathEditTargets,
        mode: PathCollectRewriteMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut values = BTreeMap::new();
        let mut pending = 0;
        let mut variables = 0;
        for (row_id, entry_index) in normalize_path_edit_targets(targets) {
            let Some(index) = self.index_of_row_id(row_id) else {
                continue;
            };
            match conversion_outcome(&self.rows[index], entry_index, mode) {
                ConversionOutcome::Convert(value) => {
                    values.insert((row_id, entry_index), value);
                }
                ConversionOutcome::Variable => variables += 1,
                ConversionOutcome::Pending => pending += 1,
                ConversionOutcome::Unchanged | ConversionOutcome::NotConvertible => {}
            }
        }
        let mut admitted = false;
        self.with_path_mutations(
            values.keys().copied().collect(),
            cx,
            |shell, targets, cx| {
                admitted = true;
                let mut planned = BTreeMap::new();
                for &(row_id, entry_index) in &targets {
                    let index = shell.index_of_row_id(row_id).expect("admitted path target");
                    planned
                        .entry(index)
                        .or_insert_with(|| shell.rows[index].staged.overrides().clone())
                        .insert(entry_index, values[&(row_id, entry_index)].clone());
                }
                if !planned.is_empty() {
                    if let Err(err) =
                        shell.apply_path_override_updates(planned.into_iter().collect(), window, cx)
                    {
                        shell.status_message = Some(BannerMessage::InlinePathEditFailed(err));
                        return;
                    }
                    shell.refresh_file_table(cx);
                    shell.persist();
                }
                if variables > 0 || pending > 0 {
                    let staged = targets
                        .iter()
                        .filter(|target| {
                            let (row_id, entry_index) = **target;
                            shell.index_of_row_id(row_id).is_some_and(|index| {
                                shell.rows[index].staged.overrides().get(&entry_index)
                                    == values.get(*target)
                            })
                        })
                        .count();
                    let banner = if variables > 0 {
                        BannerMessage::PathConversionVariables {
                            staged,
                            variables,
                            pending,
                        }
                    } else {
                        BannerMessage::PathConversionPending { staged, pending }
                    };
                    shell.merge_mutation_banner(banner);
                }
                cx.notify();
            },
        );
        if !admitted && variables > 0 {
            self.merge_mutation_banner(BannerMessage::PathConversionVariables {
                staged: 0,
                variables,
                pending,
            });
            cx.notify();
        }
    }

    fn collect_action_in_progress(&mut self, cx: &mut Context<Self>) -> bool {
        if self.path_search_in_flight {
            self.status_message = Some(BannerMessage::Raw(
                self.i18n().text("banner.path_search_in_progress"),
            ));
            cx.notify();
        }
        self.path_search_in_flight
    }

    pub(super) fn collect_path_targets_to_folder(
        &mut self,
        edit_targets: PathEditTargets,
        destination_folder: PathBuf,
        rewrite_mode: PathCollectRewriteMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.collect_action_in_progress(cx) {
            return;
        }
        let targets = normalize_path_edit_targets(edit_targets);
        if targets.is_empty() {
            return;
        }
        let Some(root) = shared_workspace_root_for_targets(&self.rows, &targets) else {
            self.status_message = Some(BannerMessage::Raw(
                self.i18n().text("banner.path_collect_requires_workspace"),
            ));
            cx.notify();
            return;
        };
        if !rewrite_mode.can_collect(&self.rows, &targets) {
            return;
        }
        let Some(sources) = targets
            .into_iter()
            .map(|(row_id, entry_index)| {
                let row = &self.rows[self.index_of_row_id(row_id)?];
                Some(background::CollectSource {
                    row_id,
                    entry_index,
                    value: self.current_path_value(row, entry_index)?,
                    path: resolved_target_file_path_for_entry(row, entry_index)?,
                })
            })
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        self.path_search_in_flight = true;
        let invalid = self.i18n().text("banner.path_collect_folder_invalid");
        let work =
            spawn_path_background(cx.background_executor(), PathTaskKind::Collect, move || {
                background::collect_files(sources, root, destination_folder, rewrite_mode, invalid)
            });
        let view = cx.entity();
        window
            .spawn(cx, async move |cx| {
                let result = work.await;
                let _ = cx.update_window_entity(&view, |shell, window, cx| {
                    shell.path_search_in_flight = false;
                    match result {
                        Ok(files) => shell.finish_collect(files, rewrite_mode, window, cx),
                        Err(error) => shell.status_message = Some(BannerMessage::Raw(error)),
                    }
                    cx.notify();
                });
            })
            .detach();
    }

    fn finish_collect(
        &mut self,
        files: background::CollectedFiles,
        mode: PathCollectRewriteMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut planned = BTreeMap::new();
        let mut skipped = 0;
        let mut attempted = Vec::new();
        if mode != PathCollectRewriteMode::CopyOnly {
            for (plan, expected) in files.entries {
                let Some(i) = self.index_of_row_id(plan.row_id) else {
                    skipped += 1;
                    continue;
                };
                let row = &self.rows[i];
                if !path_value_edit_supported_for_entry(row, plan.entry_index)
                    || self.current_path_value(row, plan.entry_index).as_ref() != Some(&expected)
                {
                    skipped += 1;
                    continue;
                }
                if plan.next_value == expected
                    && !row.staged.overrides().contains_key(&plan.entry_index)
                {
                    continue;
                }
                let overrides = planned
                    .entry(i)
                    .or_insert_with(|| row.staged.overrides().clone());
                if plan.next_value == expected {
                    overrides.remove(&plan.entry_index);
                } else {
                    overrides.insert(plan.entry_index, plan.next_value);
                }
                attempted.push((
                    i,
                    plan.entry_index,
                    row.staged.overrides().get(&plan.entry_index).cloned(),
                ));
            }
        }
        let mut apply_reported_error = false;
        if !planned.is_empty() {
            match self.apply_path_override_updates(planned.into_iter().collect(), window, cx) {
                Ok(skipped_rows) => apply_reported_error = skipped_rows > 0,
                Err(error) => {
                    self.status_message = Some(BannerMessage::InlinePathEditFailed(error));
                    return;
                }
            }
            self.refresh_file_table(cx);
        }
        let staged = attempted
            .iter()
            .filter(|(row, index, previous)| {
                self.rows[*row].staged.overrides().get(index) != previous.as_ref()
            })
            .count();
        skipped += attempted.len() - staged;
        let copied = files.result.copied;
        let reused = files.result.reused;
        let mut summary = format!("{copied} file(s) copied, {reused} reused");
        if staged > 0 || skipped > 0 {
            summary.push_str(&format!(", {staged} path(s) staged"));
        }
        if skipped > 0 {
            summary.push_str(&format!(", {skipped} skipped"));
        }
        self.record_job(
            "path-collect",
            files.root,
            Some(files.destination),
            summary,
            false,
        );
        if !apply_reported_error {
            self.status_message = Some(BannerMessage::PathCollectCompleted {
                copied,
                reused,
                staged,
                skipped,
            });
        }
    }

    pub(super) fn begin_path_edit(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let edit_targets = normalize_path_edit_targets(edit_targets);
        if edit_targets.is_empty() {
            return;
        }

        let (first_row_id, first_entry_index) = edit_targets[0];
        let Some(primary_row_index) = self.index_of_row_id(first_row_id) else {
            return;
        };
        let Some(primary_value) =
            self.current_path_value(&self.rows[primary_row_index], first_entry_index)
        else {
            return;
        };

        for (row_id, entry_index) in &edit_targets {
            let Some(row_index) = self.index_of_row_id(*row_id) else {
                return;
            };
            let Some(row) = self.rows.get(row_index) else {
                return;
            };
            if !row.selected || !path_value_input_supported_for_entry(row, *entry_index) {
                return;
            }
            let Some(_report) = row.display_paths_report() else {
                return;
            };
            let Some(current_value) = self.current_path_value(row, *entry_index) else {
                return;
            };
            if current_value != primary_value {
                return;
            }
        }

        self.path_edit_input
            .update(cx, |input, cx| input.set_value(primary_value, window, cx));
        let focus_handle = self.path_edit_input.read(cx).focus_handle(cx);
        focus_handle.focus(window);
        self.active_path_edit = Some(edit_targets);
        self.refresh_path_table(cx);
        cx.notify();
    }

    pub(super) fn cancel_path_edit_state(&mut self, cx: &mut Context<Self>) {
        self.active_path_edit = None;
        self.selected_path_rows.clear();
        self.path_selection_anchor = None;
        self.refresh_path_table(cx);
        cx.notify();
    }

    pub(super) fn cancel_path_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_path_edit_state(cx);
        self.path_edit_input
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    pub(super) fn path_edit_keyboard_outcome(
        &mut self,
        key: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> PathEditKeyboardOutcome {
        let has_marked_text = self.path_edit_input.update(cx, |input, cx| {
            input.marked_text_range(window, cx).is_some()
        });
        path_edit_keyboard_outcome(key, has_marked_text)
    }

    pub(super) fn apply_path_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(edit_targets) = self.active_path_edit.clone() else {
            return;
        };

        self.with_path_mutations(edit_targets, cx, |shell, edit_targets, cx| {
            let edit_targets = normalize_path_edit_targets(edit_targets);
            if edit_targets.is_empty() {
                shell.cancel_path_edit(window, cx);
                return;
            }

            let new_value = shell.path_edit_input.read(cx).value().to_string();
            let mut row_targets: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();

            for (row_id, entry_index) in &edit_targets {
                let Some(row_index) = shell.index_of_row_id(*row_id) else {
                    shell.cancel_path_edit(window, cx);
                    return;
                };
                let Some(row) = shell.rows.get(row_index) else {
                    shell.cancel_path_edit(window, cx);
                    return;
                };
                if !row.selected || !path_value_edit_supported_for_entry(row, *entry_index) {
                    shell.cancel_path_edit(window, cx);
                    return;
                }
                let Some(report) = row.display_paths_report() else {
                    shell.cancel_path_edit(window, cx);
                    return;
                };
                let Some(_entry) = report.entries.get(*entry_index) else {
                    shell.cancel_path_edit(window, cx);
                    return;
                };
                row_targets
                    .entry(row_index)
                    .or_default()
                    .insert(*entry_index);
            }

            let mut planned_edits = Vec::<(usize, BTreeMap<usize, String>)>::new();
            for (row_index, entry_indices) in row_targets {
                let Some(_report) = shell.rows[row_index].display_paths_report() else {
                    shell.cancel_path_edit(window, cx);
                    return;
                };

                let mut next_overrides = shell.rows[row_index].staged.overrides().clone();
                for entry_index in entry_indices {
                    let Some(current_value) =
                        shell.current_path_value(&shell.rows[row_index], entry_index)
                    else {
                        shell.cancel_path_edit(window, cx);
                        return;
                    };
                    if new_value == current_value {
                        next_overrides.remove(&entry_index);
                    } else {
                        next_overrides.insert(entry_index, new_value.clone());
                    }
                }

                planned_edits.push((row_index, next_overrides));
            }

            if shell
                .apply_path_override_updates(planned_edits, window, cx)
                .is_err()
            {
                shell.cancel_path_edit(window, cx);
                return;
            }

            shell.cancel_path_edit(window, cx);
            shell.refresh_file_table(cx);
            shell.persist();
        });
    }

    pub(super) fn apply_path_override_updates(
        &mut self,
        planned_edits: Vec<(usize, BTreeMap<usize, String>)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<usize, String> {
        let previous_banner = if self.mutation_banner_depth == 0 {
            self.status_message.take()
        } else {
            None
        };
        let row_ids = planned_edits
            .iter()
            .filter_map(|(index, _)| self.rows.get(*index).map(|row| row.id))
            .collect::<Vec<_>>();
        let (indices, rejected) = self.mutation_targets(row_ids, RowMutation::PathEdit);
        let skipped = rejected.busy_count();
        let planned_edits = planned_edits
            .into_iter()
            .filter(|(index, _)| indices.contains(index))
            .collect::<Vec<_>>();
        if planned_edits.is_empty() {
            self.report_mutation_rejections(rejected, cx);
            if self.status_message.is_none() {
                self.status_message = previous_banner;
            }
            return Ok(skipped);
        }
        let result = (|| {
            let path_order_snapshot = self.capture_path_order_snapshot();
            for (row_index, overrides) in &planned_edits {
                let report = self.rows[*row_index]
                    .display_paths_report()
                    .ok_or_else(|| "missing path report for override update".to_string())?;
                if let Some(index) = overrides
                    .keys()
                    .find(|index| **index >= report.entries.len())
                {
                    return Err(format!("missing path entry {index} for override update"));
                }
            }
            let row_indices = planned_edits
                .iter()
                .map(|(row_index, _)| *row_index)
                .collect::<Vec<_>>();
            let requires_scene_edit_restaging = planned_edits.iter().any(|(row_index, _)| {
                let row = &self.rows[*row_index];
                row.scene_edits_are_staged()
                    || !row.staged.clean().targets.is_empty()
                    || !row.staged.owner_delete().targets.is_empty()
            });
            let before = (!requires_scene_edit_restaging)
                .then(|| self.capture_row_edit_states(&row_indices));
            let edit_sequence = if requires_scene_edit_restaging {
                self.begin_edit_transaction(&row_indices)
            } else {
                None
            };
            let mut inline_job_records = Vec::new();
            for (row_index, next_overrides) in planned_edits {
                let row_id = self.rows[row_index].id;
                let row_path = self.rows[row_index].path.clone();
                let mut revision = None;
                let pending_clean_targets = self.rows[row_index].staged.clean().targets.clone();
                let pending_path_owner_delete_targets =
                    self.rows[row_index].staged.owner_delete().targets.clone();
                let restage_scene_edits = self.rows[row_index].scene_edits_are_staged()
                    || !pending_clean_targets.is_empty()
                    || !pending_path_owner_delete_targets.is_empty();
                let row = &mut self.rows[row_index];
                let next_generation = row
                    .replace_generation
                    .checked_add(1)
                    .expect("replace generation exhausted");
                if restage_scene_edits {
                    row.remember_restage();
                } else if !next_overrides.is_empty() {
                    row.begin_replace_check(next_generation);
                }
                row.replace_generation = next_generation;
                row.replace_artifact_generation = None;
                row.applied_replace_preview = None;
                row.replace_changes = None;
                if restage_scene_edits {
                    if let Staged::SceneEdits { overrides, .. } = &mut row.staged {
                        *overrides = next_overrides;
                    }
                } else {
                    row.staged = if next_overrides.is_empty() {
                        row.unchecked_replace_edits = Default::default();
                        row.restage_rollback = None;
                        Staged::None
                    } else {
                        revision = Some(row.replace_generation);
                        Staged::Replace {
                            source: row
                                .paths_report
                                .as_ref()
                                .and_then(|report| report.source.clone()),
                            overrides: next_overrides,
                            preview: None,
                            artifact: None,
                        }
                    };
                    row.status = if row.dirty() {
                        FileStatus::Dirty
                    } else if row.paths_report.is_some() {
                        FileStatus::Audited
                    } else {
                        FileStatus::Idle
                    };
                    row.sync_findings_count();
                }
                self.request_path_resolution_refresh(row_id, cx);
                if restage_scene_edits {
                    self.stage_scene_edits_for_row(
                        row_index,
                        pending_clean_targets,
                        pending_path_owner_delete_targets,
                        ResultTab::Paths,
                        edit_sequence,
                        false,
                        window,
                        cx,
                    );
                } else {
                    if let Some(revision) = revision {
                        self.spawn_replace_artifact_refresh(row_id, revision, cx);
                    } else {
                        inline_job_records.push((row_path, "cleared".to_string(), false));
                    }
                    if let Some(edit_sequence) = edit_sequence {
                        self.complete_edit_transaction_success(edit_sequence, row_id);
                    }
                }
            }

            for (row_path, summary, failed) in inline_job_records {
                self.record_job("replace-inline", row_path, None, summary, failed);
            }
            if let Some(before) = before {
                self.push_edit_history(before);
            }
            self.preserve_path_order_after_path_mutation(path_order_snapshot);
            self.refresh_app_menus(window, cx);

            Ok(skipped)
        })();
        if let Err(error) = &result {
            self.status_message = Some(BannerMessage::InlinePathEditFailed(error.clone()));
        }
        self.report_mutation_rejections(rejected, cx);
        if self.status_message.is_none() {
            self.status_message = previous_banner;
        }
        result
    }

    pub(super) fn undo_path_edit_targets(
        &mut self,
        edit_targets: PathEditTargets,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let edit_targets = edit_targets
            .into_iter()
            .filter(|(row_id, entry_index)| {
                self.index_of_row_id(*row_id).is_some_and(|index| {
                    self.rows[index]
                        .staged
                        .overrides()
                        .contains_key(entry_index)
                })
            })
            .collect::<Vec<_>>();
        if !self.admit_history_restore(edit_targets.iter().map(|(row_id, _)| *row_id), cx) {
            return;
        }

        let edit_targets = normalize_path_edit_targets(edit_targets);
        if edit_targets.is_empty() {
            return;
        }

        let mut row_targets: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (row_id, entry_index) in edit_targets {
            let Some(row_index) = self.index_of_row_id(row_id) else {
                return;
            };
            if self.rows[row_index]
                .display_paths_report()
                .and_then(|report| report.entries.get(entry_index))
                .is_none()
            {
                self.status_message = Some(BannerMessage::InlinePathEditFailed(
                    "missing path entry for undo".into(),
                ));
                return;
            }
            row_targets
                .entry(row_index)
                .or_default()
                .insert(entry_index);
        }

        let mut planned_edits = Vec::new();
        for (row_index, entry_indices) in row_targets {
            let mut next_overrides = self.rows[row_index].staged.overrides().clone();
            for entry_index in entry_indices {
                next_overrides.remove(&entry_index);
            }
            planned_edits.push((row_index, next_overrides));
        }

        if let Err(err) = self.apply_path_override_updates(planned_edits, window, cx) {
            self.status_message = Some(BannerMessage::InlinePathEditFailed(err));
            return;
        }
        self.refresh_file_table(cx);
        self.persist();
        cx.notify();
    }

    fn undo_staged_path_owner_delete_targets(
        &mut self,
        targets_by_row: BTreeMap<usize, BTreeSet<PathOwnerDeleteTarget>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            let targets_by_row = targets_by_row
                .into_iter()
                .filter_map(|(index, targets)| {
                    let row = shell.rows.get(index)?;
                    let targets = targets
                        .intersection(&row.staged.owner_delete().targets)
                        .cloned()
                        .collect::<BTreeSet<_>>();
                    (!targets.is_empty()).then_some((index, targets))
                })
                .collect::<BTreeMap<_, _>>();
            if !shell.admit_history_restore(
                shell.row_ids_for_indices(&targets_by_row.keys().copied().collect::<Vec<_>>()),
                cx,
            ) {
                return;
            }

            if targets_by_row.is_empty() {
                return;
            }

            let row_indices = targets_by_row.keys().copied().collect::<Vec<_>>();
            let edit_sequence = shell.begin_edit_transaction(&row_indices);
            for (row_index, targets) in targets_by_row {
                let mut next_path_owner_delete_targets =
                    shell.rows[row_index].staged.owner_delete().targets.clone();
                for target in targets {
                    next_path_owner_delete_targets.remove(&target);
                }

                let next_clean_targets = shell.rows[row_index].staged.clean().targets.clone();
                if next_clean_targets.is_empty() && next_path_owner_delete_targets.is_empty() {
                    shell.clear_clean_state_for_row(row_index, true, edit_sequence, window, cx);
                } else {
                    shell.stage_scene_edits_for_row(
                        row_index,
                        next_clean_targets,
                        next_path_owner_delete_targets,
                        ResultTab::Paths,
                        edit_sequence,
                        true,
                        window,
                        cx,
                    );
                }
            }
        })
    }

    pub(super) fn undo_row_changes_for_ids(
        &mut self,
        row_ids: Vec<u64>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let row_indices = row_ids
            .into_iter()
            .filter_map(|row_id| self.index_of_row_id(row_id))
            .filter(|row_index| self.rows.get(*row_index).is_some_and(|row| row.dirty()))
            .collect::<Vec<_>>();
        if !self.admit_history_restore(self.row_ids_for_indices(&row_indices), cx) {
            return;
        }
        if row_indices.is_empty() {
            return;
        }

        let before = self.capture_row_edit_states(&row_indices);
        for row_index in row_indices {
            let row_path = self.rows[row_index].path.clone();
            let row = &mut self.rows[row_index];
            row.staged = Staged::None;
            row.unchecked_replace_edits = Default::default();
            row.replace_changes = None;
            row.applied_replace_preview = None;
            row.replace_artifact_generation = None;
            row.replace_generation = row
                .replace_generation
                .checked_add(1)
                .expect("replace generation exhausted");
            row.status = if row.audit_report.is_some()
                || row.paths_report.is_some()
                || row.dump_report.is_some()
            {
                FileStatus::Audited
            } else {
                FileStatus::Idle
            };
            row.sync_findings_count();
            let row_id = row.id;
            self.request_path_resolution_refresh(row_id, cx);
            self.record_job("undo", row_path, None, "cleared".to_string(), false);
        }

        self.push_edit_history(before);
        self.refresh_app_menus(_window, cx);
        self.refresh_file_table(cx);
        self.persist();
        cx.notify();
    }

    fn clear_clean_state_for_row(
        &mut self,
        row_index: usize,
        record_undo: bool,
        edit_sequence: Option<u64>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_id) = self.rows.get(row_index).map(|row| row.id) else {
            return;
        };
        if !self.admit_mutation(row_id, RowMutation::SceneEdit, cx) {
            if let Some(sequence) = edit_sequence {
                self.complete_edit_transaction_failure(sequence, row_id);
            }
            return;
        }

        let row_id = self.rows[row_index].id;
        let row_path = self.rows[row_index].path.clone();
        self.clear_staged_scene_edits_for_row(row_index, cx);
        if record_undo {
            self.record_job("undo", row_path, None, "cleared".to_string(), false);
        }
        if let Some(edit_sequence) = edit_sequence {
            self.complete_edit_transaction_success(edit_sequence, row_id);
        }
        self.refresh_file_table(cx);
        self.persist();
        cx.notify();
    }

    fn clear_staged_scene_edits_for_row(&mut self, row_index: usize, cx: &mut Context<Self>) {
        let Some(row_id) = self.rows.get(row_index).map(|row| row.id) else {
            return;
        };
        if !self.admit_mutation(row_id, RowMutation::SceneEdit, cx) {
            return;
        }
        let row = &mut self.rows[row_index];
        let overrides = row.staged.overrides().clone();
        row.staged = if overrides.is_empty() {
            Staged::None
        } else {
            Staged::Replace {
                source: row
                    .paths_report
                    .as_ref()
                    .and_then(|report| report.source.clone()),
                overrides,
                preview: None,
                artifact: None,
            }
        };
        row.replace_changes = None;
        row.applied_replace_preview = None;
        row.replace_artifact_generation = None;
        row.replace_generation = row
            .replace_generation
            .checked_add(1)
            .expect("replace generation exhausted");
        let revision = row.replace_generation;
        row.status = if row.dirty() {
            FileStatus::Dirty
        } else if row.audit_report.is_some()
            || row.paths_report.is_some()
            || row.dump_report.is_some()
        {
            FileStatus::Audited
        } else {
            FileStatus::Idle
        };
        row.sync_findings_count();
        row.invalidate_path_resolution_state();
        self.request_path_resolution_refresh(row_id, cx);
        self.spawn_replace_artifact_refresh(row_id, revision, cx);
    }

    pub(super) fn stage_scene_edits_for_row(
        &mut self,
        row_index: usize,
        clean_targets: BTreeSet<ExecutionCleanTarget>,
        path_owner_delete_targets: BTreeSet<PathOwnerDeleteTarget>,
        target_tab: ResultTab,
        edit_sequence: Option<u64>,
        record_empty_success: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_id) = self.rows.get(row_index).map(|row| row.id) else {
            return;
        };
        if !self.admit_mutation(row_id, RowMutation::SceneEdit, cx) {
            if let Some(sequence) = edit_sequence {
                self.complete_edit_transaction_failure(sequence, row_id);
            }
            return;
        }

        if clean_targets.is_empty()
            && path_owner_delete_targets.is_empty()
            && self.rows[row_index].staged.overrides().is_empty()
        {
            self.clear_staged_scene_edits_for_row(row_index, cx);
            if let Some(edit_sequence) = edit_sequence {
                let row_id = self.rows[row_index].id;
                self.complete_edit_transaction_success(edit_sequence, row_id);
            }
            if record_empty_success {
                let row_path = self.rows[row_index].path.clone();
                self.record_job("undo", row_path, None, "cleared".to_string(), false);
            }
            self.refresh_file_table(cx);
            self.persist();
            cx.notify();
            return;
        }

        let row_id = self.rows[row_index].id;
        let plan = Arc::clone(&self.audit_plan);
        let audit_mode = self.rows[row_index]
            .analyzed_audit_mode
            .unwrap_or(self.state.audit_mode);
        let base_report = self.rows[row_index].paths_report.clone();
        let analysis_source = GuiAnalysisSource::for_row(&self.rows[row_index]);
        let path_overrides = self.rows[row_index].staged.overrides().clone();
        let clean_source = self.rows[row_index].clean_source_for_targets(&clean_targets);
        let row = &mut self.rows[row_index];
        row.display_audit_plan_fingerprint = Some(self.audit_plan_fingerprint.clone());
        row.remember_restage();
        row.staged = Staged::SceneEdits {
            clean: CleanEdits {
                targets: clean_targets.clone(),
                preview: row.staged.clean().preview.clone(),
                source: match &clean_source {
                    Ok(source) => source.clone(),
                    Err(_) => row.staged.clean().source.clone(),
                },
            },
            owner_delete: OwnerEdits {
                targets: path_owner_delete_targets.clone(),
                preview: row.staged.owner_delete().preview.clone(),
            },
            overrides: path_overrides.clone(),
            artifact: None,
            staged_reports: Box::new(row.staged.reports().clone()),
        };
        row.applied_replace_preview = None;
        row.replace_changes = None;
        row.replace_artifact_generation = None;
        row.replace_generation = row
            .replace_generation
            .checked_add(1)
            .expect("replace generation exhausted");
        let named_targets_only = clean_targets.iter().all(|target| {
            matches!(
                target,
                ExecutionCleanTarget::ScriptNode { .. }
                    | ExecutionCleanTarget::PluginRequire { .. }
            )
        });
        let reanalysis_required = self.i18n().text("banner.edit_requires_reanalysis");
        let clean_targets = clean_targets.into_iter().collect::<Vec<_>>();
        let path_owner_delete_targets = path_owner_delete_targets.into_iter().collect::<Vec<_>>();
        let materialize_options = self.scene_materialize_options(OperationMode::Forensic);
        let load_options = self.scene_load_options();
        self.spawn_row_job(
            row_id,
            if clean_targets.is_empty() {
                RowOperation::DeleteOwnerNodes
            } else {
                RowOperation::Clean
            },
            Some(target_tab),
            edit_sequence,
            window,
            cx,
            move |path| {
                let stale = |reason: &str| format!("{reanalysis_required}: {reason}");
                let mut clean_source = clean_source.map_err(|reason| stale(&reason))?;
                let (observation, original_bytes) =
                    maya_scene_kit_edit::scene::read_scene_edit_source(&path, &load_options)
                        .map_err(|err| {
                            super::mutation::edit_error_message(&err, &reanalysis_required)
                        })?;
                let acquired_source = observation
                    .source_fingerprint()
                    .map_err(|err| err.to_string())?;
                let base_report = match &base_report {
                    _ if named_targets_only
                        && path_overrides.is_empty()
                        && path_owner_delete_targets.is_empty() =>
                    {
                        let acquired_file_state =
                            observation.file_state().map(|state| GuiFileState {
                                size: state.size,
                                modified_unix_nanos: state.modified_unix_nanos,
                            });
                        if !analysis_source
                            .matches_acquisition(&acquired_source, acquired_file_state)
                        {
                            return Err(stale("analysis does not match the original scene bytes"));
                        }
                        observation
                            .scene_paths_report(PathKind::All)
                            .map_err(|err| err.to_string())?
                    }
                    Some(report) => report.clone(),
                    None if path_overrides.is_empty() => observation
                        .scene_paths_report(PathKind::All)
                        .map_err(|err| err.to_string())?,
                    None => return Err(stale("missing original path report for scene edits")),
                };
                if named_targets_only && !clean_targets.is_empty() {
                    clean_source = Some(acquired_source.clone());
                }
                let report_source = base_report
                    .source
                    .as_ref()
                    .ok_or_else(|| stale("missing original path observation fingerprint"))?;
                if report_source != &acquired_source {
                    return Err(stale(
                        "path observation does not match the original scene bytes",
                    ));
                }
                if !clean_targets.is_empty() && clean_source.is_none() {
                    return Err(stale("missing original clean observation fingerprint"));
                }
                if clean_source
                    .as_ref()
                    .is_some_and(|source| source != &acquired_source)
                {
                    return Err(stale(
                        "clean observation does not match the original scene bytes",
                    ));
                }
                let replace_overrides =
                    replace_overrides_for_row_from_map(&base_report, &path_overrides)?;
                let edit_plan = SceneEditPlan {
                    report: base_report,
                    clean_source: clean_source.clone(),
                    intents: replace_overrides
                        .into_iter()
                        .map(SceneEditIntent::Path)
                        .chain(clean_targets.into_iter().map(SceneEditIntent::Clean))
                        .chain(
                            path_owner_delete_targets
                                .into_iter()
                                .map(SceneEditIntent::DeleteOwner),
                        )
                        .collect(),
                };
                let staged = stage_scene_edit_plan_with_options(
                    &edit_plan,
                    &original_bytes,
                    &materialize_options,
                )
                .map_err(|err| err.to_string())?;
                let replace_changes =
                    (!path_overrides.is_empty()).then(|| staged.changes.path_replacements.clone());
                let replace_preview = (!path_overrides.is_empty())
                    .then(|| composed_replace_preview(&edit_plan, &staged));
                let staged_source_bytes = staged.artifact.bytes.clone();
                let analyzed = analyze_row_bytes_with_options(
                    &path,
                    staged.preview.scene_format,
                    staged.preview.validation_state,
                    staged_source_bytes.clone(),
                    audit_mode,
                    &load_options,
                    &plan,
                )?;
                let staged_paths_report = analyzed.paths_report.ok_or_else(|| {
                    "parse budget exceeded while rebuilding path preview".to_string()
                })?;
                let staged_dump_report = analyzed.dump_report.ok_or_else(|| {
                    "parse budget exceeded while rebuilding dump preview".to_string()
                })?;
                Ok(RowJobResult::SceneEdits {
                    source: acquired_source,
                    clean_source,
                    replace_changes,
                    replace_preview,
                    audit_plan_fingerprint: analyzed.audit_plan_fingerprint,
                    staged,
                    audit_mode,
                    staged_audit_report: analyzed.audit_report,
                    audit_source_lines: analyzed.audit_source_lines,
                    staged_paths_report,
                    staged_dump_report,
                    staged_source_bytes,
                })
            },
        );
    }

    pub(super) fn stage_clean_targets_for_row(
        &mut self,
        row_index: usize,
        targets: BTreeSet<ExecutionCleanTarget>,
        target_tab: ResultTab,
        edit_sequence: Option<u64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_id) = self.rows.get(row_index).map(|row| row.id) else {
            return;
        };
        if !self.admit_mutation(row_id, RowMutation::SceneEdit, cx) {
            if let Some(sequence) = edit_sequence {
                self.complete_edit_transaction_failure(sequence, row_id);
            }
            return;
        }

        let path_owner_delete_targets = self.rows[row_index].staged.owner_delete().targets.clone();
        if targets.is_empty() && path_owner_delete_targets.is_empty() {
            self.clear_clean_state_for_row(row_index, false, edit_sequence, window, cx);
            return;
        }
        self.stage_scene_edits_for_row(
            row_index,
            targets,
            path_owner_delete_targets,
            target_tab,
            edit_sequence,
            false,
            window,
            cx,
        );
    }

    pub(super) fn run_audit_row_clean(
        &mut self,
        row_keys: Vec<AuditResultRowKey>,
        target: ExecutionCleanTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.run_audit_key_targets(row_keys, target, AuditRowCleanState::Available, window, cx);
    }

    pub(super) fn undo_audit_row_clean(
        &mut self,
        row_keys: Vec<AuditResultRowKey>,
        target: ExecutionCleanTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.run_audit_key_targets(row_keys, target, AuditRowCleanState::Staged, window, cx);
    }

    fn audit_targets_by_row(
        &self,
        rows: &[AuditTableRow],
        state: AuditRowCleanState,
    ) -> BTreeMap<usize, BTreeSet<ExecutionCleanTarget>> {
        let mut by_row = BTreeMap::<usize, BTreeSet<ExecutionCleanTarget>>::new();
        for row in rows {
            let Some(target) = row.clean_target.clone() else {
                continue;
            };
            for key in &row.row_keys {
                let Some(row_index) = self.index_of_row_id(key.row_id) else {
                    continue;
                };
                if self.can_mutate(key.row_id, RowMutation::SceneEdit).is_err()
                    || audit_row_clean_state(&self.rows[row_index], Some(&target)) != state
                {
                    continue;
                }
                by_row.entry(row_index).or_default().insert(target.clone());
            }
        }
        by_row
    }

    fn run_audit_key_targets(
        &mut self,
        row_keys: Vec<AuditResultRowKey>,
        target: ExecutionCleanTarget,
        state: AuditRowCleanState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let rows = vec![AuditTableRow {
            allowed: None,
            key: row_keys.first().cloned().unwrap_or(AuditResultRowKey {
                row_id: 0,
                item_kind: AuditResultItemKind::Finding,
                item_index: 0,
            }),
            row_keys,
            selected: false,
            scene_name: String::new(),
            scene_names: Vec::new(),
            severity: AuditSeverity::Info,
            summary: String::new(),
            code: String::new(),
            sink: String::new(),
            node: String::new(),
            preview: String::new(),
            provenance: Vec::new(),
            detail_fields: Vec::new(),
            source_line: None,
            evidence: Vec::new(),
            dirty: state == AuditRowCleanState::Staged,
            clean_target: Some(target),
            clean_state: state,
        }];
        match state {
            AuditRowCleanState::Available => self.run_audit_table_clean(rows, window, cx),
            AuditRowCleanState::Staged => self.undo_audit_table_clean(rows, window, cx),
            AuditRowCleanState::Unsupported
            | AuditRowCleanState::BlockedByOtherDirty
            | AuditRowCleanState::Busy => {}
        }
    }

    pub(super) fn run_audit_table_clean(
        &mut self,
        rows: Vec<AuditTableRow>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let row_ids = rows
            .iter()
            .flat_map(|row| {
                row.row_keys.iter().filter_map(|key| {
                    let index = self.index_of_row_id(key.row_id)?;
                    (audit_row_clean_eligibility(&self.rows[index], row.clean_target.as_ref())
                        == AuditRowCleanState::Available
                        || (row.clean_target.is_some()
                            && matches!(
                                self.can_mutate(key.row_id, RowMutation::SceneEdit),
                                Err(MutateBlocked::Busy {
                                    operation: RowOperation::Clean | RowOperation::DeleteOwnerNodes,
                                    ..
                                })
                            )))
                    .then_some(key.row_id)
                })
            })
            .collect();
        self.with_mutation_targets(
            row_ids,
            RowMutation::SceneEdit,
            cx,
            |shell, _indices, cx| {
                let targets_by_row =
                    shell.audit_targets_by_row(&rows, AuditRowCleanState::Available);
                let row_indices = targets_by_row.keys().copied().collect::<Vec<_>>();
                let edit_sequence = shell.begin_edit_transaction(&row_indices);
                for (row_index, targets) in targets_by_row {
                    let mut next_targets = shell.rows[row_index].staged.clean().targets.clone();
                    next_targets.extend(targets);
                    shell.stage_clean_targets_for_row(
                        row_index,
                        next_targets,
                        ResultTab::Audit,
                        edit_sequence,
                        window,
                        cx,
                    );
                }
            },
        );
    }

    pub(super) fn undo_audit_table_clean(
        &mut self,
        rows: Vec<AuditTableRow>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            let mut targets_by_row = BTreeMap::<usize, BTreeSet<ExecutionCleanTarget>>::new();
            for row in rows {
                let Some(target) = row.clean_target else {
                    continue;
                };
                for key in row.row_keys {
                    if let Some(index) = shell.index_of_row_id(key.row_id)
                        && shell.rows[index].staged.clean().targets.contains(&target)
                        && (!shell.rows[index].is_processing()
                            || shell.rows[index]
                                .staged
                                .clean()
                                .preview
                                .as_ref()
                                .is_some_and(|preview| preview.cleaned_targets.contains(&target)))
                    {
                        targets_by_row
                            .entry(index)
                            .or_default()
                            .insert(target.clone());
                    }
                }
            }
            let row_ids = targets_by_row
                .keys()
                .map(|index| shell.rows[*index].id)
                .collect::<Vec<_>>();
            if !shell.admit_history_restore(row_ids, cx) {
                return;
            }
            let row_indices = targets_by_row.keys().copied().collect::<Vec<_>>();
            let edit_sequence = shell.begin_edit_transaction(&row_indices);
            for (row_index, targets) in targets_by_row {
                let mut next_targets = shell.rows[row_index].staged.clean().targets.clone();
                for target in targets {
                    next_targets.remove(&target);
                }
                if next_targets.is_empty() {
                    let path_owner_delete_targets =
                        shell.rows[row_index].staged.owner_delete().targets.clone();
                    if path_owner_delete_targets.is_empty() {
                        shell.clear_clean_state_for_row(row_index, true, edit_sequence, window, cx);
                    } else {
                        shell.stage_scene_edits_for_row(
                            row_index,
                            next_targets,
                            path_owner_delete_targets,
                            ResultTab::Audit,
                            edit_sequence,
                            true,
                            window,
                            cx,
                        );
                    }
                } else {
                    shell.stage_clean_targets_for_row(
                        row_index,
                        next_targets,
                        ResultTab::Audit,
                        edit_sequence,
                        window,
                        cx,
                    );
                }
            }
        })
    }

    pub(super) fn seed_replace_dialog_source_cache(
        &self,
    ) -> BTreeMap<u64, ReplaceDialogSourceCacheEntry> {
        self.rows
            .iter()
            .filter(|row| self.can_mutate(row.id, RowMutation::PathEdit).is_ok())
            .filter_map(|row| {
                let report = row.display_paths_report().cloned()?;
                Some((
                    row.id,
                    ReplaceDialogSourceCacheEntry {
                        report,
                        base_overrides: row.staged.overrides().clone(),
                    },
                ))
            })
            .collect()
    }

    pub(super) fn run_delete_selected_path_owner_nodes(
        &mut self,
        selected_rows: Vec<PathEditTargets>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let selected_rows = selected_rows
            .into_iter()
            .map(|targets| {
                targets
                    .into_iter()
                    .filter(|(row_id, entry_index)| {
                        self.index_of_row_id(*row_id).is_some_and(|index| {
                            super::helpers::path_owner_delete_supported_for_entry(
                                &self.rows[index],
                                *entry_index,
                            )
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let row_ids = selected_rows
            .iter()
            .flat_map(|targets| targets.iter().map(|(row_id, _)| *row_id))
            .collect();
        self.with_mutation_targets(row_ids, RowMutation::SceneEdit, cx, |shell, indices, cx| {
            let accepted = shell
                .row_ids_for_indices(&indices)
                .into_iter()
                .collect::<BTreeSet<_>>();
            let selected_rows = selected_rows
                .into_iter()
                .map(|targets| {
                    targets
                        .into_iter()
                        .filter(|(row_id, _)| accepted.contains(row_id))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let mut targets_by_row = BTreeMap::<usize, BTreeSet<PathOwnerDeleteTarget>>::new();
            for edit_targets in selected_rows {
                for (row_id, entry_index) in edit_targets {
                    let Some(row_index) = shell.index_of_row_id(row_id) else {
                        continue;
                    };
                    let Some(row) = shell.rows.get(row_index) else {
                        continue;
                    };
                    let Some(report) = row.display_paths_report() else {
                        continue;
                    };
                    let Some(entry) = report.entries.get(entry_index) else {
                        continue;
                    };
                    if !super::helpers::path_owner_delete_supported_for_entry(row, entry_index) {
                        continue;
                    }
                    targets_by_row
                        .entry(row_index)
                        .or_default()
                        .insert(PathOwnerDeleteTarget {
                            node_type: entry.node_type.clone(),
                            node_name: entry.node_name.clone(),
                        });
                }
            }

            let row_indices = targets_by_row.keys().copied().collect::<Vec<_>>();
            let edit_sequence = shell.begin_edit_transaction(&row_indices);
            for (row_index, targets) in targets_by_row {
                if targets.is_empty() {
                    continue;
                }
                let mut next_targets = shell.rows[row_index].staged.owner_delete().targets.clone();
                next_targets.extend(targets);
                shell.stage_scene_edits_for_row(
                    row_index,
                    shell.rows[row_index].staged.clean().targets.clone(),
                    next_targets,
                    ResultTab::Paths,
                    edit_sequence,
                    false,
                    window,
                    cx,
                );
            }
        });
    }
}

pub(super) fn replace_skip_summary(changes: Option<&PathReplaceChanges>) -> Option<String> {
    let skipped = changes?.skipped.as_ref()?;
    if skipped.total() == 0 {
        return None;
    }
    let offset = skipped
        .unterminated_tail_from
        .map_or_else(|| "none".to_string(), |offset| offset.to_string());
    Some(format!(
        "skipped non_utf8={} non_canonical_escape={} unrepresentable={} crosses_concat_boundary={} unterminated_tail={} unterminated_tail_from={} payload_rejected={} unmatched_locator={} duplicate_request={}",
        skipped.non_utf8,
        skipped.non_canonical_escape,
        skipped.unrepresentable,
        skipped.crosses_concat_boundary,
        skipped.unterminated_tail,
        offset,
        skipped.payload_rejected.unwrap_or(0),
        skipped.unmatched_locator.unwrap_or(0),
        skipped.duplicate_request.unwrap_or(0)
    ))
}

pub(super) fn composed_replace_preview(
    plan: &SceneEditPlan,
    staged: &CompositeSceneEditsStageResult,
) -> PathReplacePreview {
    use maya_scene_kit_edit::scene::{PathReplacePreviewItem, SceneEditStatus};
    let mut items = BTreeMap::<usize, PathReplacePreviewItem>::new();
    for record in &staged.changes.records {
        if record.status != SceneEditStatus::Applied {
            continue;
        }
        let SceneEditIntent::Path(replacement) = &record.intent else {
            continue;
        };
        let entry = &plan.report.entries[replacement.entry_index];
        let item = items
            .entry(replacement.entry_index)
            .or_insert_with(|| PathReplacePreviewItem {
                skipped: Default::default(),
                entry_index: replacement.entry_index,
                node_type: entry.node_type.clone(),
                node_name: entry.node_name.clone(),
                attr: entry.attr.clone(),
                before_value: replacement.before_value.clone(),
                after_value: replacement.after_value.clone(),
                replacement_count: 0,
            });
        item.replacement_count += 1;
    }
    for record in &staged.changes.records {
        let SceneEditIntent::Path(replacement) = &record.intent else {
            continue;
        };
        if record.status == SceneEditStatus::Skipped
            && let Some(item) = items.get_mut(&replacement.entry_index)
        {
            for (&reason, &count) in &record.path_skips {
                *item.skipped.entry(reason).or_default() += count;
            }
        }
    }
    PathReplacePreview {
        input_path: staged.preview.input_path.clone(),
        scene_format: staged.preview.scene_format,
        operation_mode: staged.preview.operation_mode,
        validation_state: staged.preview.validation_state,
        matched_count: items.len(),
        applied_count: staged.changes.path_replacements.replacement_count,
        items: items.into_values().collect(),
    }
}
