use maya_scene_kit_edit::scene::OperationMode;

use super::*;

const UI_CONFIGURATION_SCRIPT_NODE_NAME: &str = "uiConfigurationScriptNode";

fn saved_job_summary(
    changes: Option<&PathReplaceChanges>,
    observation_error: Option<&str>,
) -> String {
    let mut summary = super::path::replace_skip_summary(changes)
        .map_or_else(|| "saved".to_string(), |skips| format!("saved; {skips}"));
    if let Some(error) = observation_error {
        summary.push_str(&format!("; saved path observation failed: {error}"));
    }
    summary
}

impl GuiShell {
    pub(super) fn active_audit_job_count(&self) -> usize {
        self.auto_analyze_queue.in_flight_len()
            + self
                .rows
                .iter()
                .filter(|row| matches!(row.busy, Some((RowOperation::ReauditStaged, _))))
                .count()
    }

    fn pending_staged_audit_index(&self) -> Option<usize> {
        self.rows.iter().position(|row| {
            !row.is_processing()
                && row.staged.reports().audit_report.is_some()
                && row.staged_audit_recheck.as_ref().is_some_and(|request| {
                    request.status == StagedAuditRecheckStatus::Pending
                        && request.plan_fingerprint == self.audit_plan_fingerprint
                        && request.report_generation == row.staged.reports().audit_generation
                })
        })
    }

    pub(super) fn schedule_staged_audit_jobs(&mut self, cx: &mut Context<Self>) {
        if self.staged_audit_dispatch_pending
            || self.pending_staged_audit_index().is_none()
            || self.active_audit_job_count() >= self.state.auto_analyze_parallelism_limit()
        {
            return;
        }
        self.staged_audit_dispatch_pending = true;
        let view = cx.entity();
        let window_handle = self.window_handle;
        cx.defer(move |cx| {
            let _ = window_handle.update(cx, |_, window, cx| {
                view.update(cx, |shell, cx| {
                    shell.staged_audit_dispatch_pending = false;
                    shell.dispatch_staged_audit_jobs(window, cx);
                });
            });
        });
    }

    fn dispatch_staged_audit_jobs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            while shell.active_audit_job_count() < shell.state.auto_analyze_parallelism_limit() {
                let Some(index) = shell.pending_staged_audit_index() else {
                    break;
                };
                let row = &mut shell.rows[index];
                let request = row
                    .staged_audit_recheck
                    .as_mut()
                    .expect("pending staged audit");
                request.status = StagedAuditRecheckStatus::Running;
                let report_generation = request.report_generation;
                let plan_fingerprint = request.plan_fingerprint.clone();
                let report = row
                    .staged
                    .reports()
                    .audit_report
                    .as_ref()
                    .expect("staged report");
                let scene_format = report.scene_format;
                let validation_state = report.validation_state;
                let bytes = row
                    .staged
                    .reports()
                    .source_bytes
                    .as_ref()
                    .or_else(|| {
                        row.staged
                            .artifact()
                            .as_ref()
                            .map(|artifact| &artifact.bytes)
                    })
                    .cloned();
                let row_id = row.id;
                let plan = Arc::clone(&shell.audit_plan);
                let options = shell.scene_load_options();
                let mode = shell.state.audit_mode;
                shell.spawn_row_job(
                    row_id,
                    RowOperation::ReauditStaged,
                    None,
                    None,
                    window,
                    cx,
                    move |path| {
                        let result = bytes
                            .ok_or_else(|| "Staged scene bytes are unavailable.".to_string())
                            .and_then(|bytes| {
                                analyze_row_bytes_with_options(
                                    &path,
                                    scene_format,
                                    validation_state,
                                    bytes,
                                    mode,
                                    &options,
                                    &plan,
                                )
                            })
                            .map(Box::new);
                        Ok(RowJobResult::ReauditStaged {
                            report_generation,
                            plan_fingerprint,
                            result,
                        })
                    },
                );
            }
        });
    }

    pub(super) fn retry_selected_staged_audits(&mut self, cx: &mut Context<Self>) {
        for row in &mut self.rows {
            if row.selected
                && !row.is_processing()
                && row
                    .staged_audit_recheck
                    .as_ref()
                    .is_some_and(|request| request.status == StagedAuditRecheckStatus::Failed)
            {
                row.staged_audit_recheck = None;
            }
        }
        self.refresh_file_table(cx);
        cx.notify();
    }

    pub(super) fn rebuild_row_id_index(&mut self) {
        self.row_id_to_index = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| (row.id, index))
            .collect();
    }

    pub(super) fn replace_rows(&mut self, rows: Vec<SceneRow>) {
        self.rows = rows;
        for row in &mut self.rows {
            row.display_audit_plan_fingerprint = Some(self.audit_plan_fingerprint.clone());
        }
        self.rebuild_row_id_index();
    }

    pub(super) fn clear_rows(&mut self) {
        self.rows.clear();
        self.row_id_to_index.clear();
    }

    pub(super) fn capture_row_edit_states(
        &self,
        row_indices: &[usize],
    ) -> Vec<(u64, SceneRowEditState)> {
        row_indices
            .iter()
            .filter_map(|row_index| {
                self.rows
                    .get(*row_index)
                    .map(|row| (row.id, row.edit_state()))
            })
            .collect()
    }

    fn next_edit_history_sequence(&mut self) -> u64 {
        let sequence = self.next_edit_history_sequence;
        self.next_edit_history_sequence = self.next_edit_history_sequence.wrapping_add(1);
        sequence
    }

    fn build_edit_history_entry(
        &self,
        before: Vec<(u64, SceneRowEditState)>,
    ) -> Option<GuiEditHistoryEntry> {
        let mut transitions = Vec::new();
        for (row_id, before_state) in before {
            let Some(row_index) = self.index_of_row_id(row_id) else {
                continue;
            };
            let after_state = self.rows[row_index].edit_state();
            if !after_state.same_as(&before_state) {
                transitions.push(RowEditTransition {
                    row_id,
                    before: before_state,
                    after: after_state,
                });
            }
        }
        (!transitions.is_empty()).then_some(GuiEditHistoryEntry { transitions })
    }

    fn queue_completed_edit_history(&mut self, sequence: u64, entry: Option<GuiEditHistoryEntry>) {
        self.completed_edit_history.insert(sequence, entry);
        self.flush_completed_edit_history();
    }

    fn flush_completed_edit_history(&mut self) {
        while let Some(entry) = self
            .completed_edit_history
            .remove(&self.next_edit_history_commit_sequence)
        {
            if let Some(entry) = entry {
                self.undo_stack.push(entry);
                self.redo_stack.clear();
            }
            self.next_edit_history_commit_sequence =
                self.next_edit_history_commit_sequence.wrapping_add(1);
        }
    }

    pub(super) fn push_edit_history(&mut self, before: Vec<(u64, SceneRowEditState)>) {
        let sequence = self.next_edit_history_sequence();
        let entry = self.build_edit_history_entry(before);
        self.queue_completed_edit_history(sequence, entry);
    }

    pub(super) fn begin_edit_transaction(&mut self, row_indices: &[usize]) -> Option<u64> {
        let before = self.capture_row_edit_states(row_indices);
        if before.is_empty() {
            return None;
        }
        let row_ids = before.iter().map(|(row_id, _)| *row_id).collect::<Vec<_>>();
        let remaining_row_ids = row_ids.iter().copied().collect::<BTreeSet<_>>();
        let before_states = before.into_iter().collect::<BTreeMap<_, _>>();
        let sequence = self.next_edit_history_sequence();
        self.pending_edit_transactions.insert(
            sequence,
            PendingEditTransaction {
                row_ids,
                before_states,
                successful_after_states: BTreeMap::new(),
                remaining_row_ids,
            },
        );
        Some(sequence)
    }

    fn finalize_edit_transaction(&mut self, sequence: u64) {
        let Some(transaction) = self.pending_edit_transactions.remove(&sequence) else {
            return;
        };
        let mut transitions = Vec::new();
        for row_id in transaction.row_ids {
            let Some(before) = transaction.before_states.get(&row_id) else {
                continue;
            };
            let Some(after) = transaction.successful_after_states.get(&row_id) else {
                continue;
            };
            if !after.same_as(before) {
                transitions.push(RowEditTransition {
                    row_id,
                    before: before.clone(),
                    after: after.clone(),
                });
            }
        }
        let entry = (!transitions.is_empty()).then_some(GuiEditHistoryEntry { transitions });
        self.queue_completed_edit_history(sequence, entry);
    }

    pub(super) fn complete_edit_transaction_success(&mut self, sequence: u64, row_id: u64) {
        let Some(row_index) = self.index_of_row_id(row_id) else {
            self.complete_edit_transaction_failure(sequence, row_id);
            return;
        };
        let after_state = self.rows[row_index].edit_state();
        let Some(transaction) = self.pending_edit_transactions.get_mut(&sequence) else {
            return;
        };
        transaction
            .successful_after_states
            .insert(row_id, after_state);
        transaction.remaining_row_ids.remove(&row_id);
        if transaction.remaining_row_ids.is_empty() {
            self.finalize_edit_transaction(sequence);
        }
    }

    pub(super) fn complete_edit_transaction_failure(&mut self, sequence: u64, row_id: u64) {
        let Some(transaction) = self.pending_edit_transactions.get_mut(&sequence) else {
            return;
        };
        transaction.successful_after_states.remove(&row_id);
        transaction.remaining_row_ids.remove(&row_id);
        if transaction.remaining_row_ids.is_empty() {
            self.finalize_edit_transaction(sequence);
        }
    }

    pub(super) fn discard_unchecked_replace_history(&mut self, row_id: u64, revisions: &[u64]) {
        let discard = |entry: &mut GuiEditHistoryEntry| {
            entry.transitions.retain(|edit| {
                edit.row_id != row_id || !revisions.contains(&edit.after.replace_revision)
            });
            !entry.transitions.is_empty()
        };
        self.undo_stack.retain_mut(discard);
        self.redo_stack.retain_mut(discard);
        for entry in self.completed_edit_history.values_mut() {
            if entry.as_mut().is_some_and(|entry| !discard(entry)) {
                *entry = None;
            }
        }
        for transaction in self.pending_edit_transactions.values_mut() {
            transaction
                .successful_after_states
                .retain(|id, state| *id != row_id || !revisions.contains(&state.replace_revision));
        }
    }

    pub(super) fn prune_edit_history_for_row_ids(&mut self, row_ids: &[u64]) {
        if row_ids.is_empty() {
            return;
        }
        let affected = row_ids.iter().copied().collect::<BTreeSet<_>>();
        for stack in [&mut self.undo_stack, &mut self.redo_stack] {
            for entry in stack.iter_mut() {
                entry
                    .transitions
                    .retain(|transition| !affected.contains(&transition.row_id));
            }
            stack.retain(|entry| !entry.transitions.is_empty());
        }
        for entry in self.completed_edit_history.values_mut() {
            let should_clear = if let Some(history_entry) = entry.as_mut() {
                history_entry
                    .transitions
                    .retain(|transition| !affected.contains(&transition.row_id));
                history_entry.transitions.is_empty()
            } else {
                false
            };
            if should_clear {
                *entry = None;
            }
        }
        let mut transactions_to_finalize = Vec::new();
        for (sequence, transaction) in &mut self.pending_edit_transactions {
            transaction
                .row_ids
                .retain(|row_id| !affected.contains(row_id));
            for row_id in &affected {
                transaction.before_states.remove(row_id);
                transaction.successful_after_states.remove(row_id);
                transaction.remaining_row_ids.remove(row_id);
            }
            if transaction.remaining_row_ids.is_empty() {
                transactions_to_finalize.push(*sequence);
            }
        }
        for sequence in transactions_to_finalize {
            self.finalize_edit_transaction(sequence);
        }
        self.flush_completed_edit_history();
    }

    pub(super) fn clear_edit_history(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.pending_edit_transactions.clear();
        self.completed_edit_history.clear();
        self.next_edit_history_commit_sequence = self.next_edit_history_sequence;
    }

    pub(super) fn apply_edit_history_entry(
        &mut self,
        entry: &GuiEditHistoryEntry,
        restore_after: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.admit_history_restore(
            entry.transitions.iter().map(|transition| transition.row_id),
            cx,
        ) {
            return false;
        }
        for transition in &entry.transitions {
            let Some(row_index) = self.index_of_row_id(transition.row_id) else {
                continue;
            };
            let state = if restore_after {
                &transition.after
            } else {
                &transition.before
            };
            self.rows[row_index].display_audit_plan_fingerprint =
                Some(self.audit_plan_fingerprint.clone());
            if let Err(blocked) = self.rows[row_index].apply_edit_state(state) {
                self.status_message = Some(blocked.into_banner());
                cx.notify();
                return false;
            }
            if matches!(self.rows[row_index].staged, Staged::Replace { .. }) {
                self.spawn_replace_artifact_refresh(
                    transition.row_id,
                    self.rows[row_index].replace_generation,
                    cx,
                );
            }
            // A report restored from history may predate the current allowlist.
            if self.rows[row_index].audit_report.is_some()
                && self.rows[row_index].audit_plan_fingerprint.as_deref()
                    != Some(self.audit_plan_fingerprint.as_str())
            {
                self.rows[row_index].mark_analysis_stale();
            }
            self.request_path_resolution_refresh(transition.row_id, cx);
        }
        self.refresh_file_table(cx);
        self.persist();
        cx.notify();
        true
    }

    pub(super) fn run_menu_undo(&mut self, cx: &mut Context<Self>) {
        if self.block_workspace_change_while_saving(cx) {
            return;
        }
        let Some(entry) = self.undo_stack.pop() else {
            self.status_message = Some(BannerMessage::NothingToUndo);
            cx.notify();
            return;
        };
        if self.apply_edit_history_entry(&entry, false, cx) {
            self.redo_stack.push(entry);
        } else {
            self.undo_stack.push(entry);
        }
    }

    pub(super) fn run_menu_redo(&mut self, cx: &mut Context<Self>) {
        if self.block_workspace_change_while_saving(cx) {
            return;
        }
        let Some(entry) = self.redo_stack.pop() else {
            self.status_message = Some(BannerMessage::NothingToRedo);
            cx.notify();
            return;
        };
        if self.apply_edit_history_entry(&entry, true, cx) {
            self.undo_stack.push(entry);
        } else {
            self.redo_stack.push(entry);
        }
    }

    pub(super) fn begin_file_dialog_ui_block(&mut self, cx: &mut Context<Self>) {
        self.file_dialog_block_generation = self.file_dialog_block_generation.wrapping_add(1);
        self.file_dialog_ui_blocked = true;
        cx.notify();
    }

    pub(super) fn schedule_file_dialog_ui_unblock(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let generation = self.file_dialog_block_generation;
        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(FILE_DIALOG_UI_BLOCK_RELEASE_DELAY).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, _, cx: &mut Context<GuiShell>| {
                            if shell.file_dialog_block_generation != generation {
                                return;
                            }
                            shell.file_dialog_ui_blocked = false;
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn is_saving(&self) -> bool {
        self.rows
            .iter()
            .any(|row| matches!(row.busy, Some((RowOperation::Save, _))))
    }

    pub(super) fn visible_row_indices(&self) -> Vec<usize> {
        self.visible_rows.clone()
    }

    pub(super) fn selected_indices(&self) -> Vec<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(ix, row)| row.selected.then_some(ix))
            .collect()
    }

    pub(super) fn audit_visible_position_for_key(&self, key: &AuditResultRowKey) -> Option<usize> {
        self.audit_rows.iter().position(|row| &row.key == key)
    }

    pub(super) fn ready_dirty_indices(&self) -> Vec<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(ix, row)| {
                (row.dirty()
                    && self
                        .can_mutate(row.id, RowMutation::Job(RowOperation::Save))
                        .is_ok())
                .then_some(ix)
            })
            .collect()
    }

    pub(super) fn save_target_path_for_row(&self, index: usize) -> Option<PathBuf> {
        let row = self.rows.get(index)?;
        match &row.staged {
            Staged::None => None,
            Staged::Replace { .. } => Some(row.path.clone()),
            Staged::SceneEdits { artifact, .. } => artifact
                .as_ref()
                .map(|artifact| artifact.input_path.clone()),
            Staged::ToAscii { artifact, .. } => artifact
                .as_ref()
                .map(|artifact| artifact.suggested_output_path.clone()),
        }
    }

    pub(super) fn confirm_save_all(
        &mut self,
        targets: Vec<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target_ids: Vec<u64> = targets.iter().map(|&index| self.rows[index].id).collect();
        let i18n = self.i18n();
        let message = i18n.text("dialog.confirm_save_all_title");
        let detail = i18n.format(
            "dialog.confirm_save_all_description",
            &[
                ("count", targets.len().to_string()),
                ("backup_location", self.backup_location_label(&i18n)),
            ],
        );
        let response = window.prompt(
            PromptLevel::Warning,
            &message,
            Some(&detail),
            &[
                PromptButton::cancel(i18n.text("action.cancel")),
                PromptButton::ok(i18n.text("action.save_all")),
            ],
            cx,
        );
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let mut async_cx = cx.clone();
                async move {
                    let Ok(answer) = response.await else {
                        return;
                    };
                    if answer != 1 {
                        return;
                    }
                    let _ = async_cx.update_window_entity(
                        &view,
                        move |shell: &mut GuiShell,
                              window: &mut Window,
                              cx: &mut Context<GuiShell>| {
                            let targets = target_ids
                                .into_iter()
                                .filter_map(|id| shell.index_of_row_id(id))
                                .collect();
                            shell.spawn_save_jobs(targets, window, cx);
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn index_of_row_id(&self, id: u64) -> Option<usize> {
        self.row_id_to_index
            .get(&id)
            .copied()
            .filter(|index| self.rows.get(*index).is_some_and(|row| row.id == id))
            .or_else(|| self.rows.iter().position(|row| row.id == id))
    }

    pub(super) fn visible_position_for_row_index(&self, index: usize) -> Option<usize> {
        self.visible_rows
            .iter()
            .position(|visible| *visible == index)
    }

    pub(super) fn select_row_by_id(
        &mut self,
        id: u64,
        modifiers: Modifiers,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(id) else {
            return;
        };

        let toggle = modifiers.control || modifiers.platform;
        let extend = modifiers.shift;

        if extend {
            let anchor = self
                .selection_anchor
                .filter(|anchor| self.visible_position_for_row_index(*anchor).is_some())
                .unwrap_or(index);
            let Some(range_indices) =
                visible_selection_range_indices(&self.visible_rows, anchor, index)
            else {
                return;
            };
            if !toggle {
                self.clear_selection();
            }
            for row_index in &range_indices {
                self.rows[*row_index].selected = true;
            }
            self.selection_anchor = Some(anchor);
            self.active_path_edit = None;
            self.selected_path_rows.clear();
            self.path_selection_anchor = None;
            for row_index in &range_indices {
                self.prioritize_cache_restore_for_row(self.rows[*row_index].id);
            }
            self.refresh_file_table(cx);
            self.schedule_selected_auto_analysis(window, cx);
            self.schedule_selected_path_resolution_refresh(window, cx);
            return;
        }

        if toggle {
            self.rows[index].selected = !self.rows[index].selected;
            self.selection_anchor = Some(index);
            self.active_path_edit = None;
            self.selected_path_rows.clear();
            self.path_selection_anchor = None;
            if self.rows[index].selected {
                self.prioritize_cache_restore_for_row(self.rows[index].id);
            }
            self.refresh_file_table(cx);
            self.schedule_selected_auto_analysis(window, cx);
            self.schedule_selected_path_resolution_refresh(window, cx);
            return;
        }

        let already_single = self.rows[index].selected && self.selected_indices().len() == 1;
        self.clear_selection();
        self.rows[index].selected = true;
        self.selection_anchor = Some(index);
        if already_single {
            self.selection_anchor = Some(index);
        }
        self.active_path_edit = None;
        self.selected_path_rows.clear();
        self.path_selection_anchor = None;
        self.prioritize_cache_restore_for_row(self.rows[index].id);
        self.refresh_file_table(cx);
        self.schedule_selected_auto_analysis(window, cx);
        self.schedule_selected_path_resolution_refresh(window, cx);
    }

    pub(super) fn clear_selection(&mut self) {
        for row in &mut self.rows {
            row.selected = false;
        }
        self.selection_anchor = None;
        self.cancel_selected_auto_analysis();
        self.selected_path_rows.clear();
        self.path_selection_anchor = None;
    }

    pub(super) fn replace_audit_selection(
        &mut self,
        key: AuditResultRowKey,
        cx: &mut Context<Self>,
    ) {
        self.selected_audit_keys.clear();
        self.selected_audit_keys.insert(key.clone());
        self.audit_selection_anchor = Some(key);
        self.refresh_audit_table(cx);
    }

    pub(super) fn select_audit_row_by_key(
        &mut self,
        key: AuditResultRowKey,
        modifiers: Modifiers,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.audit_visible_position_for_key(&key) else {
            return;
        };

        let toggle = modifiers.control || modifiers.platform;
        let extend = modifiers.shift;

        if extend {
            let anchor = self
                .audit_selection_anchor
                .clone()
                .filter(|anchor| self.audit_visible_position_for_key(anchor).is_some())
                .unwrap_or_else(|| key.clone());
            let Some(range_keys) = visible_audit_selection_keys(&self.audit_rows, &anchor, &key)
            else {
                return;
            };
            if !toggle {
                self.selected_audit_keys.clear();
            }
            self.selected_audit_keys.extend(range_keys);
            self.audit_selection_anchor = Some(anchor);
            self.refresh_audit_table(cx);
            return;
        }

        if toggle {
            if !self.selected_audit_keys.insert(key.clone()) {
                self.selected_audit_keys.remove(&key);
            }
            self.audit_selection_anchor = Some(key);
            self.refresh_audit_table(cx);
            return;
        }

        let already_single =
            self.selected_audit_keys.contains(&key) && self.selected_audit_keys.len() == 1;
        self.selected_audit_keys.clear();
        self.selected_audit_keys.insert(key.clone());
        self.audit_selection_anchor = Some(key.clone());
        if already_single {
            self.audit_selection_anchor = Some(key);
        }
        let _ = index;
        self.refresh_audit_table(cx);
    }

    pub(super) fn select_visible(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let indices = self.visible_row_indices();
        for index in indices {
            self.rows[index].selected = true;
        }
        if self.selection_anchor.is_none() {
            self.selection_anchor = self.visible_row_indices().first().copied();
        }
        self.active_path_edit = None;
        self.selected_path_rows.clear();
        self.path_selection_anchor = None;
        for index in self.visible_row_indices() {
            self.prioritize_cache_restore_for_row(self.rows[index].id);
        }
        self.refresh_file_table(cx);
        self.schedule_selected_auto_analysis(window, cx);
        self.schedule_selected_path_resolution_refresh(window, cx);
    }

    pub(super) fn record_job(
        &mut self,
        operation: &str,
        input: PathBuf,
        output: Option<PathBuf>,
        summary: String,
        failed: bool,
    ) {
        self.push_job_history_entry(operation, input, output, summary, failed);
        self.persist();
    }

    pub(super) fn push_job_history_entry(
        &mut self,
        operation: &str,
        input: PathBuf,
        output: Option<PathBuf>,
        summary: String,
        failed: bool,
    ) {
        self.state.job_history.insert(
            0,
            JobHistoryEntry {
                operation: operation.to_string(),
                input,
                output,
                summary,
                failed,
                timestamp: Some(self.i18n().format_timestamp(Local::now())),
            },
        );
        self.state.job_history.truncate(24);
    }

    fn record_auto_analyze_job(&mut self, input: PathBuf, summary: String, failed: bool) {
        self.push_job_history_entry("analyze", input, None, summary, failed);
    }

    pub(super) fn mark_error(
        &mut self,
        job: (u64, u64),
        operation: RowOperation,
        edit_sequence: Option<u64>,
        error: impl ToString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            let Some(index) = shell.accept_job_completion(job, operation, edit_sequence) else {
                return;
            };
            let message = error.to_string();
            let row_id = job.0;
            if matches!(
                operation,
                RowOperation::Clean | RowOperation::DeleteOwnerNodes
            ) {
                if shell.rows[index].unchecked_replace_edits.is_pending() {
                    let revisions = shell.rows[index].reject_replace_check();
                    shell.discard_unchecked_replace_history(row_id, &revisions);
                } else {
                    shell.rows[index].rollback_restage();
                }
                shell.rows[index].invalidate_path_resolution_state();
                shell.request_path_resolution_refresh(row_id, cx);
            }
            shell.rows[index].status = FileStatus::Error(message.clone());
            if matches!(operation, RowOperation::Analyze) {
                shell.record_auto_analyze_job(
                    shell.rows[index].path.clone(),
                    message.clone(),
                    true,
                );
                shell.queue_auto_analyze_completion_refresh(row_id, window, cx);
                shell.schedule_persist_flush(window, cx, false);
            } else {
                shell.refresh_file_table(cx);
                shell.record_job(
                    operation_key(operation),
                    shell.rows[index].path.clone(),
                    None,
                    message.clone(),
                    true,
                );
            }
            if let Some(edit_sequence) = edit_sequence {
                shell.complete_edit_transaction_failure(edit_sequence, row_id);
            }
            shell.refresh_audit_table(cx);
            if !matches!(operation, RowOperation::Analyze) {
                shell.report_edit_detail(message);
            }
            cx.notify();
        })
    }

    pub(super) fn mark_error_by_id(
        &mut self,
        job: (u64, u64),
        operation: RowOperation,
        edit_sequence: Option<u64>,
        error: impl ToString,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mark_error(job, operation, edit_sequence, error, window, cx);
    }

    pub(super) fn apply_job_result(
        &mut self,
        job: (u64, u64),
        operation: RowOperation,
        result: RowJobResult,
        edit_sequence: Option<u64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
        let row_id = job.0;
        let row_missing = shell.index_of_row_id(row_id).is_none();
        let Some(index) = shell.accept_job_completion(job, operation, edit_sequence) else {
            if row_missing
                && matches!(operation, RowOperation::Save)
                && let RowJobResult::Save { output_path, replace_changes, observation_error, .. } = result
            {
                shell.record_job(
                    operation_key(operation),
                    output_path.clone(),
                    Some(output_path),
                    saved_job_summary(replace_changes.as_ref(), observation_error.as_deref()),
                    false,
                );
            }
            return;
        };

        if matches!(operation, RowOperation::Clean | RowOperation::DeleteOwnerNodes) {
            shell.rows[index].confirm_replace_check();
        }
        shell.rows[index].restage_rollback = None;
        shell.rows[index].display_audit_plan_fingerprint = Some(shell.audit_plan_fingerprint.clone());
        match result {
            RowJobResult::ReauditStaged { report_generation, plan_fingerprint, result } => {
                let row = &mut shell.rows[index];
                let current = plan_fingerprint == shell.audit_plan_fingerprint
                    && report_generation == row.staged.reports().audit_generation
                    && row.staged_audit_recheck.as_ref().is_some_and(|request| {
                        request.plan_fingerprint == plan_fingerprint
                            && request.report_generation == report_generation
                            && request.status == StagedAuditRecheckStatus::Running
                    });
                if current {
                    let result = result.and_then(|analyzed| {
                        if analyzed.audit_plan_fingerprint == plan_fingerprint {
                            Ok(analyzed)
                        } else {
                            Err("Staged audit result does not match the requested plan.".to_string())
                        }
                    });
                    match result {
                        Ok(analyzed) => {
                            if let Staged::SceneEdits { staged_reports, .. } = &mut row.staged {
                                staged_reports.audit_generation = job.1;
                                staged_reports.audit_report = Some(analyzed.audit_report);
                                staged_reports.audit_source_lines = analyzed.audit_source_lines;
                                staged_reports.audit_plan_fingerprint = Some(analyzed.audit_plan_fingerprint);
                                staged_reports.audit_mode = Some(analyzed.audit_mode);
                            }
                            row.staged_audit_recheck = None;
                            row.sync_findings_count();
                        }
                        Err(error) => {
                            if let Some(request) = row.staged_audit_recheck.as_mut() {
                                request.status = StagedAuditRecheckStatus::Failed;
                            }
                            let path = row.path.clone();
                            shell.record_auto_analyze_job(path, error, true);
                        }
                    }
                }
            }
            RowJobResult::Analyze(result) => {
                if shell.rows[index].has_staged_edits() {
                    if let Some(sequence) = edit_sequence {
                        shell.complete_edit_transaction_failure(sequence, row_id);
                    }
                    shell.refresh_file_table(cx);
                    let message = BannerMessage::AnalysisStagedPreserved {
                        name: shell.rows[index].name.clone(),
                    };
                    shell.record_auto_analyze_job(
                        shell.rows[index].path.clone(),
                        render_banner_message(&shell.i18n(), &message),
                        false,
                    );
                    shell.status_message = Some(message);
                    shell.finish_row_job_update(row_id, operation, window, cx);
                    cx.notify();
                    return;
                }
                let AnalyzeRowResult {
                    audit_plan_fingerprint,
                    audit_file_state,
                    audit_report,
                    paths_report,
                    dump_report,
                    observe_snapshot,
                    audit_snapshot,
                    audit_mode,
                    elapsed,
                    audit_source_lines,
                } = *result;
                shell.prune_edit_history_for_row_ids(&[row_id]);
                let findings = audit_report.finding_count() - audit_report.allowed_finding_count();
                let path_count = paths_report
                    .as_ref()
                    .map_or(0, |report| report.entries.len());
                let require_count = dump_report
                    .as_ref()
                    .map_or(0, |report| report.requires.len());
                let script_count = dump_report
                    .as_ref()
                    .map_or(0, |report| report.script_entries.len());
                let row_status = if audit_report.is_parse_budget_blocked() {
                    FileStatus::Error(parse_budget_status_message(&audit_report))
                } else {
                    FileStatus::Audited
                };
                shell.rows[index].findings = Some(findings);
                shell.rows[index].set_audit_report(Some(audit_report), audit_file_state);
                shell.rows[index].audit_source_lines = audit_source_lines;
                shell.rows[index].audit_plan_fingerprint = Some(audit_plan_fingerprint.clone());
                shell.rows[index].paths_report = paths_report;
                shell.rows[index].set_dump_report(dump_report);
                shell.rows[index].analyzed_audit_mode = Some(audit_mode);
                shell.rows[index].staged = Staged::None;
                shell.rows[index].applied_replace_preview = None;
                shell.rows[index].replace_changes = None;
                shell.rows[index].replace_artifact_generation = None;
                shell.rows[index].status = row_status;
                shell.rows[index].sync_findings_count();
                if audit_plan_fingerprint != shell.audit_plan_fingerprint {
                    shell.rows[index].mark_analysis_stale();
                    shell.schedule_selected_auto_analysis(window, cx);
                    shell.sync_viewport_auto_analyze(window, cx);
                    shell.schedule_workspace_auto_analysis_if_enabled(window, cx);
                }
                shell.rows[index].invalidate_path_resolution_state();
                shell.queue_path_resolution_backlog_for_row_id(row_id, window, cx);
                shell.status_message = Some(BannerMessage::AnalyzeCompleted {
                    name: shell.rows[index].name.clone(),
                    elapsed,
                });
                shell.record_auto_analyze_job(
                    shell.rows[index].path.clone(),
                    format!(
                        "{findings} finding(s), {path_count} path(s), {require_count} require(s), {script_count} script node(s)"
                    ),
                    false,
                );
                shell.enqueue_cache_writes(observe_snapshot, audit_snapshot, window, cx);
            }
            RowJobResult::SceneEdits {
                source,
                clean_source,
                replace_changes,
                replace_preview,
                audit_plan_fingerprint,
                staged,
                audit_mode,
                staged_audit_report,
                audit_source_lines,
                staged_paths_report,
                staged_dump_report,
                staged_source_bytes,
            } => {
                shell.rows[index].replace_changes = replace_changes;
                let cleaned = staged.preview.cleaned_targets.len();
                let deleted = staged.preview.deleted_path_owner_targets.len();
                shell.rows[index].findings = Some(staged_audit_report.finding_count()
                    - staged_audit_report.allowed_finding_count());
                let current_plan = audit_plan_fingerprint == shell.audit_plan_fingerprint;
                if !current_plan { shell.rows[index].mark_analysis_stale(); }
                shell.rows[index].staged = Staged::SceneEdits {
                    overrides: shell.rows[index].staged.overrides().clone(),
                    artifact: Some(staged.artifact),
                    clean: CleanEdits {
                        targets: staged.preview.cleaned_targets.iter().cloned().collect(),
                        source: clean_source.filter(|_| !staged.preview.cleaned_targets.is_empty()),
                        preview: Some(ExecutionCleanPreview {
                            input_path: staged.preview.input_path.clone(), scene_format: staged.preview.scene_format,
                            operation_mode: staged.preview.operation_mode, validation_state: staged.preview.validation_state,
                            cleaned_targets: staged.preview.cleaned_targets.clone(),
                            removed_script_nodes: staged.preview.removed_script_nodes.clone(),
                            removed_plugin_requires: staged.preview.removed_plugin_requires.clone(),
                        }),
                    },
                    owner_delete: OwnerEdits {
                        targets: staged.preview.deleted_path_owner_targets.iter().cloned().collect(),
                        preview: Some(PathOwnerDeletePreview {
                            input_path: staged.preview.input_path.clone(), scene_format: staged.preview.scene_format,
                            operation_mode: staged.preview.operation_mode, validation_state: staged.preview.validation_state,
                            deleted_targets: staged.preview.deleted_path_owner_targets.clone(),
                        }),
                    },
                    staged_reports: Box::new(StagedReports {
                        audit_generation: job.1,
                        audit_source_lines,
                        source: Some(source),
                        audit_mode: current_plan.then_some(audit_mode), audit_report: Some(staged_audit_report),
                        audit_plan_fingerprint: Some(audit_plan_fingerprint), paths_report: Some(staged_paths_report),
                        dump_report: Some(staged_dump_report), source_bytes: Some(staged_source_bytes),
                    }),
                };
                shell.rows[index].applied_replace_preview = replace_preview;
                shell.rows[index].replace_artifact_generation = None;
                shell.rows[index].status = FileStatus::Dirty;
                shell.rows[index].sync_findings_count();
                shell.rows[index].invalidate_path_resolution_state();
                shell.request_path_resolution_refresh(row_id, cx);
                shell.record_job(
                    operation_key(operation),
                    shell.rows[index].path.clone(),
                    None,
                    match super::path::replace_skip_summary(shell.rows[index].replace_changes.as_ref()) {
                        Some(summary) => format!("{cleaned} clean target(s), {deleted} owner node(s) staged; {summary}"),
                        None => format!("{cleaned} clean target(s), {deleted} owner node(s) staged"),
                    },
                    false,
                );
                if let Some(edit_sequence) = edit_sequence {
                    shell.complete_edit_transaction_success(edit_sequence, row_id);
                }
            }
            RowJobResult::ToAscii { report, artifact, destination_source } => {
                shell.rows[index].replace_changes = None;
                shell.rows[index].staged = Staged::ToAscii { report: Some(report), artifact: Some(artifact), destination_source };
                shell.rows[index].applied_replace_preview = None;
                shell.rows[index].replace_artifact_generation = None;
                shell.rows[index].status = FileStatus::Dirty;
                shell.record_job(
                    operation_key(operation),
                    shell.rows[index].path.clone(),
                    None,
                    "staged".to_string(),
                    false,
                );
                if let Some(edit_sequence) = edit_sequence {
                    shell.complete_edit_transaction_success(edit_sequence, row_id);
                }
            }
            RowJobResult::Save {
                promotion, observation_error, saved_paths_report, output_path, audit_file_state,
                replace_changes, replace_preview,
            } => {
                shell.rows[index].replace_changes = replace_changes;
                shell.rows[index].applied_replace_preview = replace_preview;
                shell.prune_edit_history_for_row_ids(&[row_id]);
                let is_ascii = matches!(promotion, SavePromotion::ToAscii);
                let saved_file_is_current = audit_file_state.is_some();
                match promotion {
                    SavePromotion::ToAscii => {}
                    SavePromotion::Unanalyzed => {
                        shell.rows[index].mark_analysis_stale();
                        if !saved_file_is_current {
                            shell.rows[index].set_audit_report(None, None);
                            shell.rows[index].audit_plan_fingerprint = None;
                        }
                    }
                    SavePromotion::Reports(reports) => {
                        if saved_file_is_current && reports.audit_plan_fingerprint.as_deref() == Some(shell.audit_plan_fingerprint.as_str())
                            && let Some(report) = reports.audit_report {
                            shell.rows[index].set_audit_report(Some(report), audit_file_state);
                            shell.rows[index].audit_source_lines = reports.audit_source_lines;
                            shell.rows[index].audit_plan_fingerprint = reports.audit_plan_fingerprint;
                            if let Some(mode) = reports.audit_mode { shell.rows[index].analyzed_audit_mode = Some(mode); }
                        } else {
                            shell.rows[index].set_audit_report(None, None);
                            shell.rows[index].audit_plan_fingerprint = None;
                            shell.rows[index].findings = None;
                            shell.rows[index].mark_analysis_stale();
                        }
                        if let Some(report) = reports.dump_report.filter(|_| saved_file_is_current) { shell.rows[index].set_dump_report(Some(report)); }
                    }
                }
                if !is_ascii {
                    if !saved_file_is_current {
                        shell.rows[index].set_dump_report(None);
                    }
                    if saved_paths_report.is_none() || !saved_file_is_current { shell.rows[index].mark_analysis_stale(); }
                    shell.rows[index].paths_report = saved_paths_report.filter(|_| saved_file_is_current);
                }
                shell.rows[index].staged = Staged::None;
                shell.rows[index].replace_artifact_generation = None;
                shell.rows[index].status = observation_error.as_ref().map_or(FileStatus::Saved, |error| {
                    FileStatus::SavedWithWarning(shell.i18n().format(
                        "file_status.saved_observation_failed",
                        &[("message", error.clone())],
                    ))
                });
                shell.rows[index].sync_findings_count();
                shell.rows[index].invalidate_path_resolution_state();
                shell.request_path_resolution_refresh(row_id, cx);
                shell.record_job(
                    operation_key(operation),
                    shell.rows[index].path.clone(),
                    Some(output_path),
                    saved_job_summary(shell.rows[index].replace_changes.as_ref(), observation_error.as_deref()),
                    false,
                );
                if shell.rows[index].selected {
                    shell.schedule_selected_auto_analysis(window, cx);
                }
                shell.schedule_workspace_auto_analysis_if_enabled(window, cx);
            }
        }

        shell.finish_row_job_update(row_id, operation, window, cx);
            })
    }

    fn finish_row_job_update(
        &mut self,
        row_id: u64,
        operation: RowOperation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(operation, RowOperation::ReauditStaged) {
            self.refresh_file_table(cx);
            self.dispatch_auto_analyze_jobs(window, cx);
            cx.notify();
        } else if matches!(operation, RowOperation::Analyze) {
            self.refresh_audit_table(cx);
            self.queue_auto_analyze_completion_refresh(row_id, window, cx);
            self.schedule_persist_flush(window, cx, false);
        } else {
            self.refresh_file_table(cx);
            self.refresh_app_menus(window, cx);
            self.persist();
        }
    }

    pub(super) fn spawn_row_job(
        &mut self,
        row_id: u64,
        operation: RowOperation,
        target_tab: Option<ResultTab>,
        edit_sequence: Option<u64>,
        window: &mut Window,
        cx: &mut Context<Self>,
        job: impl FnOnce(PathBuf) -> Result<RowJobResult, String> + Send + 'static,
    ) -> Option<u64> {
        if !self.admit_mutation(row_id, RowMutation::Job(operation), cx) {
            if let Some(sequence) = edit_sequence {
                self.complete_edit_transaction_failure(sequence, row_id);
            }
            return None;
        }
        let index = self.index_of_row_id(row_id)?;
        let job_id = self.next_row_job_id();
        if matches!(
            operation,
            RowOperation::Clean | RowOperation::DeleteOwnerNodes
        ) {
            self.rows[index].remember_restage();
            if let Staged::SceneEdits { artifact, .. } = &mut self.rows[index].staged {
                *artifact = None;
            }
        }

        let save_output_path = if matches!(operation, RowOperation::Save) {
            self.save_target_path_for_row(index)
        } else {
            None
        };
        self.rows[index].busy = Some((operation, job_id));
        self.refresh_audit_table(cx);
        let path = self.rows[index].path.clone();
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let result = executor.spawn(async move { job(path) }).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, window: &mut Window, cx: &mut Context<GuiShell>| {
                            shell.with_audit_refresh_batch(cx, |shell, cx| {
                                let owns_job = shell.index_of_row_id(row_id).is_some_and(|index| {
                                    shell.rows[index]
                                        .busy
                                        .is_some_and(|(_, current)| current == job_id)
                                });
                                if owns_job && let Some(target_tab) = target_tab {
                                    shell.set_tab(target_tab, window, cx);
                                }
                                match result {
                                    Ok(result) => shell.apply_job_result(
                                        (row_id, job_id),
                                        operation,
                                        result,
                                        edit_sequence,
                                        window,
                                        cx,
                                    ),
                                    Err(err)
                                        if shell.index_of_row_id(row_id).is_none()
                                            && save_output_path.is_some() =>
                                    {
                                        if let Some(sequence) = edit_sequence {
                                            shell.complete_edit_transaction_failure(
                                                sequence, row_id,
                                            );
                                        }
                                        let output_path =
                                            save_output_path.expect("save output path");
                                        shell.record_job(
                                            operation_key(operation),
                                            output_path.clone(),
                                            Some(output_path),
                                            err,
                                            true,
                                        );
                                    }
                                    Err(err) => shell.mark_error_by_id(
                                        (row_id, job_id),
                                        operation,
                                        edit_sequence,
                                        err,
                                        window,
                                        cx,
                                    ),
                                }
                                cx.notify();
                            });
                        },
                    );
                }
            })
            .detach();
        Some(job_id)
    }

    pub(super) fn run_clean(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let selected = self.selected_indices();
        let needs_reaudit = selected.iter().any(|&row_index| {
            self.rows[row_index].audit_report.is_some()
                && !self.rows[row_index].analysis_current_for(self.state.audit_mode)
        });
        let targets_by_row = self.file_threat_clean_targets_by_row(selected);
        if !bulk_enabled(targets_by_row.len()) {
            self.status_message = Some(if needs_reaudit {
                BannerMessage::SelectedFilesNeedReaudit
            } else {
                BannerMessage::SelectFilesFirst
            });
            return;
        }

        self.stage_file_threat_targets(targets_by_row, window, cx);
    }

    pub(super) fn run_delete_ui_configuration_script_node(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let selected = self.selected_indices();
        if !bulk_enabled(selected.len()) {
            self.status_message = Some(BannerMessage::SelectFilesFirst);
            return;
        }
        let row_indices = selected
            .into_iter()
            .filter(|&row_index| {
                self.rows[row_index]
                    .display_dump_report()
                    .is_none_or(|report| {
                        report
                            .script_entries
                            .iter()
                            .any(|entry| entry.name == UI_CONFIGURATION_SCRIPT_NODE_NAME)
                    })
            })
            .collect::<Vec<_>>();
        if row_indices.is_empty() {
            return;
        }

        self.stage_script_node_clean_target(
            row_indices,
            UI_CONFIGURATION_SCRIPT_NODE_NAME,
            ResultTab::Audit,
            window,
            cx,
        );
    }

    pub(super) fn run_file_context_clean_from_row(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_indices) = self.selected_indices_if_clicked_row_selected(row_id) else {
            return;
        };
        let targets_by_row = self.file_threat_clean_targets_by_row(row_indices);
        if !bulk_enabled(targets_by_row.len()) {
            return;
        }

        self.stage_file_threat_targets(targets_by_row, window, cx);
    }

    pub(super) fn run_file_context_delete_ui_configuration_script_node_from_row(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_indices) = self.context_indices_from_row(row_id) else {
            return;
        };
        let row_indices =
            row_indices
                .into_iter()
                .filter(|&row_index| {
                    self.rows.get(row_index).is_some_and(|row| {
                        row.display_dump_report().is_some_and(|report| {
                            report
                                .script_entries
                                .iter()
                                .any(|entry| entry.name == UI_CONFIGURATION_SCRIPT_NODE_NAME)
                        }) && !row.staged.clean().targets.contains(
                            &ExecutionCleanTarget::ScriptNode {
                                node_name: UI_CONFIGURATION_SCRIPT_NODE_NAME.to_string(),
                            },
                        )
                    })
                })
                .collect::<Vec<_>>();
        if !bulk_enabled(row_indices.len()) {
            return;
        }

        self.stage_script_node_clean_target(
            row_indices,
            UI_CONFIGURATION_SCRIPT_NODE_NAME,
            ResultTab::Audit,
            window,
            cx,
        );
    }

    pub(super) fn undo_file_context_changes_from_row(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(row_indices) = self.selected_indices_if_clicked_row_selected(row_id) else {
            return;
        };
        let row_ids = row_indices
            .into_iter()
            .filter_map(|row_index| self.rows.get(row_index).map(|row| row.id))
            .collect::<Vec<_>>();
        self.undo_row_changes_for_ids(row_ids, window, cx);
    }

    fn stage_file_threat_targets(
        &mut self,
        targets_by_row: Vec<(usize, BTreeSet<ExecutionCleanTarget>)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let row_ids = targets_by_row
            .iter()
            .filter_map(|(index, _)| self.rows.get(*index).map(|row| row.id))
            .collect();
        self.with_mutation_targets(row_ids, RowMutation::SceneEdit, cx, |shell, indices, cx| {
            let targets_by_row = targets_by_row
                .into_iter()
                .filter(|(index, _)| indices.contains(index))
                .collect::<Vec<_>>();
            let row_indices = targets_by_row
                .iter()
                .map(|(row_index, _)| *row_index)
                .collect::<Vec<_>>();
            let edit_sequence = shell.begin_edit_transaction(&row_indices);
            for (row_index, targets) in targets_by_row {
                shell.stage_clean_targets_for_row(
                    row_index,
                    targets,
                    ResultTab::Audit,
                    edit_sequence,
                    window,
                    cx,
                );
            }
        });
    }

    fn stage_script_node_clean_target(
        &mut self,
        row_indices: Vec<usize>,
        node_name: &str,
        target_tab: ResultTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_mutation_targets(
            self.row_ids_for_indices(&row_indices),
            RowMutation::SceneEdit,
            cx,
            |shell, row_indices, cx| {
                let target = ExecutionCleanTarget::ScriptNode {
                    node_name: node_name.to_string(),
                };
                let edit_sequence = shell.begin_edit_transaction(&row_indices);
                for row_index in row_indices {
                    let mut next_targets = shell.rows[row_index].staged.clean().targets.clone();
                    next_targets.insert(target.clone());
                    shell.stage_clean_targets_for_row(
                        row_index,
                        next_targets,
                        target_tab,
                        edit_sequence,
                        window,
                        cx,
                    );
                }
            },
        );
    }

    pub(super) fn file_threat_clean_targets_by_row(
        &self,
        row_indices: Vec<usize>,
    ) -> Vec<(usize, BTreeSet<ExecutionCleanTarget>)> {
        row_indices
            .into_iter()
            .filter_map(|row_index| {
                if !self.rows[row_index].analysis_current_for(self.state.audit_mode) {
                    return None;
                }
                let mut next_targets = self.rows[row_index].staged.clean().targets.clone();
                next_targets.extend(clean_targets_for_threat_findings(&self.rows[row_index]));
                (!next_targets.is_empty()).then_some((row_index, next_targets))
            })
            .collect()
    }

    fn selected_indices_if_clicked_row_selected(&self, row_id: u64) -> Option<Vec<usize>> {
        let row_index = self.index_of_row_id(row_id)?;
        self.rows
            .get(row_index)
            .is_some_and(|row| row.selected)
            .then(|| self.selected_indices())
    }

    fn context_indices_from_row(&self, row_id: u64) -> Option<Vec<usize>> {
        let row_index = self.index_of_row_id(row_id)?;
        let row = self.rows.get(row_index)?;
        if row.selected {
            Some(self.selected_indices())
        } else {
            Some(vec![row_index])
        }
    }

    pub(super) fn run_to_ascii(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.with_mutation_targets(
            self.row_ids_for_indices(&self.selected_indices()),
            RowMutation::Job(RowOperation::ToAscii),
            cx,
            |shell, selected, cx| {
                if !bulk_enabled(selected.len()) {
                    shell.status_message = Some(BannerMessage::SelectFilesFirst);
                    return;
                }

                let edit_sequence = shell.begin_edit_transaction(&selected);
                for index in selected {
                    let row_id = shell.rows[index].id;
                    let options = shell.scene_materialize_options(OperationMode::Forensic);
                    let analysis_source = GuiAnalysisSource::for_row(&shell.rows[index]);
                    let reanalysis_required = shell.i18n().text("banner.edit_requires_reanalysis");
                    shell.spawn_row_job(
                        row_id,
                        RowOperation::ToAscii,
                        Some(ResultTab::Overview),
                        edit_sequence,
                        window,
                        cx,
                        move |path| {
                            let before = GuiFileState::read(&path).ok(); // scene-io: background
                            let staged = stage_maya_ascii_with_options(&path, &options)
                                .map_err(|err| err.to_string())?;
                            if staged.report.scene_format == SceneFormat::Ma {
                                let after = GuiFileState::read(&path).ok(); // scene-io: background
                                let acquired_file_state = before.filter(|_| before == after);
                                let source = source_fingerprint(&staged.artifact.bytes);
                                if !analysis_source
                                    .matches_acquisition(&source, acquired_file_state)
                                {
                                    return Err(reanalysis_required);
                                }
                            }
                            let destination_source =
                                read_destination_source(&staged.artifact.suggested_output_path)
                                    .map_err(|error| error.to_string())?;
                            Ok(RowJobResult::ToAscii {
                                destination_source,
                                report: staged.report,
                                artifact: staged.artifact,
                            })
                        },
                    );
                }
            },
        );
    }

    pub(super) fn run_replace(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_replace_dialog(window, cx);
    }

    pub(super) fn run_save_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.with_mutation_targets(
            self.rows
                .iter()
                .filter(|row| row.selected && row.dirty())
                .map(|row| row.id)
                .collect(),
            RowMutation::Job(RowOperation::Save),
            cx,
            |shell, indices, cx| {
                let targets = indices;
                if !save_enabled(targets.len()) {
                    shell.status_message = Some(BannerMessage::NothingSelectedDirtyToSave);
                    return;
                }
                shell.spawn_save_jobs(targets, window, cx);
            },
        );
    }

    pub(super) fn run_save_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let targets = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| row.dirty().then_some(index))
            .collect::<Vec<_>>();
        if targets.is_empty() {
            self.status_message = Some(BannerMessage::NothingDirtyToSave);
            return;
        }
        self.confirm_save_all(targets, window, cx);
    }

    pub(super) fn run_context_save_from_row(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            self.admit_mutation(row_id, RowMutation::Job(RowOperation::Save), cx);
            return;
        };
        let row_ids = if self.rows[index].selected {
            self.row_ids_for_indices(&self.selected_indices())
        } else {
            vec![row_id]
        };
        self.with_mutation_targets(
            row_ids
                .into_iter()
                .filter(|id| {
                    self.index_of_row_id(*id)
                        .is_some_and(|index| self.rows[index].dirty())
                })
                .collect(),
            RowMutation::Job(RowOperation::Save),
            cx,
            |shell, indices, cx| {
                let targets = indices;
                if !save_enabled(targets.len()) {
                    shell.status_message = Some(BannerMessage::NothingSelectedDirtyToSave);
                    return;
                }
                shell.spawn_save_jobs(targets, window, cx);
            },
        );
    }

    pub(super) fn spawn_save_jobs(
        &mut self,
        targets: Vec<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let targets = targets
            .into_iter()
            .filter(|index| {
                self.rows.get(*index).is_some_and(|row| {
                    row.dirty()
                        || matches!(
                            row.staged,
                            Staged::SceneEdits { .. } | Staged::ToAscii { .. }
                        )
                })
            })
            .collect::<Vec<_>>();
        self.with_mutation_targets(
            self.row_ids_for_indices(&targets),
            RowMutation::Job(RowOperation::Save),
            cx,
            |shell, targets, cx| {
                let backup_location = shell.state.backup_location;
                let mut missing = 0;
                let mut waiting = false;
                for index in targets {
                    if shell.rows[index].unchecked_replace_edits.is_pending() {
                        let message = shell.i18n().text("banner.save_waiting_for_edit_check");
                        shell.record_job(operation_key(RowOperation::Save), shell.rows[index].path.clone(), None, message, true);
                        waiting = true;
                        continue;
                    }
                    let Some(path) = shell.save_target_path_for_row(index) else {
                        let message = shell.i18n().text("banner.missing_staged_artifact");
                        shell.rows[index].status = FileStatus::Error(message.clone());
                        shell.record_job(operation_key(RowOperation::Save), shell.rows[index].path.clone(), None, message, true);
                        missing += 1;
                        continue;
                    };
                    let row_id = shell.rows[index].id;
                    let row = &shell.rows[index];
                    let is_replace = matches!(row.staged, Staged::Replace { .. });
                    let is_ascii = matches!(row.staged, Staged::ToAscii { .. });
                    let destination_source = match &row.staged {
                        Staged::ToAscii { destination_source, .. } => destination_source.clone(),
                        _ => None,
                    };
                    let promotion = row.save_promotion();
                    let artifact = row.staged.artifact().clone();
                    let replace_changes = row.replace_changes.clone();
                    let replace_preview = row.replace_preview().clone();
                    let artifact_current = row.replace_artifact_is_current();
                    let source = row.staged.source().cloned();
                    let source_changed = shell.i18n().text("banner.save_source_changed");
                    let reanalysis_required = shell.i18n().text("banner.edit_requires_reanalysis");
                    let report = row.paths_report.clone();
                    let staged_paths_report = row.staged.reports().paths_report.as_ref().filter(|_| {
                        matches!(row.staged, Staged::SceneEdits { .. })
                            && artifact.as_ref().is_some_and(|artifact| {
                                row.staged.reports().source_bytes.as_deref() == Some(artifact.bytes.as_slice())
                            })
                    }).cloned();
                    let overrides = replace_overrides_for_row(row).unwrap_or_default();
                    let options = shell.scene_materialize_options(OperationMode::Forensic);
                    shell.spawn_row_job(
                row_id,
                RowOperation::Save,
                None,
                None,
                window,
                cx,
                move |_input_path| {
                    let mut replace_changes = replace_changes;
                    let mut replace_preview = replace_preview;
                    if !is_ascii && source.as_ref().is_none_or(|source| {
                        is_replace && !artifact_current && report.as_ref().and_then(|report| report.source.as_ref()) != Some(source)
                    }) {
                        return Err(source_changed);
                    }
                    let artifact = if is_replace {
                            if artifact_current {
                                artifact
                                    .ok_or_else(|| "missing staged replace artifact".to_string())?
                            } else {
                                let report = report
                                    .ok_or_else(|| "missing path report for save".to_string())?;
                                validate_save_source(&path, source.as_ref(), &source_changed)
                                    .map_err(|err| err.to_string())?;
                                let staged = stage_replace_scene_paths_with_overrides_in_report_with_options(
                                    &report, &overrides, &options,
                                ).map_err(|err| edit_error_message(&err, &reanalysis_required))?;
                                replace_changes = Some(staged.changes);
                                replace_preview = Some(staged.preview);
                                staged.artifact
                            }
                    } else {
                        artifact.ok_or_else(|| "missing staged artifact for save".to_string())?
                    };
                    if is_ascii && !read_destination_source(&path).is_ok_and(|current| current == destination_source) {
                        return Err(source_changed);
                    }
                    save_staged_artifact_with_backup(
                        &artifact, &path, backup_location,
                        source.as_ref().filter(|_| !is_ascii).map(|source| (source, source_changed.as_str())),
                    ).map_err(|err| err.to_string())?;
                    let audit_file_state = GuiFileState::read(&path).ok(); // scene-io: background
                    let saved_paths = if is_ascii {
                        Ok(None)
                    } else if let Some(mut report) = staged_paths_report {
                        report.scene_path = path.clone();
                        Ok(Some(report))
                    } else {
                        Loader::new(options.load_options().clone())
                            .observe_bytes(&path, artifact.scene_format,
                                maya_scene_kit_observe::scene::ValidationState::CopiedUnvalidated,
                                artifact.bytes)
                            .and_then(|observation| observation.scene_paths_report(PathKind::All))
                            .map(Some)
                            .map_err(|error| error.to_string())
                    };
                    let (saved_paths_report, observation_error) = match saved_paths {
                        Ok(report) => (report, None),
                        Err(error) => (None, Some(error)),
                    };
                    let audit_file_state = file_state_if_unchanged(&path, audit_file_state, GuiFileState::read); // scene-io: background
                    Ok(RowJobResult::Save {
                        promotion,
                        observation_error,
                        saved_paths_report,
                        replace_changes,
                        replace_preview,
                        audit_file_state,
                        output_path: path,
                    })
                },
            );
                    cx.notify();
                }
                if waiting {
                    shell.report_edit_detail(shell.i18n().text("banner.save_waiting_for_edit_check"));
                    cx.notify();
                }
                if missing > 0 {
                    shell.report_mutation_rejections(MutationRejections { missing_artifacts: missing, ..Default::default() }, cx);
                    shell.refresh_file_table(cx);
                    cx.notify();
                }
            },
        );
    }
}
