use std::ops::Range;

use super::{
    path::background::{
        PathResolutionRefreshInput, PathTaskKind, resolution_lane, resolve_path_portion,
        spawn_path_background,
    },
    *,
};

pub(super) const FILE_LIST_MEMBERSHIP_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const AUTO_ANALYZE_VISIBLE_REFRESH_DEBOUNCE: Duration = Duration::from_millis(33);
const AUTO_ANALYZE_FULL_REFRESH_DEBOUNCE: Duration = Duration::from_millis(1500);
const AUTO_ANALYZE_PROGRESS_NOTIFY_INTERVAL: usize = 32;
const PATH_RESOLUTION_REFRESH_DEBOUNCE: Duration = Duration::from_millis(33);

impl GuiShell {
    pub(super) fn invalidate_file_list_membership_refresh(&mut self) {
        let state = &mut self.auto_analyze_refresh_state;
        state.membership_generation = state.membership_generation.wrapping_add(1);
        state.membership_dirty = false;
        state.membership_timer_pending = false;
    }

    pub(super) fn request_file_list_membership_refresh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        let state = &mut self.auto_analyze_refresh_state;
        state.membership_dirty = true;
        if state.membership_timer_pending {
            return;
        }
        state.membership_timer_pending = true;
        let generation = state.membership_generation;
        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(FILE_LIST_MEMBERSHIP_REFRESH_INTERVAL).await;
                    let _ =
                        async_cx.update_window_entity(&view, |shell: &mut GuiShell, window, cx| {
                            if shell.auto_analyze_refresh_state.membership_generation != generation
                            {
                                return;
                            }
                            shell.auto_analyze_refresh_state.membership_timer_pending = false;
                            if shell.auto_analyze_refresh_state.membership_dirty {
                                shell.refresh_file_list_membership(window, cx);
                            }
                        });
                }
            })
            .detach();
    }

    fn refresh_file_list_membership(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.workspace_scan_active() {
            return;
        }
        self.auto_analyze_refresh_state.membership_dirty = false;
        let visible = compute_visible_row_indices_for(&self.rows, &self.state, self.file_sort);
        if visible == self.visible_rows {
            return;
        }
        self.visible_rows = visible;
        self.refresh_file_table_from_current_visible_rows(cx);
        let end = self
            .file_table_viewport_range
            .end
            .min(self.visible_rows.len());
        let start = self.file_table_viewport_range.start.min(end);
        self.file_table_viewport_range = start..end;
        self.sync_visible_path_resolution_refresh(window, cx);
        if self.state.workspace_auto_analyze && self.cache_restore_active() {
            self.sync_viewport_auto_analyze(window, cx);
        }
        cx.notify();
    }

    pub(super) fn toggle_workspace_auto_analyze(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state.workspace_auto_analyze = !self.state.workspace_auto_analyze;
        self.refresh_app_menus(window, cx);
        if self.state.workspace_auto_analyze {
            self.schedule_workspace_auto_analysis(window, cx);
        } else {
            self.cancel_workspace_auto_analysis();
        }
        self.persist();
    }

    pub(super) fn apply_search_query(&mut self, cx: &mut Context<Self>) {
        self.state.search_query = self.search_input.read(cx).value().to_string();
        self.refresh_file_table(cx);
        self.persist();
    }

    pub(super) fn toggle_file_list_findings_filter(&mut self, cx: &mut Context<Self>) {
        self.state.file_list_findings_only = !self.state.file_list_findings_only;
        self.refresh_file_table(cx);
        self.persist();
    }

    pub(super) fn toggle_file_list_missing_filter(&mut self, cx: &mut Context<Self>) {
        self.state.file_list_missing_only = !self.state.file_list_missing_only;
        self.refresh_file_table(cx);
        self.persist();
    }

    pub(super) fn toggle_file_list_no_workspace_filter(&mut self, cx: &mut Context<Self>) {
        self.state.file_list_no_workspace_only = !self.state.file_list_no_workspace_only;
        self.refresh_file_table(cx);
        self.persist();
    }

    pub(super) fn toggle_file_list_dirty_filter(&mut self, cx: &mut Context<Self>) {
        self.state.file_list_dirty_only = !self.state.file_list_dirty_only;
        self.refresh_file_table(cx);
        self.persist();
    }

    pub(super) fn apply_path_search_query(&mut self, cx: &mut Context<Self>) {
        self.path_search_query = self.path_search_input.read(cx).value().to_string();
        self.refresh_path_table(cx);
    }

    pub(super) fn apply_audit_search_query(&mut self, cx: &mut Context<Self>) {
        self.audit_search_query = self.audit_search_input.read(cx).value().to_string();
        self.refresh_audit_table(cx);
    }

    pub(super) fn set_tab(&mut self, tab: ResultTab, window: &mut Window, cx: &mut Context<Self>) {
        self.state.active_tab = tab;
        self.refresh_file_table(cx);
        if matches!(tab, ResultTab::Paths) {
            self.schedule_selected_path_resolution_refresh(window, cx);
        }
        self.persist();
    }

    fn can_auto_analyze_row(&self, row: &SceneRow, audit_mode: AuditModePreference) -> bool {
        self.can_mutate(row.id, RowMutation::Job(RowOperation::Analyze))
            .is_ok()
            && !row.dirty()
            && !row.analysis_current_for(audit_mode)
            && !matches!(row.status, FileStatus::Error(_))
    }

    fn auto_analyze_candidate_row_ids(
        &self,
        priority: AutoAnalyzePriority,
        audit_mode: AuditModePreference,
    ) -> Vec<u64> {
        match priority {
            AutoAnalyzePriority::High => self
                .rows
                .iter()
                .filter(|row| row.selected)
                .filter(|row| self.can_auto_analyze_row(row, audit_mode))
                .map(|row| row.id)
                .collect(),
            AutoAnalyzePriority::Viewport => self.viewport_auto_analyze_row_ids(audit_mode),
            AutoAnalyzePriority::Low => self
                .rows
                .iter()
                .filter(|row| self.can_auto_analyze_row(row, audit_mode))
                .map(|row| row.id)
                .collect(),
        }
    }

    fn viewport_auto_analyze_row_ids(&self, audit_mode: AuditModePreference) -> Vec<u64> {
        let end = self
            .file_table_viewport_range
            .end
            .min(self.visible_rows.len());
        let start = self.file_table_viewport_range.start.min(end);
        self.visible_rows[start..end]
            .iter()
            .filter_map(|row_ix| self.rows.get(*row_ix))
            .filter(|row| self.can_auto_analyze_row(row, audit_mode))
            .map(|row| row.id)
            .collect()
    }

    pub(super) fn update_file_table_viewport_range(
        &mut self,
        visible_range: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let end = visible_range.end.min(self.visible_rows.len());
        let start = visible_range.start.min(end);
        let visible_range = start..end;
        if self.file_table_viewport_range == visible_range {
            return;
        }
        self.file_table_viewport_range = visible_range;
        self.sync_visible_path_resolution_refresh(window, cx);
        if self.state.workspace_auto_analyze && self.cache_restore_active() {
            self.sync_viewport_auto_analyze(window, cx);
        }
    }

    pub(super) fn sync_viewport_auto_analyze(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let audit_mode = self.state.audit_mode;
        let targets = self.viewport_auto_analyze_row_ids(audit_mode);
        self.auto_analyze_queue.replace_pending_viewport(targets);
        self.dispatch_auto_analyze_jobs(window, cx);
    }

    pub(super) fn cancel_selected_auto_analysis(&mut self) {
        self.selected_auto_analyze_generation =
            self.selected_auto_analyze_generation.wrapping_add(1);
        self.auto_analyze_queue.clear_pending_high();
    }

    pub(super) fn cancel_workspace_auto_analysis(&mut self) {
        self.workspace_auto_analyze_generation =
            self.workspace_auto_analyze_generation.wrapping_add(1);
        self.auto_analyze_queue.clear_pending_low();
        self.auto_analyze_queue.pending_viewport.clear();
        self.workspace_auto_analyze_started_at = None;
    }

    pub(super) fn cancel_all_auto_analysis(&mut self) {
        self.selected_auto_analyze_generation =
            self.selected_auto_analyze_generation.wrapping_add(1);
        self.workspace_auto_analyze_generation =
            self.workspace_auto_analyze_generation.wrapping_add(1);
        self.auto_analyze_queue.reset();
        self.workspace_auto_analyze_started_at = None;
        self.cancel_auto_analyze_refresh();
    }

    pub(super) fn schedule_selected_auto_analysis(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_auto_analyze_generation =
            self.selected_auto_analyze_generation.wrapping_add(1);
        let generation = self.selected_auto_analyze_generation;
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(AUTO_ANALYZE_DEBOUNCE).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, window: &mut Window, cx: &mut Context<GuiShell>| {
                            if shell.selected_auto_analyze_generation != generation {
                                return;
                            }
                            shell.run_selected_auto_analysis(window, cx);
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn run_selected_auto_analysis(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let audit_mode = self.state.audit_mode;
        let targets = self.auto_analyze_candidate_row_ids(AutoAnalyzePriority::High, audit_mode);
        self.auto_analyze_queue
            .enqueue_many(targets, AutoAnalyzePriority::High);
        self.dispatch_auto_analyze_jobs(window, cx);
    }

    pub(super) fn schedule_workspace_auto_analysis_if_enabled(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.state.workspace_auto_analyze {
            self.schedule_workspace_auto_analysis(window, cx);
        } else {
            self.cancel_workspace_auto_analysis();
        }
    }

    pub(super) fn schedule_workspace_auto_analysis(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.state.workspace_auto_analyze || self.rows.is_empty() {
            return;
        }
        self.workspace_auto_analyze_generation =
            self.workspace_auto_analyze_generation.wrapping_add(1);
        let generation = self.workspace_auto_analyze_generation;
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(AUTO_ANALYZE_DEBOUNCE).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, window: &mut Window, cx: &mut Context<GuiShell>| {
                            if shell.workspace_auto_analyze_generation != generation
                                || !shell.state.workspace_auto_analyze
                            {
                                return;
                            }
                            shell.run_workspace_auto_analysis(window, cx);
                            cx.notify();
                        },
                    );
                }
            })
            .detach();
    }

    pub(super) fn run_workspace_auto_analysis(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let audit_mode = self.state.audit_mode;
        let targets = self.auto_analyze_candidate_row_ids(AutoAnalyzePriority::Low, audit_mode);
        if !targets.is_empty() && self.workspace_auto_analyze_started_at.is_none() {
            self.workspace_auto_analyze_started_at = Some(Instant::now());
        }
        self.auto_analyze_queue
            .enqueue_many(targets, AutoAnalyzePriority::Low);
        if self.cache_restore_active() {
            self.sync_viewport_auto_analyze(window, cx);
            return;
        }
        self.dispatch_auto_analyze_jobs(window, cx);
    }

    pub(super) fn dispatch_auto_analyze_jobs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
            let audit_mode = shell.state.audit_mode;
            let allow_low_priority = !shell.cache_restore_active();
            while shell.active_audit_job_count() < shell.state.auto_analyze_parallelism_limit() {
                let Some(row_id) = shell.auto_analyze_queue.pop_next(allow_low_priority) else {
                    break;
                };
                let Some(index) = shell.index_of_row_id(row_id) else {
                    shell.auto_analyze_queue.complete(row_id);
                    continue;
                };
                if !shell.can_auto_analyze_row(&shell.rows[index], audit_mode) {
                    shell.auto_analyze_queue.complete(row_id);
                    continue;
                }
                let generation = shell.auto_analyze_queue.generation;
                shell.spawn_auto_analyze_job(row_id, generation, window, cx, audit_mode);
            }
        })
    }

    fn spawn_auto_analyze_job(
        &mut self,
        row_id: u64,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
        audit_mode: AuditModePreference,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            self.auto_analyze_queue.complete(row_id);
            return;
        };
        if !self.admit_mutation(row_id, RowMutation::Job(RowOperation::Analyze), cx) {
            self.auto_analyze_queue.complete(row_id);
            return;
        }
        let job_id = self.next_row_job_id();
        self.rows[index].busy = Some((RowOperation::Analyze, job_id));
        self.refresh_audit_table(cx);
        let path = self.rows[index].path.clone();
        let plan = Arc::clone(&self.audit_plan);
        let load_options = self.scene_load_options();
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    let result = executor
                        .spawn(async move {
                            analyze_row_with_options(&path, audit_mode, &load_options, &plan)
                        })
                        .await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, window: &mut Window, cx: &mut Context<GuiShell>| {
                            shell.finish_auto_analyze_job(
                                (row_id, job_id),
                                generation,
                                result,
                                window,
                                cx,
                            );
                        },
                    );
                }
            })
            .detach();
    }

    fn finish_auto_analyze_job(
        &mut self,
        job: (u64, u64),
        generation: u64,
        result: Result<RowJobResult, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.with_audit_refresh_batch(cx, |shell, cx| {
        let (row_id, job_id) = job;
        let newer_analysis = shell.index_of_row_id(row_id).is_some_and(|index| {
            matches!(shell.rows[index].busy, Some((RowOperation::Analyze, current)) if current != job_id)
        });
        if shell.auto_analyze_queue.generation == generation && !newer_analysis {
            shell.auto_analyze_queue.complete(row_id);
        }
        match result {
            Ok(result) => {
                shell.apply_job_result(job, RowOperation::Analyze, result, None, window, cx)
            }
            Err(err) => shell.mark_error_by_id(job, RowOperation::Analyze, None, err, window, cx),
        }
        if shell.auto_analyze_queue.generation == generation {
            shell.dispatch_auto_analyze_jobs(window, cx);
            if shell.auto_analyze_queue.remaining_count() == 0 {
                shell.flush_pending_auto_analyze_refresh(cx);
            }
            shell.maybe_finish_workspace_auto_analyze_batch(window, cx);
        }
        if shell.should_notify_auto_analyze_progress(row_id) {
            cx.notify();
        }
            })
    }

    fn selected_path_resolution_row_ids(&self) -> Vec<u64> {
        if !matches!(self.state.active_tab, ResultTab::Paths) {
            return Vec::new();
        }
        self.rows
            .iter()
            .filter(|row| row.selected && row.needs_path_resolution_refresh())
            .map(|row| row.id)
            .collect()
    }

    fn visible_path_resolution_row_ids(&self) -> Vec<u64> {
        let end = self
            .file_table_viewport_range
            .end
            .min(self.visible_rows.len());
        let start = self.file_table_viewport_range.start.min(end);
        self.visible_rows[start..end]
            .iter()
            .filter_map(|row_ix| self.rows.get(*row_ix))
            .filter(|row| row.needs_path_resolution_refresh())
            .map(|row| row.id)
            .collect()
    }

    pub(super) fn request_path_resolution_refresh(&mut self, row_id: u64, cx: &mut Context<Self>) {
        let Some(index) = self.index_of_row_id(row_id) else {
            return;
        };
        self.rows[index].refresh_missing_path_count_cache();
        if !self.rows[index].needs_path_resolution_refresh() {
            return;
        }
        let priority = self.visible_position_for_row_index(index).is_some()
            || (self.rows[index].selected && matches!(self.state.active_tab, ResultTab::Paths));
        let state = &mut self.path_resolution_refresh_state;
        let queue_was_empty =
            state.pending_priority_row_ids.is_empty() && state.pending_backlog_row_ids.is_empty();
        if priority {
            state.pending_backlog_row_ids.remove(&row_id);
            state.pending_priority_row_ids.insert(row_id);
        } else {
            state.pending_priority_row_ids.remove(&row_id);
            state.pending_backlog_row_ids.insert(row_id);
        }
        if !queue_was_empty {
            return;
        }
        let view = cx.entity();
        let window_handle = self.window_handle;
        cx.defer(move |cx| {
            let _ = window_handle.update(cx, |_, window, cx| {
                view.update(cx, |shell, cx| {
                    if !shell.path_resolution_refresh_state.debounce_pending {
                        shell.schedule_path_resolution_refresh(window, cx);
                    }
                });
            });
        });
    }

    pub(super) fn queue_path_resolution_backlog_for_row_id(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            return;
        };
        let row = &self.rows[index];
        if !row.needs_path_resolution_refresh()
            || self
                .path_resolution_refresh_state
                .pending_priority_row_ids
                .contains(&row_id)
        {
            return;
        }
        self.path_resolution_refresh_state
            .pending_backlog_row_ids
            .insert(row_id);
        self.schedule_path_resolution_refresh(window, cx);
    }

    pub(super) fn queue_path_resolution_backlog_for_row_ids(
        &mut self,
        row_ids: impl IntoIterator<Item = u64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for row_id in row_ids {
            self.queue_path_resolution_backlog_for_row_id(row_id, window, cx);
        }
    }

    fn queue_path_resolution_refresh_for_row_id(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            return;
        };
        let row = &self.rows[index];
        let needs_refresh = row.needs_path_resolution_refresh()
            && (self.visible_position_for_row_index(index).is_some()
                || (row.selected && matches!(self.state.active_tab, ResultTab::Paths)));
        if !needs_refresh {
            return;
        }
        self.path_resolution_refresh_state
            .pending_backlog_row_ids
            .remove(&row_id);
        self.path_resolution_refresh_state
            .pending_priority_row_ids
            .insert(row_id);
        self.schedule_path_resolution_refresh(window, cx);
    }

    pub(super) fn schedule_selected_path_resolution_refresh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let targets = self.selected_path_resolution_row_ids();
        if targets.is_empty() {
            return;
        }
        for row_id in targets {
            self.path_resolution_refresh_state
                .pending_backlog_row_ids
                .remove(&row_id);
            self.path_resolution_refresh_state
                .pending_priority_row_ids
                .insert(row_id);
        }
        self.schedule_path_resolution_refresh(window, cx);
    }

    fn sync_visible_path_resolution_refresh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let targets = self.visible_path_resolution_row_ids();
        if targets.is_empty() {
            return;
        }
        for row_id in targets {
            self.path_resolution_refresh_state
                .pending_backlog_row_ids
                .remove(&row_id);
            self.path_resolution_refresh_state
                .pending_priority_row_ids
                .insert(row_id);
        }
        self.schedule_path_resolution_refresh(window, cx);
    }

    fn schedule_path_resolution_refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let state = &mut self.path_resolution_refresh_state;
        state.debounce_generation = state.debounce_generation.wrapping_add(1);
        let generation = state.debounce_generation;
        if self.path_resolution_refresh_state.debounce_pending {
            return;
        }
        self.path_resolution_refresh_state.debounce_pending = true;
        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(PATH_RESOLUTION_REFRESH_DEBOUNCE).await;
                    let _ = async_cx.update_window_entity(&view, |shell, window, cx| {
                        let state = &mut shell.path_resolution_refresh_state;
                        state.debounce_pending = false;
                        if state.debounce_generation != generation {
                            shell.schedule_path_resolution_refresh(window, cx);
                            return;
                        }
                        let priority = std::mem::take(&mut state.pending_priority_row_ids);
                        let backlog = std::mem::take(&mut state.pending_backlog_row_ids);
                        for kind in [PathTaskKind::ResolveFast, PathTaskKind::ResolveUnc] {
                            let lane = shell
                                .path_resolution_refresh_state
                                .lanes
                                .entry(kind)
                                .or_default();
                            lane.priority.extend(&priority);
                            lane.backlog.extend(&backlog);
                            shell.start_resolution_lane(kind, window, cx);
                        }
                    });
                }
            })
            .detach();
    }

    fn next_path_portion(&mut self, kind: PathTaskKind) -> Option<PathResolutionRefreshInput> {
        let lane = self
            .path_resolution_refresh_state
            .lanes
            .get_mut(&kind)
            .expect("scheduled lane");
        while let Some(id) = lane
            .priority
            .pop_first()
            .or_else(|| lane.backlog.pop_first())
        {
            let Some(row) = self.rows.iter().find(|row| row.id == id) else {
                continue;
            };
            let Some(report) = row.display_paths_report() else {
                continue;
            };
            let limit = if kind == PathTaskKind::ResolveUnc {
                1
            } else {
                usize::MAX
            };
            let effective_values = report
                .entries
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| {
                    let value = row.staged.overrides().get(&index).unwrap_or(&entry.value);
                    (resolution_lane(value) == kind
                        && matches!(row.path_entry_state(index), PathEntryState::Pending))
                    .then(|| (index, value.clone()))
                })
                .take(limit)
                .collect::<Vec<_>>();
            if !effective_values.is_empty() {
                return Some(PathResolutionRefreshInput {
                    variables: self.path_variables.clone(),
                    row_id: id,
                    revision: row.path_resolution_revision,
                    scene_path: row.path.clone(),
                    effective_values,
                });
            }
        }
        lane.running = false;
        None
    }

    fn start_resolution_lane(
        &mut self,
        kind: PathTaskKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lane = self
            .path_resolution_refresh_state
            .lanes
            .entry(kind)
            .or_default();
        if lane.running {
            return;
        }
        lane.running = true;
        let view = cx.entity();
        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    while let Ok(Some(input)) = async_cx
                        .update_window_entity(&view, |shell, _, _| shell.next_path_portion(kind))
                    {
                        let result = spawn_path_background(&executor, kind, move || {
                            resolve_path_portion(input)
                        })
                        .await;
                        let _ = async_cx.update_window_entity(&view, |shell, window, cx| {
                            let id = result.row_id;
                            let Some(index) = shell.index_of_row_id(id) else {
                                return;
                            };
                            let visible = shell.visible_position_for_row_index(index).is_some();
                            let row = &mut shell.rows[index];
                            let selected =
                                row.selected && matches!(shell.state.active_tab, ResultTab::Paths);
                            let old_missing = row.missing_path_count();
                            let old_root = row.scene_workspace_root.clone();
                            row.merge_path_portion(result);
                            let root_changed = row.scene_workspace_root != old_root;
                            let membership_changed =
                                root_changed || row.missing_path_count() != old_missing;
                            if row.needs_path_resolution_refresh() {
                                for pending_kind in
                                    [PathTaskKind::ResolveFast, PathTaskKind::ResolveUnc]
                                {
                                    let lane = shell
                                        .path_resolution_refresh_state
                                        .lanes
                                        .entry(pending_kind)
                                        .or_default();
                                    if visible || selected {
                                        lane.priority.insert(id);
                                    } else {
                                        lane.backlog.insert(id);
                                    }
                                    shell.start_resolution_lane(pending_kind, window, cx);
                                }
                            }
                            if membership_changed {
                                shell.request_file_list_membership_refresh(window, cx);
                            }
                            if visible {
                                shell.patch_visible_file_rows(&BTreeSet::from([id]), cx);
                            }
                            if selected {
                                shell.refresh_path_table(cx);
                            }
                        });
                    }
                }
            })
            .detach();
    }

    fn refresh_selected_auto_analyze_details(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.state.active_tab {
            ResultTab::Audit => self.refresh_audit_table(cx),
            ResultTab::Paths => {
                self.refresh_path_table(cx);
                self.schedule_selected_path_resolution_refresh(window, cx);
            }
            ResultTab::Overview | ResultTab::Log => {}
        }
    }

    fn should_notify_auto_analyze_progress(&self, row_id: u64) -> bool {
        self.auto_analyze_refresh_state.pending_completion_count == 0
            || self.auto_analyze_refresh_state.pending_completion_count == 1
            || self.auto_analyze_refresh_state.pending_completion_count
                % AUTO_ANALYZE_PROGRESS_NOTIFY_INTERVAL
                == 0
            || self.workspace_auto_analyze_started_at.is_none()
            || self.index_of_row_id(row_id).is_some_and(|index| {
                self.rows[index].selected || self.visible_position_for_row_index(index).is_some()
            })
    }

    pub(super) fn maybe_finish_workspace_auto_analyze_batch(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(started_at) = self.workspace_auto_analyze_started_at else {
            return;
        };
        let queue_idle = self.auto_analyze_queue.pending_high.is_empty()
            && self.auto_analyze_queue.pending_viewport.is_empty()
            && self.auto_analyze_queue.pending_low.is_empty()
            && self.auto_analyze_queue.in_flight.is_empty();
        if !queue_idle {
            return;
        }
        let remaining =
            self.auto_analyze_candidate_row_ids(AutoAnalyzePriority::Low, self.state.audit_mode);
        if !remaining.is_empty() {
            return;
        }
        self.flush_pending_auto_analyze_refresh(cx);
        self.flush_persist_now(false);
        self.workspace_auto_analyze_started_at = None;
        self.flush_cache_writes_now(window, cx);
        self.flush_cache_maintenance_now(window, cx);
        self.status_message = Some(BannerMessage::WorkspaceAutoAnalyzeCompleted {
            count: self.rows.len(),
            elapsed: started_at.elapsed(),
        });
    }

    pub(super) fn queue_auto_analyze_completion_refresh(
        &mut self,
        row_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.index_of_row_id(row_id) else {
            return;
        };

        if self.rows[index].selected {
            self.refresh_selected_auto_analyze_details(window, cx);
        }

        if self.visible_position_for_row_index(index).is_some() {
            self.auto_analyze_refresh_state
                .pending_visible_row_ids
                .insert(row_id);
            self.schedule_auto_analyze_visible_refresh(window, cx);
        }

        self.request_file_list_membership_refresh(window, cx);
        self.queue_path_resolution_refresh_for_row_id(row_id, window, cx);
        self.auto_analyze_refresh_state.pending_full_refresh = true;
        self.auto_analyze_refresh_state.pending_completion_count += 1;
        self.schedule_auto_analyze_full_refresh(window, cx);
    }

    fn cancel_auto_analyze_refresh(&mut self) {
        self.auto_analyze_refresh_state.visible_generation = self
            .auto_analyze_refresh_state
            .visible_generation
            .wrapping_add(1);
        self.auto_analyze_refresh_state.full_generation = self
            .auto_analyze_refresh_state
            .full_generation
            .wrapping_add(1);
        self.auto_analyze_refresh_state
            .pending_visible_row_ids
            .clear();
        self.auto_analyze_refresh_state.pending_full_refresh = false;
        self.auto_analyze_refresh_state.pending_completion_count = 0;
    }

    fn schedule_auto_analyze_visible_refresh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.auto_analyze_refresh_state.visible_generation = self
            .auto_analyze_refresh_state
            .visible_generation
            .wrapping_add(1);
        let generation = self.auto_analyze_refresh_state.visible_generation;
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(AUTO_ANALYZE_VISIBLE_REFRESH_DEBOUNCE).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, _window: &mut Window, cx: &mut Context<GuiShell>| {
                            if shell.auto_analyze_refresh_state.visible_generation != generation {
                                return;
                            }
                            shell.flush_auto_analyze_visible_refresh(cx);
                        },
                    );
                }
            })
            .detach();
    }

    fn schedule_auto_analyze_full_refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.auto_analyze_refresh_state.pending_full_refresh {
            return;
        }
        self.auto_analyze_refresh_state.full_generation = self
            .auto_analyze_refresh_state
            .full_generation
            .wrapping_add(1);
        let generation = self.auto_analyze_refresh_state.full_generation;
        let view = cx.entity();

        window
            .spawn(cx, move |cx: &mut AsyncWindowContext| {
                let executor = cx.background_executor().clone();
                let mut async_cx = cx.clone();
                async move {
                    executor.timer(AUTO_ANALYZE_FULL_REFRESH_DEBOUNCE).await;
                    let _ = async_cx.update_window_entity(
                        &view,
                        |shell: &mut GuiShell, _window: &mut Window, cx: &mut Context<GuiShell>| {
                            if shell.auto_analyze_refresh_state.full_generation != generation {
                                return;
                            }
                            shell.flush_auto_analyze_full_refresh(cx);
                        },
                    );
                }
            })
            .detach();
    }

    fn flush_auto_analyze_visible_refresh(&mut self, cx: &mut Context<Self>) {
        let row_ids = std::mem::take(&mut self.auto_analyze_refresh_state.pending_visible_row_ids);
        if row_ids.is_empty() {
            return;
        }
        let patched_any = self.patch_visible_file_rows(&row_ids, cx);
        if !patched_any && self.auto_analyze_refresh_state.pending_full_refresh {
            self.flush_auto_analyze_full_refresh(cx);
        }
    }

    fn flush_auto_analyze_full_refresh(&mut self, cx: &mut Context<Self>) {
        if !self.auto_analyze_refresh_state.pending_full_refresh {
            return;
        }
        if self.auto_analyze_queue.remaining_count() > 0 {
            return;
        }
        self.auto_analyze_refresh_state.pending_full_refresh = false;
        self.auto_analyze_refresh_state.pending_completion_count = 0;
        self.auto_analyze_refresh_state
            .pending_visible_row_ids
            .clear();
        self.refresh_file_table(cx);
    }

    fn flush_pending_auto_analyze_refresh(&mut self, cx: &mut Context<Self>) {
        if !self.auto_analyze_refresh_state.pending_full_refresh
            && self
                .auto_analyze_refresh_state
                .pending_visible_row_ids
                .is_empty()
        {
            return;
        }
        self.auto_analyze_refresh_state.visible_generation = self
            .auto_analyze_refresh_state
            .visible_generation
            .wrapping_add(1);
        self.auto_analyze_refresh_state.full_generation = self
            .auto_analyze_refresh_state
            .full_generation
            .wrapping_add(1);
        self.auto_analyze_refresh_state
            .pending_visible_row_ids
            .clear();
        self.auto_analyze_refresh_state.pending_full_refresh = false;
        self.auto_analyze_refresh_state.pending_completion_count = 0;
        self.refresh_file_table(cx);
    }
}

pub(super) fn build_path_variables(
    entries: &[crate::model::PersistedPathVariable],
    case_insensitive: bool,
    read: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> (ScenePathVariables, Vec<ScenePathVariableError>) {
    use crate::model::PersistedPathVariable::{Environment, Fixed};

    let mut names = BTreeSet::new();
    let mut problems = Vec::new();
    for entry in entries {
        let (name, validation_value) = match entry {
            Fixed { name, value } => (name, value.as_str()),
            Environment { name } => (name, "."),
        };
        if let Err(error) = ScenePathVariables::new([(name, validation_value)]) {
            problems.push(error);
        }
        let key = if case_insensitive {
            name.to_ascii_lowercase()
        } else {
            name.clone()
        };
        if !names.insert(key) {
            problems.push(ScenePathVariableError::DuplicateName(name.clone()));
        }
    }
    if !problems.is_empty() {
        return (ScenePathVariables::default(), problems);
    }
    let pairs = entries.iter().filter_map(|entry| match entry {
        Fixed { name, value } => Some((name, value.clone())),
        Environment { name } => {
            let value = read(name)?.into_string().ok()?;
            ScenePathVariables::new([(name, &value)]).ok()?;
            Some((name, value))
        }
    });
    (
        ScenePathVariables::new(pairs).expect("validated path variables"),
        problems,
    )
}

impl GuiShell {
    pub(super) fn apply_path_variables(
        &mut self,
        user_settings_folder: bool,
        read: impl Fn(&str) -> Option<std::ffi::OsString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (variables, problems) = if user_settings_folder {
            build_path_variables(&self.state.path_variables, cfg!(windows), read)
        } else {
            (ScenePathVariables::default(), Vec::new())
        };
        self.path_variable_problems = problems;
        let notice = if !user_settings_folder {
            Some(self.i18n().text("banner.path_variables_current_folder"))
        } else if !self.path_variable_problems.is_empty() {
            let i18n = self.i18n();
            let messages = self
                .path_variable_problems
                .iter()
                .map(|problem| {
                    let (key, name) = match problem {
                        ScenePathVariableError::InvalidName(name) => {
                            ("label.path_variable_invalid_name", name)
                        }
                        ScenePathVariableError::EmptyValue(name) => {
                            ("label.path_variable_empty_value", name)
                        }
                        ScenePathVariableError::NulValue(name) => {
                            ("label.path_variable_nul_value", name)
                        }
                        ScenePathVariableError::NestedVariable(name) => {
                            ("label.path_variable_nested_value", name)
                        }
                        ScenePathVariableError::DuplicateName(name) => {
                            ("label.path_variable_duplicate", name)
                        }
                    };
                    i18n.format(key, &[("name", name.clone())])
                })
                .collect::<Vec<_>>();
            Some(i18n.format(
                "banner.path_variables_invalid",
                &[("problems", messages.join("\n"))],
            ))
        } else {
            None
        };
        if matches!(
            self.startup_banner,
            Some((StartupBannerImportance::PathVariables, _))
        ) {
            self.startup_banner = self.prior_startup_banner.take();
        } else {
            self.prior_startup_banner = None;
        }
        if let Some(mut notice) = notice {
            self.prior_startup_banner = self.startup_banner.take();
            if let Some((_, previous)) = &self.prior_startup_banner {
                notice = format!(
                    "{}\n{notice}",
                    helpers::render_banner_message(&self.i18n(), previous)
                );
            }
            self.startup_banner = Some((
                StartupBannerImportance::PathVariables,
                BannerMessage::Raw(notice),
            ));
        }
        if self.path_variables != variables {
            self.path_variables = variables;
            let ids = self
                .rows
                .iter_mut()
                .map(|row| {
                    row.invalidate_path_resolution_state();
                    row.id
                })
                .collect::<Vec<_>>();
            self.queue_path_resolution_backlog_for_row_ids(ids, window, cx);
            self.request_file_list_membership_refresh(window, cx);
            self.refresh_path_table(cx);
        }
    }
}
