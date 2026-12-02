use super::*;

impl GuiShell {
    pub(super) fn on_menu_reload_allowlists(
        &mut self,
        _: &MenuReloadAllowlists,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.reload_allowlists(window, cx);
        if self.allowlist_manager.is_some() {
            self.refresh_allowlist_manager_data(cx);
        }
    }

    pub(super) fn on_menu_manage_allowlists(
        &mut self,
        _: &MenuManageAllowlists,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_allowlist_manager_dialog(window, cx);
    }

    pub(super) fn reload_allowlists(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let loaded = load_allowlists(
            self.app_allowlist_path.as_deref(),
            self.user_allowlist_path.as_deref(),
        );
        let plan = Arc::new(
            gui_audit_plan(loaded.allowlist.clone())
                .expect("building an audit plan with no custom rules cannot fail"),
        );
        let fingerprint = fingerprint_audit_plan(&plan);
        let changed = fingerprint != self.audit_plan_fingerprint;
        self.audit_allowlist = loaded.allowlist;
        self.allowlist_load_errors = loaded.errors;
        self.audit_plan = plan;
        self.audit_plan_fingerprint = fingerprint;
        if changed {
            for row in &mut self.rows {
                if row.audit_report.is_some() || row.staged.reports().audit_report.is_some() {
                    row.mark_analysis_stale();
                }
            }
        }
        self.refresh_file_table(cx);
        let stale_rows = if changed {
            self.rows
                .iter()
                .filter(|row| {
                    (row.audit_report.is_some() || row.staged.reports().audit_report.is_some())
                        && row.current_staged_audit_report().is_none()
                })
                .count()
        } else {
            0
        };
        if changed && !self.workspace_scan_active() {
            self.start_progressive_cache_restore(window, cx);
            self.schedule_selected_auto_analysis(window, cx);
            self.sync_viewport_auto_analyze(window, cx);
            self.schedule_workspace_auto_analysis_if_enabled(window, cx);
        }
        self.status_message = Some(BannerMessage::AllowlistsReloaded {
            count: self.audit_allowlist.len_entries(),
            stale_rows,
        });
        cx.notify();
    }

    pub(super) fn on_menu_select_folder(
        &mut self,
        _: &MenuSelectFolder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.add_folder(window, cx);
    }

    pub(super) fn on_menu_reload_folder(
        &mut self,
        _: &MenuReloadFolder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() || self.state.workspace_root_path().is_none() {
            return;
        }
        self.rescan_workspace_with_current_settings(window, cx);
    }

    pub(super) fn on_focus_search(
        &mut self,
        _: &FocusSearch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = if matches!(self.state.active_tab, ResultTab::Paths)
            && self.path_table_focus_handle.contains_focused(window, cx)
        {
            SearchTarget::Paths
        } else {
            SearchTarget::FileList
        };
        self.search_input_for(target)
            .clone()
            .update(cx, |input, cx| input.focus(window, cx));
    }

    pub(super) fn on_search_escape(
        &mut self,
        target: SearchTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let input = self.search_input_for(target).clone();
        if input.read(cx).value().is_empty() {
            match target {
                SearchTarget::FileList => self.file_table_focus_handle.focus(window),
                SearchTarget::Paths => self.path_table_focus_handle.focus(window),
            }
            return;
        }
        input.update(cx, |input, cx| input.set_value("", window, cx));
        match target {
            SearchTarget::FileList => self.apply_search_query(cx),
            SearchTarget::Paths => self.apply_path_search_query(cx),
        }
    }

    fn search_input_for(&self, target: SearchTarget) -> &Entity<InputState> {
        match target {
            SearchTarget::FileList => &self.search_input,
            SearchTarget::Paths => &self.path_search_input,
        }
    }

    pub(super) fn on_menu_save_selected(
        &mut self,
        _: &MenuSaveSelected,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_save_selected(window, cx);
    }

    pub(super) fn on_menu_save_all(
        &mut self,
        _: &MenuSaveAll,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_save_all(window, cx);
    }

    pub(super) fn on_menu_edit_clean(
        &mut self,
        _: &MenuEditClean,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_clean(window, cx);
    }

    pub(super) fn on_menu_edit_delete_ui_configuration_script_node(
        &mut self,
        _: &MenuEditDeleteUiConfigurationScriptNode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_delete_ui_configuration_script_node(window, cx);
    }

    pub(super) fn on_menu_edit_undo(
        &mut self,
        _: &MenuEditUndo,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.run_menu_undo(cx);
        self.refresh_app_menus(window, cx);
    }

    pub(super) fn on_menu_edit_redo(
        &mut self,
        _: &MenuEditRedo,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.run_menu_redo(cx);
        self.refresh_app_menus(window, cx);
    }

    pub(super) fn on_menu_edit_replace(
        &mut self,
        _: &MenuEditReplace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_replace(window, cx);
    }

    pub(super) fn on_menu_edit_to_ascii(
        &mut self,
        _: &MenuEditToAscii,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        self.run_to_ascii(window, cx);
    }

    pub(super) fn on_menu_exit_application(
        &mut self,
        _: &MenuExitApplication,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.request_exit(window, cx);
    }

    pub(super) fn on_menu_clear_workspace(
        &mut self,
        _: &MenuClearWorkspace,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.clear_workspace(window, cx);
    }

    pub(super) fn on_table_select_all(
        &mut self,
        _: &TableSelectAll,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.workspace_scan_active() {
            return;
        }
        if self.path_table_focus_handle.contains_focused(window, cx) {
            window.prevent_default();
            self.toggle_select_all_path_rows(cx);
            return;
        }
        let focused = self.file_table_focus_handle.contains_focused(window, cx);
        if !focused {
            return;
        }
        window.prevent_default();
        let visible_indices = self.visible_row_indices();
        let all_visible_selected = !visible_indices.is_empty()
            && visible_indices
                .iter()
                .all(|&index| self.rows.get(index).is_some_and(|row| row.selected));
        if all_visible_selected {
            self.clear_selection();
            self.refresh_file_table(cx);
            cx.notify();
            return;
        }
        self.select_visible(window, cx);
        cx.notify();
    }

    pub(super) fn on_menu_recent_folder_unavailable(
        &mut self,
        _: &MenuRecentFolderUnavailable,
        _: &mut Window,
        _: &mut Context<Self>,
    ) {
    }

    pub(super) fn on_menu_recent_folder_0(
        &mut self,
        _: &MenuRecentFolder0,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(0, window, cx);
    }

    pub(super) fn on_menu_recent_folder_1(
        &mut self,
        _: &MenuRecentFolder1,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(1, window, cx);
    }

    pub(super) fn on_menu_recent_folder_2(
        &mut self,
        _: &MenuRecentFolder2,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(2, window, cx);
    }

    pub(super) fn on_menu_recent_folder_3(
        &mut self,
        _: &MenuRecentFolder3,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(3, window, cx);
    }

    pub(super) fn on_menu_recent_folder_4(
        &mut self,
        _: &MenuRecentFolder4,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(4, window, cx);
    }

    pub(super) fn on_menu_recent_folder_5(
        &mut self,
        _: &MenuRecentFolder5,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(5, window, cx);
    }

    pub(super) fn on_menu_recent_folder_6(
        &mut self,
        _: &MenuRecentFolder6,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(6, window, cx);
    }

    pub(super) fn on_menu_recent_folder_7(
        &mut self,
        _: &MenuRecentFolder7,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(7, window, cx);
    }

    pub(super) fn on_menu_recent_folder_8(
        &mut self,
        _: &MenuRecentFolder8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(8, window, cx);
    }

    pub(super) fn on_menu_recent_folder_9(
        &mut self,
        _: &MenuRecentFolder9,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recent_folder(9, window, cx);
    }

    pub(super) fn on_menu_remove_recent_folder_by_path(
        &mut self,
        action: &MenuRemoveRecentFolderByPath,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.remove_recent_folder_by_display(&action.path, window, cx);
    }

    pub(super) fn on_menu_locale_english(
        &mut self,
        _: &MenuLocaleEnglish,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_locale_preference(LocalePreference::English, window, cx);
    }

    pub(super) fn on_menu_locale_japanese(
        &mut self,
        _: &MenuLocaleJapanese,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_locale_preference(LocalePreference::Japanese, window, cx);
    }

    pub(super) fn on_menu_locale_chinese(
        &mut self,
        _: &MenuLocaleChinese,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_locale_preference(LocalePreference::Chinese, window, cx);
    }

    pub(super) fn on_menu_backup_location_same_directory(
        &mut self,
        _: &MenuBackupLocationSameDirectory,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_backup_location_preference(BackupLocationPreference::SameDirectory, window, cx);
    }

    pub(super) fn on_menu_backup_location_backup_folder(
        &mut self,
        _: &MenuBackupLocationBackupFolder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_backup_location_preference(BackupLocationPreference::BackupFolder, window, cx);
    }

    pub(super) fn on_menu_layout_vertical_split(
        &mut self,
        _: &MenuLayoutVerticalSplit,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_workspace_layout_preference(WorkspaceLayoutPreference::LeftRight, window, cx);
    }

    pub(super) fn on_menu_layout_horizontal_split(
        &mut self,
        _: &MenuLayoutHorizontalSplit,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_workspace_layout_preference(WorkspaceLayoutPreference::TopBottom, window, cx);
    }

    pub(super) fn on_menu_auto_analyze_parallelism_1(
        &mut self,
        _: &MenuAutoAnalyzeParallelism1,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::One,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_auto_analyze_parallelism_2(
        &mut self,
        _: &MenuAutoAnalyzeParallelism2,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::Two,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_auto_analyze_parallelism_4(
        &mut self,
        _: &MenuAutoAnalyzeParallelism4,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::Four,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_auto_analyze_parallelism_8(
        &mut self,
        _: &MenuAutoAnalyzeParallelism8,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::Eight,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_auto_analyze_parallelism_16(
        &mut self,
        _: &MenuAutoAnalyzeParallelism16,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::Sixteen,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_auto_analyze_parallelism_32(
        &mut self,
        _: &MenuAutoAnalyzeParallelism32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_auto_analyze_parallelism_preference(
            AutoAnalyzeParallelismPreference::ThirtyTwo,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_toggle_analysis_cache(
        &mut self,
        _: &MenuToggleAnalysisCache,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_analysis_cache_enabled_preference(!self.state.analysis_cache_enabled, window, cx);
    }

    pub(super) fn on_menu_purge_analysis_cache(
        &mut self,
        _: &MenuPurgeAnalysisCache,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.confirm_purge_analysis_cache(window, cx);
    }

    pub(super) fn on_menu_edit_max_bytes(
        &mut self,
        _: &MenuEditMaxBytes,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_max_bytes_dialog(window, cx);
    }

    pub(super) fn on_menu_toggle_ignore_folder_names(
        &mut self,
        _: &MenuToggleIgnoreFolderNames,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.set_ignore_folder_names_enabled_preference(
            !self.state.ignore_folder_names_enabled,
            window,
            cx,
        );
    }

    pub(super) fn on_menu_edit_path_variables(
        &mut self,
        _: &MenuEditPathVariables,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_variable_dialog(&[], window, cx);
    }

    pub(super) fn on_menu_edit_ignored_folder_names(
        &mut self,
        _: &MenuEditIgnoredFolderNames,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_ignore_folder_names_dialog(window, cx);
    }
}
