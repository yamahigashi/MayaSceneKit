use std::collections::BTreeMap;

use gpui::Entity;
use gpui_component::menu::PopupMenuItem;

use super::super::{
    AuditModePreference, AuditRowCleanState, AuditTableRow, ExecutionCleanTarget, GuiShell,
    PathCollectRewriteMode, PathEditTargets, ScenePathUnresolvedReason, SceneRow,
    clean_targets_for_threat_findings,
    path_edit::{
        CollectEligibility, ConversionOutcome, collect_eligibility, conversion_outcome,
        missing_path_entry_file_name, path_value_edit_supported_for_entry,
        resolved_target_file_path_for_entry,
    },
};
use crate::i18n::I18n;

pub(in crate::gui) fn variable_menu_item(
    reason: Option<&ScenePathUnresolvedReason>,
    view: &Entity<GuiShell>,
    i18n: &I18n,
) -> Option<PopupMenuItem> {
    let Some(ScenePathUnresolvedReason::UndefinedVariables { names }) = reason else {
        return None;
    };
    let view = view.clone();
    let names = names.clone();
    Some(
        PopupMenuItem::new(i18n.text("settings.path_variables")).on_click(move |_, window, cx| {
            view.update(cx, |shell, cx| {
                shell.open_variable_dialog(&names, window, cx)
            })
        }),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gui) struct AuditContextMenuState {
    pub can_clean: bool,
    pub can_undo: bool,
    pub show_disabled_clean: bool,
}

pub(in crate::gui) fn audit_context_menu_state(rows: &[AuditTableRow]) -> AuditContextMenuState {
    let can_clean = rows
        .iter()
        .any(|entry| entry.clean_state == AuditRowCleanState::Available);
    let can_undo = !rows
        .iter()
        .any(|entry| entry.clean_state == AuditRowCleanState::Busy)
        && rows
            .iter()
            .any(|entry| entry.clean_state == AuditRowCleanState::Staged);
    let show_disabled_clean = !can_clean
        && rows.iter().any(|entry| {
            matches!(
                entry.clean_state,
                AuditRowCleanState::BlockedByOtherDirty | AuditRowCleanState::Busy
            )
        });

    AuditContextMenuState {
        can_clean,
        can_undo,
        show_disabled_clean,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gui) struct FileContextMenuState {
    pub can_clean: bool,
    pub can_delete_ui_configuration_script_node: bool,
}

pub(in crate::gui) fn file_context_menu_state(
    rows: &[SceneRow],
    row_id: u64,
    audit_mode: AuditModePreference,
) -> FileContextMenuState {
    let Some(row_indices) = file_context_row_indices(rows, row_id) else {
        return FileContextMenuState {
            can_clean: false,
            can_delete_ui_configuration_script_node: false,
        };
    };
    let can_delete_ui_configuration_script_node = row_indices.iter().any(|&row_index| {
        rows.get(row_index).is_some_and(|row| {
            file_context_scene_edit_allowed(row)
                && file_context_can_stage_ui_configuration_script_node(row)
        })
    });
    let can_clean = row_indices.iter().any(|&row_index| {
        rows.get(row_index).is_some_and(|row| {
            file_context_scene_edit_allowed(row)
                && file_context_has_available_clean_targets(row, audit_mode)
        })
    });

    FileContextMenuState {
        can_clean,
        can_delete_ui_configuration_script_node,
    }
}

fn file_context_row_indices(rows: &[SceneRow], row_id: u64) -> Option<Vec<usize>> {
    let row_index = rows.iter().position(|row| row.id == row_id)?;
    let row = rows.get(row_index)?;
    if row.selected {
        Some(
            rows.iter()
                .enumerate()
                .filter_map(|(index, row)| {
                    (super::super::check_row_mutation(
                        Some(row),
                        super::super::RowMutation::SceneEdit,
                    )
                    .is_ok()
                        && row.selected)
                        .then_some(index)
                })
                .collect(),
        )
    } else {
        Some(vec![row_index])
    }
}

fn file_context_scene_edit_allowed(row: &SceneRow) -> bool {
    super::super::check_row_mutation(Some(row), super::super::RowMutation::SceneEdit).is_ok()
}

fn file_context_has_available_clean_targets(
    row: &SceneRow,
    audit_mode: AuditModePreference,
) -> bool {
    if !row.analysis_current_for(audit_mode) {
        return false;
    }
    clean_targets_for_threat_findings(row)
        .into_iter()
        .any(|target| !row.staged.clean().targets.contains(&target))
}

fn file_context_can_stage_ui_configuration_script_node(row: &SceneRow) -> bool {
    row.display_dump_report().is_some_and(|report| {
        report
            .script_entries
            .iter()
            .any(|entry| entry.name == "uiConfigurationScriptNode")
    }) && !row
        .staged
        .clean()
        .targets
        .contains(&ExecutionCleanTarget::ScriptNode {
            node_name: "uiConfigurationScriptNode".to_string(),
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gui) struct PathContextMenuState {
    pub can_copy_file: bool,
    pub copy_checking: bool,
    pub search_checking: bool,
    pub collect_folder_checking: bool,
    pub collect_checking: bool,
    pub absolute_checking: bool,
    pub can_convert_to_absolute: bool,
    pub show_disabled_convert_to_absolute: bool,
    pub workspace_double_slash_relative_checking: bool,
    pub can_convert_to_workspace_double_slash_relative: bool,
    pub show_disabled_convert_to_workspace_double_slash_relative: bool,
    pub plain_relative_checking: bool,
    pub can_convert_to_plain_relative: bool,
    pub show_disabled_convert_to_plain_relative: bool,
    pub can_collect_files_to_folder: bool,
    pub show_disabled_collect_files_to_folder: bool,
    pub can_collect_files: bool,
    pub show_disabled_collect_files: bool,
    pub can_search_missing_files: bool,
    pub show_disabled_search_missing_files: bool,
}

#[derive(Default)]
struct ConversionAvailability {
    qualifies: bool,
    pending: bool,
}

impl ConversionAvailability {
    fn include(&mut self, outcome: ConversionOutcome) {
        self.qualifies |= matches!(
            outcome,
            ConversionOutcome::Convert(_) | ConversionOutcome::Variable
        );
        self.pending |= matches!(outcome, ConversionOutcome::Pending);
    }

    fn checking(&self) -> bool {
        !self.qualifies && self.pending
    }

    fn disabled(&self, editable: bool) -> bool {
        self.checking() || (self.qualifies && !editable)
    }
}

pub(in crate::gui) fn path_context_menu_state(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> PathContextMenuState {
    let row_by_id = rows
        .iter()
        .map(|row| (row.id, row))
        .collect::<BTreeMap<_, _>>();
    let has_targets = !edit_targets.is_empty();
    let mut all_targets_editable = has_targets;
    let mut has_ready_target = false;
    let mut pending = false;
    let mut absolute = ConversionAvailability::default();
    let mut double_slash = ConversionAvailability::default();
    let mut plain = ConversionAvailability::default();
    let mut has_copyable_file = false;
    let mut has_missing_search_target = false;
    let mut has_editable_missing_search_target = false;
    for (row_id, entry_index) in edit_targets {
        let Some(row) = row_by_id.get(row_id).copied() else {
            all_targets_editable = false;
            continue;
        };
        let target_editable = path_value_edit_supported_for_entry(row, *entry_index);
        absolute.include(conversion_outcome(
            row,
            *entry_index,
            PathCollectRewriteMode::Absolute,
        ));
        double_slash.include(conversion_outcome(
            row,
            *entry_index,
            PathCollectRewriteMode::WorkspaceDoubleSlashRelative,
        ));
        plain.include(conversion_outcome(
            row,
            *entry_index,
            PathCollectRewriteMode::PlainRelative,
        ));
        let has_resolved_file = resolved_target_file_path_for_entry(row, *entry_index).is_some();
        has_copyable_file |= has_resolved_file;
        if row
            .display_paths_report()
            .is_some_and(|report| *entry_index < report.entries.len())
            && matches!(
                row.path_entry_state(*entry_index),
                super::super::PathEntryState::Pending
            )
        {
            pending = true;
        }
        if super::super::check_row_mutation(Some(row), super::super::RowMutation::PathEdit).is_ok()
        {
            has_ready_target = true;
            all_targets_editable &= target_editable;
        }
        if missing_path_entry_file_name(row, *entry_index).is_some() {
            has_missing_search_target = true;
            has_editable_missing_search_target |= target_editable;
        }
    }
    let can_edit_path_values = all_targets_editable && has_ready_target;
    let collect = collect_eligibility(rows, edit_targets);
    let can_collect_files_to_folder = collect.files == CollectEligibility::Eligible;
    let can_collect_files = collect.rewrite == CollectEligibility::Eligible;
    let can_search_missing_files = has_editable_missing_search_target;

    PathContextMenuState {
        can_convert_to_absolute: absolute.qualifies && can_edit_path_values,
        show_disabled_convert_to_absolute: absolute.disabled(can_edit_path_values),
        absolute_checking: absolute.checking(),
        can_convert_to_plain_relative: plain.qualifies && can_edit_path_values,
        show_disabled_convert_to_plain_relative: plain.disabled(can_edit_path_values),
        plain_relative_checking: plain.checking(),
        can_convert_to_workspace_double_slash_relative: double_slash.qualifies
            && can_edit_path_values,
        show_disabled_convert_to_workspace_double_slash_relative: double_slash
            .disabled(can_edit_path_values),
        workspace_double_slash_relative_checking: double_slash.checking(),
        can_copy_file: has_copyable_file,
        copy_checking: pending && !has_copyable_file,
        search_checking: pending && !can_search_missing_files,
        collect_folder_checking: collect.files == CollectEligibility::Checking,
        collect_checking: collect.rewrite == CollectEligibility::Checking,
        can_collect_files_to_folder,
        show_disabled_collect_files_to_folder: has_targets && !can_collect_files_to_folder,
        can_collect_files,
        show_disabled_collect_files: has_targets && !can_collect_files,
        can_search_missing_files,
        show_disabled_search_missing_files: (has_missing_search_target || pending)
            && !can_search_missing_files,
    }
}
