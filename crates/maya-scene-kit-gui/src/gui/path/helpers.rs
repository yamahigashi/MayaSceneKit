use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use maya_scene_kit_observe::scene::{path_relative_to_root, scene_path_value_style};

use super::super::*;

pub(in crate::gui) fn replace_overrides_for_row_from_map(
    report: &ScenePathsReport,
    overrides: &BTreeMap<usize, String>,
) -> Result<Vec<PathReplaceOverride>, String> {
    overrides
        .iter()
        .map(|(entry_index, after_value)| {
            let entry = report
                .entries
                .get(*entry_index)
                .ok_or_else(|| format!("missing path entry {entry_index} for replace override"))?;
            Ok(PathReplaceOverride {
                entry_index: *entry_index,
                before_value: entry.value.clone(),
                after_value: after_value.clone(),
            })
        })
        .collect()
}

pub(in crate::gui) fn normalize_path_edit_targets(mut targets: PathEditTargets) -> PathEditTargets {
    targets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    targets.dedup();
    targets
}

pub(in crate::gui) fn path_edit_targets_id(targets: &PathEditTargets) -> String {
    if targets.is_empty() {
        "none".to_string()
    } else {
        targets
            .iter()
            .map(|(row_id, entry_index)| format!("{row_id}-{entry_index}"))
            .collect::<Vec<_>>()
            .join("|")
    }
}

pub(in crate::gui) fn scene_path_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub(in crate::gui) fn write_back_selected_scene_path(
    selected_path: &Path,
    workspace_root: Option<&Path>,
    value_style: ScenePathValueStyle,
) -> String {
    if let Some(root) = workspace_root
        && let Some(relative) = path_relative_to_root(selected_path, root)
    {
        return workspace_path_value(selected_path, root, &relative, value_style);
    }
    scene_path_string(selected_path)
}

fn workspace_path_value(
    path: &Path,
    root: &Path,
    relative: &Path,
    style: ScenePathValueStyle,
) -> String {
    let relative = scene_path_string(relative);
    if relative.is_empty() {
        return scene_path_string(path);
    }
    match style {
        ScenePathValueStyle::DoubleSlashWorkspaceRelative => format!(
            "{}//{}",
            scene_path_string(root),
            relative.trim_start_matches('/')
        ),
        _ => relative,
    }
}

pub(in crate::gui) fn shared_workspace_root_for_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> Option<PathBuf> {
    let (first_row_id, _) = *edit_targets.first()?;
    let first_root = rows
        .iter()
        .find(|row| row.id == first_row_id)
        .and_then(|row| row.scene_workspace_root.clone())?;

    edit_targets
        .iter()
        .all(|(row_id, _)| {
            rows.iter()
                .find(|row| row.id == *row_id)
                .and_then(|row| row.scene_workspace_root.as_ref())
                == Some(&first_root)
        })
        .then_some(first_root)
}

pub(in crate::gui) fn resolved_target_file_paths_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> Vec<PathBuf> {
    let mut resolved_paths = BTreeSet::new();

    for (row_id, entry_index) in edit_targets {
        let Some(row) = rows.iter().find(|row| row.id == *row_id) else {
            continue;
        };
        let Some(path) = resolved_target_file_path_for_entry(row, *entry_index) else {
            continue;
        };
        resolved_paths.insert(path);
    }

    resolved_paths.into_iter().collect()
}

pub(in crate::gui) fn path_owner_delete_supported_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> bool {
    !edit_targets.is_empty()
        && edit_targets.iter().all(|(row_id, entry_index)| {
            rows.iter()
                .find(|row| row.id == *row_id)
                .is_some_and(|row| {
                    super::super::helpers::path_owner_delete_supported_for_entry(row, *entry_index)
                })
        })
}

pub(super) fn path_owner_delete_target_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> Option<PathOwnerDeleteTarget> {
    let report = row.display_paths_report()?;
    let entry = report.entries.get(entry_index)?;
    Some(PathOwnerDeleteTarget {
        node_type: entry.node_type.clone(),
        node_name: entry.node_name.clone(),
    })
}

pub(in crate::gui) fn path_owner_delete_staged_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> bool {
    let Some(target) = path_owner_delete_target_for_entry(row, entry_index) else {
        return false;
    };
    row.staged.owner_delete().targets.contains(&target)
        || row
            .staged
            .owner_delete()
            .preview
            .as_ref()
            .is_some_and(|preview| preview.deleted_targets.contains(&target))
}

pub(in crate::gui) fn path_value_edit_supported_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> bool {
    super::super::check_row_mutation(Some(row), super::super::RowMutation::PathEdit).is_ok()
        && path_value_input_supported_for_entry(row, entry_index)
}

pub(in crate::gui) fn path_value_input_supported_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> bool {
    row.display_paths_report()
        .and_then(|report| report.entries.get(entry_index))
        .is_some()
        && !path_owner_delete_staged_for_entry(row, entry_index)
}

pub(in crate::gui) fn path_value_input_supported_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> bool {
    !edit_targets.is_empty()
        && edit_targets.iter().all(|(row_id, entry_index)| {
            rows.iter()
                .find(|row| row.id == *row_id)
                .is_some_and(|row| path_value_input_supported_for_entry(row, *entry_index))
        })
}

pub(in crate::gui) fn path_value_edit_supported_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> bool {
    !edit_targets.is_empty()
        && edit_targets.iter().all(|(row_id, entry_index)| {
            rows.iter()
                .find(|row| row.id == *row_id)
                .is_some_and(|row| path_value_edit_supported_for_entry(row, *entry_index))
        })
}

#[cfg(test)]
thread_local! {
    pub(in crate::gui) static CONVERSION_EVALUATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::gui) enum ConversionOutcome {
    Convert(String),
    Unchanged,
    NotConvertible,
    Pending,
}

pub(in crate::gui) fn conversion_outcome(
    row: &SceneRow,
    entry_index: usize,
    mode: PathCollectRewriteMode,
) -> ConversionOutcome {
    #[cfg(test)]
    CONVERSION_EVALUATIONS.set(CONVERSION_EVALUATIONS.get() + 1);
    if !path_value_input_supported_for_entry(row, entry_index) {
        return ConversionOutcome::NotConvertible;
    }
    let Some(value) = effective_path_value_for_entry(row, entry_index) else {
        return ConversionOutcome::NotConvertible;
    };
    if scene_path_value_style(&value) == ScenePathValueStyle::Variable
        || mode == PathCollectRewriteMode::CopyOnly
    {
        return ConversionOutcome::NotConvertible;
    }
    let PathEntryState::Known(cached) = row.path_entry_state(entry_index) else {
        return ConversionOutcome::Pending;
    };
    let Some(path) = cached.resolution.resolved_path.as_deref() else {
        return ConversionOutcome::NotConvertible;
    };
    let next_value = if mode == PathCollectRewriteMode::Absolute {
        scene_path_string(path)
    } else {
        let (Some(root), Some(relative), Some(style)) = (
            row.scene_workspace_root.as_deref(),
            cached.workspace_relative.as_deref(),
            path_collect_rewrite_value_style(mode),
        ) else {
            return ConversionOutcome::NotConvertible;
        };
        workspace_path_value(path, root, relative, style)
    };
    if next_value == value {
        ConversionOutcome::Unchanged
    } else {
        ConversionOutcome::Convert(next_value)
    }
}

#[cfg(test)]
pub(in crate::gui) fn workspace_relative_override_value_for_entry(
    row: &SceneRow,
    entry_index: usize,
    rewrite_mode: PathCollectRewriteMode,
) -> Option<String> {
    path_collect_rewrite_value_style(rewrite_mode)?;
    match conversion_outcome(row, entry_index, rewrite_mode) {
        ConversionOutcome::Convert(value) => Some(value),
        _ => None,
    }
}

#[cfg(test)]
pub(in crate::gui) fn absolute_override_value_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> Option<String> {
    match conversion_outcome(row, entry_index, PathCollectRewriteMode::Absolute) {
        ConversionOutcome::Convert(value) => Some(value),
        _ => None,
    }
}

fn path_collect_rewrite_value_style(
    rewrite_mode: PathCollectRewriteMode,
) -> Option<ScenePathValueStyle> {
    match rewrite_mode {
        PathCollectRewriteMode::CopyOnly => None,
        PathCollectRewriteMode::Absolute => None,
        PathCollectRewriteMode::WorkspaceDoubleSlashRelative => {
            Some(ScenePathValueStyle::DoubleSlashWorkspaceRelative)
        }
        PathCollectRewriteMode::PlainRelative => Some(ScenePathValueStyle::PlainRelative),
    }
}

pub(in crate::gui) fn resolved_target_file_path_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> Option<PathBuf> {
    let current_value = effective_path_value_for_entry(row, entry_index)?;
    let resolution = row
        .path_resolution(entry_index, &current_value)
        .cloned()
        .or_else(|| row.path_resolution_fallback(entry_index, &current_value))?;
    let resolved_path = resolution.resolved_path?;
    resolved_path.is_file().then_some(resolved_path)
}

pub(in crate::gui) fn missing_path_entry_file_name(
    row: &SceneRow,
    entry_index: usize,
) -> Option<String> {
    let current_value = effective_path_value_for_entry(row, entry_index)?;
    let resolution = row
        .path_resolution(entry_index, &current_value)
        .cloned()
        .or_else(|| row.path_resolution_fallback(entry_index, &current_value))?;
    if !matches!(resolution.status, ScenePathResolutionStatus::Missing) {
        return None;
    }

    basename_for_scene_path_value(&current_value).map(ToOwned::to_owned)
}

pub(in crate::gui) fn effective_path_value_for_entry(
    row: &SceneRow,
    entry_index: usize,
) -> Option<String> {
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

fn basename_for_scene_path_value(value: &str) -> Option<&str> {
    value
        .rsplit(['/', '\\'])
        .find(|component| !component.is_empty())
}
