use std::path::{Component, Path, PathBuf};

use maya_scene_kit_observe::scene::path_relative_to_root;

use super::{
    super::*,
    helpers::{
        path_value_edit_supported_for_entry, scene_path_string, write_back_selected_scene_path,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::gui) enum CollectEligibility {
    Eligible,
    Checking,
    NotEligible,
}

pub(in crate::gui) struct CollectAvailability {
    pub files: CollectEligibility,
    pub rewrite: CollectEligibility,
}

pub(in crate::gui) fn collect_eligibility(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> CollectAvailability {
    let by_id: BTreeMap<_, _> = rows.iter().map(|row| (row.id, row)).collect();
    let unavailable = CollectAvailability {
        files: CollectEligibility::NotEligible,
        rewrite: CollectEligibility::NotEligible,
    };
    let Some(root) = edit_targets
        .first()
        .and_then(|(id, _)| by_id.get(id))
        .and_then(|row| row.scene_workspace_root.as_ref())
    else {
        return unavailable;
    };
    let mut editable = true;
    let mut files = CollectEligibility::Eligible;
    for (row_id, index) in edit_targets {
        let Some(row) = by_id.get(row_id) else {
            return unavailable;
        };
        if row.scene_workspace_root.as_ref() != Some(root)
            || row
                .display_paths_report()
                .is_none_or(|report| *index >= report.entries.len())
        {
            return unavailable;
        }
        editable &= path_value_edit_supported_for_entry(row, *index);
        match row.path_entry_state(*index) {
            PathEntryState::Pending => files = CollectEligibility::Checking,
            PathEntryState::Known(entry)
                if entry.resolution.status == ScenePathResolutionStatus::Exists => {}
            PathEntryState::Known(_) => return unavailable,
        }
    }
    CollectAvailability {
        files,
        rewrite: if files == CollectEligibility::Eligible && !editable {
            CollectEligibility::NotEligible
        } else {
            files
        },
    }
}

pub(in crate::gui) fn path_collect_supported_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> bool {
    collect_eligibility(rows, edit_targets).rewrite == CollectEligibility::Eligible
}

pub(in crate::gui) fn path_file_collect_supported_for_edit_targets(
    rows: &[SceneRow],
    edit_targets: &PathEditTargets,
) -> bool {
    collect_eligibility(rows, edit_targets).files == CollectEligibility::Eligible
}

impl PathCollectRewriteMode {
    pub(in crate::gui) fn can_collect(self, rows: &[SceneRow], targets: &PathEditTargets) -> bool {
        match self {
            Self::CopyOnly => path_file_collect_supported_for_edit_targets(rows, targets),
            _ => path_collect_supported_for_edit_targets(rows, targets),
        }
    }
}

pub(in crate::gui) fn path_collect_default_folder(workspace_root: &Path) -> PathBuf {
    workspace_root.join("sourceimages")
}

pub(in crate::gui) fn parse_path_collect_folder_input(
    input: &str,
    workspace_root: &Path,
) -> Option<PathBuf> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let destination = workspace_root.join(trimmed);
    let mut normalized = PathBuf::new();
    for component in destination.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(component);
                }
            }
            _ => normalized.push(component),
        }
    }
    Some(normalized)
}

pub(in crate::gui) fn collected_path_rewrite_value(
    destination_path: &Path,
    workspace_root: &Path,
    rewrite_mode: PathCollectRewriteMode,
) -> String {
    match rewrite_mode {
        PathCollectRewriteMode::CopyOnly => scene_path_string(destination_path),
        PathCollectRewriteMode::Absolute => scene_path_string(destination_path),
        PathCollectRewriteMode::WorkspaceDoubleSlashRelative => write_back_selected_scene_path(
            destination_path,
            Some(workspace_root),
            ScenePathValueStyle::DoubleSlashWorkspaceRelative,
        ),
        PathCollectRewriteMode::PlainRelative => write_back_selected_scene_path(
            destination_path,
            Some(workspace_root),
            ScenePathValueStyle::PlainRelative,
        ),
    }
}

pub(in crate::gui) fn path_collect_destination_supports_rewrite_mode(
    destination_folder: &Path,
    workspace_root: &Path,
    rewrite_mode: PathCollectRewriteMode,
) -> bool {
    match rewrite_mode {
        PathCollectRewriteMode::CopyOnly => true,
        PathCollectRewriteMode::Absolute => true,
        PathCollectRewriteMode::WorkspaceDoubleSlashRelative
        | PathCollectRewriteMode::PlainRelative => {
            path_relative_to_root(destination_folder, workspace_root).is_some()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::gui) struct PathCollectPlan {
    pub row_id: u64,
    pub entry_index: usize,
    pub row_index: usize,
    pub source_path: PathBuf,
    pub destination_path: PathBuf,
    pub next_value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::gui) struct PathCollectResult {
    pub copied: usize,
    pub reused: usize,
}

#[cfg(test)]
mod tests {
    use super::{
        Path, PathCollectRewriteMode, parse_path_collect_folder_input,
        path_collect_destination_supports_rewrite_mode,
    };

    fn check_destination(root: &Path, input: &str, expected: &Path, inside: bool) {
        let destination = parse_path_collect_folder_input(input, root).unwrap();
        for mode in [
            PathCollectRewriteMode::WorkspaceDoubleSlashRelative,
            PathCollectRewriteMode::PlainRelative,
        ] {
            assert_eq!(
                path_collect_destination_supports_rewrite_mode(&destination, root, mode),
                inside
            );
        }
        for mode in [
            PathCollectRewriteMode::Absolute,
            PathCollectRewriteMode::CopyOnly,
        ] {
            assert!(path_collect_destination_supports_rewrite_mode(
                &destination,
                root,
                mode
            ));
        }
        assert_eq!(destination.as_os_str(), expected.as_os_str());
    }

    #[test]
    fn collect_parent_leaves_workspace() {
        let root = tempfile::tempdir().unwrap();
        check_destination(
            root.path(),
            "../Outside",
            &root.path().parent().unwrap().join("Outside"),
            false,
        );
    }

    #[test]
    fn collect_parent_within_workspace() {
        let root = tempfile::tempdir().unwrap();
        check_destination(
            root.path(),
            "sourceimages/../textures",
            &root.path().join("textures"),
            true,
        );
    }

    #[test]
    fn collect_current_directory_is_workspace() {
        let root = tempfile::tempdir().unwrap();
        check_destination(root.path(), ".", root.path(), true);
    }

    #[test]
    fn collect_absolute_parent_leaves_workspace() {
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("../Outside");
        check_destination(
            root.path(),
            input.to_str().unwrap(),
            &root.path().parent().unwrap().join("Outside"),
            false,
        );
    }
}
