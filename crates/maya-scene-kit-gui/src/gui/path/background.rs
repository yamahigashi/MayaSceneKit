use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

use maya_scene_kit_edit::scene::collect_raw_chunks;
use maya_scene_kit_observe::scene::{
    SceneResourceResolver, path_relative_to_root, scripts::ScriptNodeEntry,
};

use super::{
    super::*,
    collect::{PathCollectPlan, PathCollectResult},
    helpers::scene_path_string,
    search::path_search_hit_key,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::gui) enum PathTaskKind {
    ResolveFast,
    ResolveUnc,
    SearchWalk,
    DialogProbe,
    WorkspaceProbe,
    LegacyRows,
    PickFile,
    Collect,
    CollectDialogCheck,
    EditCheck,
    SceneSourceLines,
    SceneDumpTargets,
}

pub(in crate::gui) fn dump_owner_offsets(
    path: &Path,
    expected: Option<GuiFileState>,
    entries: &[ScriptNodeEntry],
) -> Vec<Option<usize>> {
    let Ok(before) = GuiFileState::read(path) else {
        return Vec::new();
    };
    if expected.is_some_and(|state| state != before) {
        return Vec::new();
    }
    let Ok(chunks) = collect_raw_chunks(path) else {
        return Vec::new();
    };
    if GuiFileState::read(path).ok() != Some(before) {
        return Vec::new();
    }
    entries
        .iter()
        .map(|entry| {
            let body = entry.body.trim();
            chunks
                .iter()
                .find(|chunk| {
                    if chunk.trace_form != "SCRP" {
                        return false;
                    }
                    let text = String::from_utf8_lossy(&chunk.payload);
                    text.contains(&entry.name) || (!body.is_empty() && text.contains(body))
                })
                .map(|chunk| chunk.trace_node_offset)
        })
        .collect()
}

pub(in crate::gui) fn saved_scene_source_lines(
    path: &Path,
    expected: Option<GuiFileState>,
    starts: &[Option<usize>],
) -> Option<Vec<Option<usize>>> {
    read_scene_source_lines(path, expected, starts, GuiFileState::read, |path| {
        fs::read(path)
    })
}

pub(in crate::gui) fn read_scene_source_lines(
    path: &Path,
    expected: Option<GuiFileState>,
    starts: &[Option<usize>],
    read_state: impl Fn(&Path) -> io::Result<GuiFileState>,
    read_bytes: impl FnOnce(&Path) -> io::Result<Vec<u8>>,
) -> Option<Vec<Option<usize>>> {
    let expected = expected?;
    if read_state(path).ok()? != expected {
        return None;
    }
    let bytes = read_bytes(path).ok()?;
    if read_state(path).ok()? != expected {
        return None;
    }
    Some(report_source_lines(
        starts.iter().copied(),
        &source_line_breaks(&bytes),
        bytes.len(),
    ))
}

pub(in crate::gui) fn resolution_lane(value: &str) -> PathTaskKind {
    if value.starts_with("//") || value.starts_with(r"\\") {
        PathTaskKind::ResolveUnc
    } else {
        PathTaskKind::ResolveFast
    }
}

#[cfg(test)]
type Gate = std::sync::Arc<std::sync::Mutex<(bool, Vec<std::task::Waker>)>>;

#[cfg(test)]
thread_local! {
    static GATES: std::cell::RefCell<BTreeMap<PathTaskKind, Gate>> = Default::default();
    pub(in crate::gui) static COLLECT_CHECK_INPUTS: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    pub(in crate::gui) static RESOLVED_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::gui) fn hold_path_task(kind: PathTaskKind) -> impl FnOnce() {
    let gate = Gate::default();
    GATES.with_borrow_mut(|gates| assert!(gates.insert(kind, gate.clone()).is_none()));
    move || {
        GATES.with_borrow_mut(|gates| gates.remove(&kind));
        let mut state = gate.lock().unwrap();
        state.0 = true;
        for waker in state.1.drain(..) {
            waker.wake();
        }
    }
}

pub(in crate::gui) fn spawn_path_background<T: Send + 'static>(
    executor: &gpui::BackgroundExecutor,
    _kind: PathTaskKind,
    work: impl FnOnce() -> T + Send + 'static,
) -> gpui::Task<T> {
    #[cfg(test)]
    let gate = GATES.with_borrow(|gates| gates.get(&_kind).cloned());
    #[cfg(test)]
    let dispatcher = executor.clone();
    executor.spawn(async move {
        #[cfg(test)]
        {
            if let Some(gate) = gate {
                std::future::poll_fn(|cx| {
                    let mut state = gate.lock().unwrap();
                    if state.0 {
                        std::task::Poll::Ready(())
                    } else {
                        state.1.push(cx.waker().clone());
                        std::task::Poll::Pending
                    }
                })
                .await;
            }
            assert!(!dispatcher.is_main_thread());
        }
        work()
    })
}

pub(in crate::gui) struct PathResolutionRefreshInput {
    pub(in crate::gui) variables: ScenePathVariables,
    pub(in crate::gui) row_id: u64,
    pub(in crate::gui) revision: u64,
    pub(in crate::gui) scene_path: PathBuf,
    pub(in crate::gui) effective_values: Vec<(usize, String)>,
}

pub(in crate::gui) struct PathResolutionRefreshOutput {
    pub(in crate::gui) row_id: u64,
    pub(in crate::gui) revision: u64,
    pub(in crate::gui) scene_workspace_root: Option<PathBuf>,
    pub(in crate::gui) path_resolution_cache: BTreeMap<usize, PathResolutionCacheEntry>,
}

pub(in crate::gui) fn resolve_path_portion(
    input: PathResolutionRefreshInput,
) -> PathResolutionRefreshOutput {
    resolve_path_resolution_refresh_input(input, &mut SceneResourceResolver::new())
}

pub(in crate::gui) fn resolve_path_resolution_refresh_input(
    input: PathResolutionRefreshInput,
    resolver: &mut SceneResourceResolver,
) -> PathResolutionRefreshOutput {
    #[cfg(test)]
    RESOLVED_ENTRIES.with(|count| count.set(count.get() + input.effective_values.len()));
    let scene_workspace_root = resolver.find_scene_workspace_root(&input.scene_path);
    let path_resolution_cache = resolve_path_cache_entries(
        &input.scene_path,
        scene_workspace_root.as_deref(),
        input.variables,
        input.effective_values,
        resolver,
    );
    PathResolutionRefreshOutput {
        row_id: input.row_id,
        revision: input.revision,
        scene_workspace_root,
        path_resolution_cache,
    }
}

pub(in crate::gui) fn resolve_path_cache_entries(
    scene_path: &Path,
    scene_workspace_root: Option<&Path>,
    variables: ScenePathVariables,
    effective_values: Vec<(usize, String)>,
    resolver: &mut SceneResourceResolver,
) -> BTreeMap<usize, PathResolutionCacheEntry> {
    let context = ScenePathResolutionContext::for_scene(scene_path, scene_workspace_root)
        .with_variables(variables);
    let resolutions = resolver.resolve_scene_path_values(
        effective_values.iter().map(|(_, value)| value.as_str()),
        &context,
    );
    effective_values
        .into_iter()
        .zip(resolutions)
        .map(|((index, effective_value), resolution)| {
            let workspace_relative = resolution
                .resolved_path
                .as_deref()
                .zip(scene_workspace_root)
                .and_then(|(candidate, root)| path_relative_to_root(candidate, root));
            (
                index,
                PathResolutionCacheEntry {
                    effective_value,
                    resolution,
                    workspace_relative,
                },
            )
        })
        .collect()
}

pub(super) enum DialogCandidate {
    Directory(PathBuf),
    FileParent(PathBuf),
    ResolveFileParent {
        scene: PathBuf,
        root: Option<PathBuf>,
        value: String,
        index: usize,
    },
}

pub(super) fn probe_dialog_directory(candidates: Vec<DialogCandidate>) -> Option<PathBuf> {
    candidates.into_iter().find_map(|candidate| {
        let file = match candidate {
            DialogCandidate::Directory(path) => return path.is_dir().then_some(path),
            DialogCandidate::FileParent(path) => path,
            DialogCandidate::ResolveFileParent {
                scene,
                root,
                value,
                index,
            } => {
                resolve_path_cache_entries(
                    &scene,
                    root.as_deref(),
                    ScenePathVariables::default(),
                    vec![(index, value)],
                    &mut SceneResourceResolver::new(),
                )
                .remove(&index)?
                .resolution
                .resolved_path?
            }
        };
        file.is_file()
            .then(|| file.parent().map(Path::to_path_buf))
            .flatten()
    })
}

pub(super) fn pick_file_value(
    executor: &gpui::BackgroundExecutor,
    selected: PathBuf,
    root: Option<PathBuf>,
    style: ScenePathValueStyle,
) -> gpui::Task<String> {
    spawn_path_background(executor, PathTaskKind::PickFile, move || {
        write_back_selected_scene_path(&selected, root.as_deref(), style)
    })
}

pub(super) fn prepare_search_values(
    targets: Vec<super::search::MissingPathSearchTarget>,
    hits: BTreeMap<String, PathBuf>,
) -> Vec<(super::search::MissingPathSearchTarget, Option<String>)> {
    targets
        .into_iter()
        .map(|target| {
            let value = hits
                .get(&path_search_hit_key(&target.file_name))
                .map(|hit| {
                    write_back_selected_scene_path(
                        hit,
                        target.workspace_root.as_deref(),
                        target.style,
                    )
                });
            (target, value)
        })
        .collect()
}

pub(in crate::gui) fn find_missing_path_file_hits(
    root: &Path,
    wanted_file_names: &BTreeSet<String>,
    state: &PersistedState,
) -> BTreeMap<String, PathBuf> {
    if wanted_file_names.is_empty() || !root.is_dir() {
        return BTreeMap::new();
    }

    let wanted = wanted_file_names
        .iter()
        .map(|name| (path_search_hit_key(name), name.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut hits = BTreeMap::new();
    let mut visited_dirs = BTreeSet::new();
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > 128 {
            continue;
        }
        let canonical_dir = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canonical_dir) {
            continue;
        }

        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries = read_dir.filter_map(Result::ok).collect::<Vec<_>>();
        entries.sort_by(|a, b| {
            a.file_name()
                .to_string_lossy()
                .cmp(&b.file_name().to_string_lossy())
        });

        for entry in entries {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };

            if file_type.is_file() || (file_type.is_symlink() && path.is_file()) {
                let Some(file_name) = path.file_name().and_then(|value| value.to_str()) else {
                    continue;
                };
                let key = path_search_hit_key(file_name);
                if wanted.contains_key(&key) {
                    hits.entry(key).or_insert(path);
                    if hits.len() == wanted.len() {
                        return hits;
                    }
                }
                continue;
            }

            if file_type.is_dir() || path.is_dir() {
                if should_ignore_workspace_directory(&path, state) {
                    continue;
                }
                queue.push_back((path, depth + 1));
            }
        }
    }

    hits
}

pub(super) struct CollectSource {
    pub row_id: u64,
    pub entry_index: usize,
    pub value: String,
    pub path: PathBuf,
}

pub(super) struct CollectedFiles {
    pub root: PathBuf,
    pub destination: PathBuf,
    pub result: PathCollectResult,
    pub entries: Vec<(PathCollectPlan, String)>,
}

pub(super) fn collect_files(
    sources: Vec<CollectSource>,
    root: PathBuf,
    destination: PathBuf,
    mode: PathCollectRewriteMode,
    invalid_folder: String,
) -> Result<CollectedFiles, String> {
    if !path_collect_destination_supports_rewrite_mode(&destination, &root, mode) {
        return Err(invalid_folder);
    }
    let mut plans = Vec::with_capacity(sources.len());
    let mut values = Vec::with_capacity(sources.len());
    for source in sources {
        let name = source
            .path
            .file_name()
            .ok_or_else(|| format!("path has no file name: {}", source.path.display()))?;
        let path = destination.join(name);
        plans.push(PathCollectPlan {
            row_id: source.row_id,
            entry_index: source.entry_index,
            next_value: collected_path_rewrite_value(&path, &root, mode),
            source_path: source.path,
            destination_path: path,
        });
        values.push(source.value);
    }
    let result = collect_target_files(&plans)?;
    Ok(CollectedFiles {
        root,
        destination,
        result,
        entries: plans.into_iter().zip(values).collect(),
    })
}

pub(in crate::gui) fn collect_target_files(
    plans: &[PathCollectPlan],
) -> Result<PathCollectResult, String> {
    let mut by_destination = BTreeMap::<PathBuf, BTreeSet<PathBuf>>::new();
    for plan in plans {
        by_destination
            .entry(plan.destination_path.clone())
            .or_default()
            .insert(plan.source_path.clone());
    }

    let mut copied = 0usize;
    let mut reused = 0usize;
    for (destination_path, source_paths) in by_destination {
        let Some(source_path) = source_paths.iter().next().cloned() else {
            continue;
        };
        if !source_path.is_file() {
            return Err(format!(
                "source file is unavailable: {}",
                source_path.display()
            ));
        }

        let source_bytes = fs::read(&source_path)
            .map_err(|err| format!("failed to read {}: {err}", source_path.display()))?;
        for other_source in source_paths.iter().skip(1) {
            if !other_source.is_file() {
                return Err(format!(
                    "source file is unavailable: {}",
                    other_source.display()
                ));
            }
            let other_bytes = fs::read(other_source)
                .map_err(|err| format!("failed to read {}: {err}", other_source.display()))?;
            if other_bytes != source_bytes {
                return Err(format!(
                    "multiple source files map to {} with different contents",
                    destination_path.display()
                ));
            }
        }

        if source_path == destination_path {
            reused += 1;
            continue;
        }

        if destination_path.exists() {
            let destination_bytes = fs::read(&destination_path)
                .map_err(|err| format!("failed to read {}: {err}", destination_path.display()))?;
            if destination_bytes != source_bytes {
                return Err(format!(
                    "destination already exists with different contents: {}",
                    destination_path.display()
                ));
            }
            reused += 1;
            continue;
        }

        if let Some(parent) = destination_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
        }
        fs::copy(&source_path, &destination_path).map_err(|err| {
            format!(
                "failed to copy {} to {}: {err}",
                source_path.display(),
                destination_path.display()
            )
        })?;
        copied += 1;
    }

    Ok(PathCollectResult { copied, reused })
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

pub(super) fn workspace_path_value(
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
