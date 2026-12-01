use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use super::path_variables::{Platform, ScenePathVariables, VariableUse, scan};
use crate::scene::paths::{
    ScenePathResolution, ScenePathResolutionStatus, ScenePathUnresolvedReason, ScenePathValueStyle,
};

fn has_windows_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

pub fn scene_path_value_style(value: &str) -> ScenePathValueStyle {
    if scan(value, Platform::host()).is_empty() {
        scene_path_literal_style(value)
    } else {
        ScenePathValueStyle::Variable
    }
}

/// Classifies the literal path spelling without interpreting variable notation.
pub fn scene_path_literal_style(value: &str) -> ScenePathValueStyle {
    let style = marker_free_style(value);
    if style != ScenePathValueStyle::UncAbsolute && value.contains("//") {
        return ScenePathValueStyle::DoubleSlashWorkspaceRelative;
    }
    style
}

fn marker_free_style(value: &str) -> ScenePathValueStyle {
    if value.starts_with("//") || value.starts_with(r"\\") {
        return ScenePathValueStyle::UncAbsolute;
    }
    if Path::new(value).is_absolute() || has_windows_drive_prefix(value) {
        return ScenePathValueStyle::Absolute;
    }
    ScenePathValueStyle::PlainRelative
}

fn workspace_relative_suffix(value: &str) -> Option<&str> {
    let (_prefix, suffix) = value.split_once("//")?;
    let suffix = suffix.trim_start_matches('/');
    (!suffix.is_empty()).then_some(suffix)
}

fn expanded_path(
    raw: &str,
    uses: &[VariableUse<'_>],
    variables: &ScenePathVariables,
    platform: Platform,
) -> Result<(ScenePathValueStyle, String), ScenePathUnresolvedReason> {
    // Recognized variable names cannot contain a slash.
    let marker = raw
        .as_bytes()
        .windows(2)
        .enumerate()
        .skip(1)
        .find(|(_, pair)| *pair == b"//");
    let start = marker.map_or(0, |(offset, _)| offset + 2);
    let value = variables.expand(raw, uses, platform, start)?;
    if marker.is_some() {
        let suffix = value.trim_start_matches(['/', '\\']);
        // A drive-qualified substitution in a workspace suffix must keep the workspace base.
        let suffix = if platform == Platform::Windows && has_windows_drive_prefix(suffix) {
            suffix[2..].trim_start_matches(['/', '\\'])
        } else {
            suffix
        };
        Ok((ScenePathValueStyle::PlainRelative, suffix.to_owned()))
    } else {
        Ok((marker_free_style(&value), value))
    }
}

#[cfg(test)]
fn resolve_scene_path_candidate(
    raw: &str,
    base: Option<&Path>,
) -> (ScenePathValueStyle, Option<PathBuf>) {
    let style = scene_path_literal_style(raw);
    (style, path_candidate(raw, style, base))
}

fn path_candidate(value: &str, style: ScenePathValueStyle, base: Option<&Path>) -> Option<PathBuf> {
    match style {
        ScenePathValueStyle::Variable => unreachable!("candidate requires a literal style"),
        ScenePathValueStyle::Absolute | ScenePathValueStyle::UncAbsolute => Some(value.into()),
        ScenePathValueStyle::PlainRelative => {
            let suffix = value.trim_start_matches('/');
            let root = base?;
            (!suffix.is_empty()).then(|| root.join(suffix))
        }
        ScenePathValueStyle::DoubleSlashWorkspaceRelative => {
            Some(base?.join(workspace_relative_suffix(value)?))
        }
    }
}

fn lexical_probe_key(path: &Path) -> String {
    lexical_normalize_path_string(&path.to_string_lossy())
}

fn lexical_normalize_path_string(value: &str) -> String {
    let mut normalized = value.replace('\\', "/");
    if let Some(path) = normalized.strip_prefix("//?/") {
        if matches!(path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
            normalized.replace_range(..4, "");
        } else if path
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UNC/"))
        {
            normalized.replace_range(..8, "//");
        }
    }
    let mut segments = Vec::new();

    if let Some(stripped) = normalized.strip_prefix("//") {
        for segment in stripped.split('/') {
            push_lexical_segment(&mut segments, segment, 2, false);
        }
        if segments.is_empty() {
            return "//".to_string();
        }
        return format!("//{}", segments.join("/"));
    }

    if has_windows_drive_prefix(&normalized) {
        let drive = normalized.as_bytes()[0] as char;
        let rest = normalized[2..].trim_start_matches('/');
        for segment in rest.split('/') {
            push_lexical_segment(&mut segments, segment, 0, false);
        }
        if segments.is_empty() {
            return format!("{}:/", drive.to_ascii_uppercase());
        }
        return format!("{}:/{}", drive.to_ascii_uppercase(), segments.join("/"));
    }

    if let Some(stripped) = normalized.strip_prefix('/') {
        for segment in stripped.split('/') {
            push_lexical_segment(&mut segments, segment, 0, false);
        }
        if segments.is_empty() {
            return "/".to_string();
        }
        return format!("/{}", segments.join("/"));
    }

    for segment in normalized.split('/') {
        push_lexical_segment(&mut segments, segment, 0, true);
    }
    segments.join("/")
}

fn push_lexical_segment<'a>(
    segments: &mut Vec<&'a str>,
    segment: &'a str,
    protected_prefix_len: usize,
    allow_parent_escape: bool,
) {
    if segment.is_empty() || segment == "." {
        return;
    }
    if segment == ".." {
        if segments.len() > protected_prefix_len && segments.last().copied() != Some("..") {
            segments.pop();
        } else if allow_parent_escape {
            segments.push(segment);
        }
        return;
    }
    segments.push(segment);
}

#[cfg(test)]
fn build_resolution_from_candidate(
    style: ScenePathValueStyle,
    resolved_path: Option<PathBuf>,
    probe_cache: &BTreeMap<String, bool>,
) -> ScenePathResolution {
    let status = match resolved_path.as_ref() {
        Some(path)
            if probe_cache
                .get(&lexical_probe_key(path))
                .copied()
                .unwrap_or(false) =>
        {
            ScenePathResolutionStatus::Exists
        }
        Some(_) => ScenePathResolutionStatus::Missing,
        None => ScenePathResolutionStatus::Unresolved,
    };

    ScenePathResolution {
        style,
        resolved_path,
        status,
        unresolved_reason: (status == ScenePathResolutionStatus::Unresolved)
            .then_some(ScenePathUnresolvedReason::NoBaseDirectory),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneFileIdentity {
    pub path: PathBuf,
    pub key: String,
    pub canonical: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScenePathResolutionContext {
    pub workspace_root: Option<PathBuf>,
    pub source_scene_path: Option<PathBuf>,
    variables: ScenePathVariables,
}

impl ScenePathResolutionContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_workspace_root(workspace_root: Option<impl AsRef<Path>>) -> Self {
        Self {
            workspace_root: workspace_root.map(|path| path.as_ref().to_path_buf()),
            source_scene_path: None,
            ..Self::default()
        }
    }

    pub fn for_scene(
        source_scene_path: impl AsRef<Path>,
        workspace_root: Option<impl AsRef<Path>>,
    ) -> Self {
        Self {
            workspace_root: workspace_root.map(|path| path.as_ref().to_path_buf()),
            source_scene_path: Some(source_scene_path.as_ref().to_path_buf()),
            ..Self::default()
        }
    }

    pub fn with_variables(mut self, variables: ScenePathVariables) -> Self {
        self.variables = variables;
        self
    }

    fn source_scene_dir(&self) -> Option<&Path> {
        self.source_scene_path.as_deref()?.parent()
    }
}

pub struct SceneResourceResolver {
    workspace_roots: BTreeMap<String, Option<PathBuf>>,
    file_exists: BTreeMap<String, bool>,
    identities: BTreeMap<String, SceneFileIdentity>,
}

impl SceneResourceResolver {
    pub fn new() -> Self {
        Self {
            workspace_roots: BTreeMap::new(),
            file_exists: BTreeMap::new(),
            identities: BTreeMap::new(),
        }
    }

    pub fn find_scene_workspace_root(&mut self, scene_path: impl AsRef<Path>) -> Option<PathBuf> {
        let scene_path = scene_path.as_ref();
        let key = scene_path
            .parent()
            .map(lexical_probe_key)
            .unwrap_or_else(|| lexical_probe_key(scene_path));
        if let Some(root) = self.workspace_roots.get(&key) {
            return root.clone();
        }
        let root = find_scene_workspace_root_uncached(scene_path);
        self.workspace_roots.insert(key, root.clone());
        root
    }

    pub fn resolve_scene_path_value(
        &mut self,
        raw_value: &str,
        context: &ScenePathResolutionContext,
    ) -> ScenePathResolution {
        self.resolve_for_platform(raw_value, context, Platform::host())
    }

    fn resolve_for_platform(
        &mut self,
        raw_value: &str,
        context: &ScenePathResolutionContext,
        platform: Platform,
    ) -> ScenePathResolution {
        let uses = scan(raw_value, platform);
        let literal_style = scene_path_literal_style(raw_value);
        if uses.is_empty() {
            return self.resolve_candidate(raw_value, literal_style, context);
        }
        let mut resolution = match expanded_path(raw_value, &uses, &context.variables, platform) {
            Ok((style, value)) => self.resolve_candidate(&value, style, context),
            Err(reason) => {
                let literal = self.resolve_candidate(raw_value, literal_style, context);
                if literal.status == ScenePathResolutionStatus::Exists {
                    literal
                } else {
                    ScenePathResolution {
                        style: ScenePathValueStyle::Variable,
                        resolved_path: None,
                        status: ScenePathResolutionStatus::Unresolved,
                        unresolved_reason: Some(reason),
                    }
                }
            }
        };
        resolution.style = ScenePathValueStyle::Variable;
        resolution
    }

    fn resolve_candidate(
        &mut self,
        raw_value: &str,
        style: ScenePathValueStyle,
        context: &ScenePathResolutionContext,
    ) -> ScenePathResolution {
        let workspace_path = path_candidate(raw_value, style, context.workspace_root.as_deref());
        let mut workspace_resolution = self.resolution_from_candidate(style, workspace_path);
        if workspace_resolution.status == ScenePathResolutionStatus::Exists {
            return workspace_resolution;
        }

        if matches!(
            style,
            ScenePathValueStyle::Absolute | ScenePathValueStyle::UncAbsolute
        ) {
            return workspace_resolution;
        }
        if raw_value.trim_matches('/').is_empty()
            || (style == ScenePathValueStyle::DoubleSlashWorkspaceRelative
                && workspace_relative_suffix(raw_value).is_none())
        {
            workspace_resolution.unresolved_reason =
                Some(ScenePathUnresolvedReason::EmptyRelativePath);
            return workspace_resolution;
        }
        let Some(source_path) = path_candidate(raw_value, style, context.source_scene_dir()) else {
            return workspace_resolution;
        };
        let source_resolution = self.resolution_from_candidate(style, Some(source_path));
        if source_resolution.status == ScenePathResolutionStatus::Exists
            || workspace_resolution.status == ScenePathResolutionStatus::Unresolved
        {
            source_resolution
        } else {
            workspace_resolution
        }
    }

    pub fn resolve_scene_path_values<'a>(
        &mut self,
        raw_values: impl IntoIterator<Item = &'a str>,
        context: &ScenePathResolutionContext,
    ) -> Vec<ScenePathResolution> {
        raw_values
            .into_iter()
            .map(|raw_value| self.resolve_scene_path_value(raw_value, context))
            .collect()
    }

    pub fn scene_file_identity(&mut self, path: impl AsRef<Path>) -> SceneFileIdentity {
        let path = path.as_ref();
        let lexical_key = lexical_probe_key(path);
        if let Some(identity) = self.identities.get(&lexical_key) {
            return identity.clone();
        }
        let identity = match path.canonicalize() {
            Ok(canonical_path) => SceneFileIdentity {
                key: lexical_probe_key(&canonical_path),
                path: canonical_path,
                canonical: true,
            },
            Err(_) => SceneFileIdentity {
                key: lexical_key.clone(),
                path: path.to_path_buf(),
                canonical: false,
            },
        };
        self.identities.insert(lexical_key, identity.clone());
        identity
    }

    fn resolution_from_candidate(
        &mut self,
        style: ScenePathValueStyle,
        resolved_path: Option<PathBuf>,
    ) -> ScenePathResolution {
        let status = match resolved_path.as_ref() {
            Some(path) if self.is_file(path) => ScenePathResolutionStatus::Exists,
            Some(_) => ScenePathResolutionStatus::Missing,
            None => ScenePathResolutionStatus::Unresolved,
        };
        ScenePathResolution {
            style,
            resolved_path,
            status,
            unresolved_reason: (status == ScenePathResolutionStatus::Unresolved)
                .then_some(ScenePathUnresolvedReason::NoBaseDirectory),
        }
    }

    fn is_file(&mut self, path: &Path) -> bool {
        let key = lexical_probe_key(path);
        *self
            .file_exists
            .entry(key.clone())
            .or_insert_with(|| Path::new(&key).is_file())
    }
}

impl Default for SceneResourceResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
fn resolve_scene_path_candidates_with_probe<F>(
    candidates: Vec<(ScenePathValueStyle, Option<PathBuf>)>,
    mut probe: F,
) -> Vec<ScenePathResolution>
where
    F: FnMut(&Path) -> bool,
{
    let mut probe_cache = BTreeMap::new();
    for (_, path) in &candidates {
        let Some(path) = path.as_deref() else {
            continue;
        };
        let key = lexical_probe_key(path);
        probe_cache
            .entry(key.clone())
            .or_insert_with(|| probe(Path::new(&key)));
    }

    candidates
        .into_iter()
        .map(|(style, resolved_path)| {
            build_resolution_from_candidate(style, resolved_path, &probe_cache)
        })
        .collect()
}

fn find_scene_workspace_root_uncached(scene_path: &Path) -> Option<PathBuf> {
    let mut current = scene_path.parent()?;
    loop {
        if current.join("workspace.mel").is_file() {
            return Some(current.to_path_buf());
        }
        current = current.parent()?;
    }
}

pub fn path_relative_to_root(path: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(relative) = path.strip_prefix(root) {
        return Some(relative.to_path_buf());
    }

    let path = resolve_existing_ancestor(path);
    let root = resolve_existing_ancestor(root);
    let mut components = path.components();
    for expected in root.components() {
        if !components_match(components.next()?, expected) {
            return None;
        }
    }
    Some(components.as_path().to_path_buf())
}

fn resolve_existing_ancestor(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        let candidate = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        if !candidate.exists() {
            continue;
        }
        let Ok(mut resolved) = candidate.canonicalize() else {
            break;
        };
        for component in path
            .strip_prefix(ancestor)
            .expect("ancestor prefix")
            .components()
        {
            match component {
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                _ => resolved.push(component),
            }
        }
        return resolved;
    }
    path.to_path_buf()
}

#[cfg(not(windows))]
fn components_match(left: Component<'_>, right: Component<'_>) -> bool {
    left == right
}

#[cfg(windows)]
fn components_match(left: Component<'_>, right: Component<'_>) -> bool {
    use std::path::Prefix;
    fn same_name(left: &std::ffi::OsStr, right: &std::ffi::OsStr) -> bool {
        left.as_encoded_bytes()
            .eq_ignore_ascii_case(right.as_encoded_bytes())
    }

    match (left, right) {
        (Component::Normal(a), Component::Normal(b)) => {
            a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        }
        (Component::Prefix(a), Component::Prefix(b)) => match (a.kind(), b.kind()) {
            (Prefix::Disk(a), Prefix::Disk(b))
            | (Prefix::VerbatimDisk(a), Prefix::VerbatimDisk(b)) => a.eq_ignore_ascii_case(&b),
            (Prefix::UNC(a, b), Prefix::UNC(c, d))
            | (Prefix::VerbatimUNC(a, b), Prefix::VerbatimUNC(c, d)) => {
                same_name(a, c) && same_name(b, d)
            }
            (Prefix::Verbatim(a), Prefix::Verbatim(b))
            | (Prefix::DeviceNS(a), Prefix::DeviceNS(b)) => same_name(a, b),
            _ => false,
        },
        _ => left == right,
    }
}

pub fn find_scene_workspace_root(scene_path: impl AsRef<Path>) -> Option<PathBuf> {
    SceneResourceResolver::new().find_scene_workspace_root(scene_path)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        fs,
        path::{Path, PathBuf},
    };

    use super::{
        ScenePathResolutionContext, SceneResourceResolver, find_scene_workspace_root,
        lexical_normalize_path_string, resolve_scene_path_candidate,
        resolve_scene_path_candidates_with_probe,
    };
    use crate::scene::paths::{ScenePathResolutionStatus, ScenePathValueStyle};

    #[test]
    fn public_classifier_preserves_scene_path_styles() {
        use ScenePathValueStyle::{
            Absolute, DoubleSlashWorkspaceRelative, PlainRelative, UncAbsolute,
        };

        for (value, expected) in [
            ("sourceimages/Sample.tx", PlainRelative),
            ("C:/Example/Sample.tx", Absolute),
            ("//sample-host/share/Sample.tx", UncAbsolute),
            (
                "C:/Example//sourceimages/Sample.tx",
                DoubleSlashWorkspaceRelative,
            ),
            ("C:foo", PlainRelative),
            (r"\Sample.tx", PlainRelative),
            ("Sample:v2.tx", PlainRelative),
        ] {
            assert_eq!(
                crate::scene::scene_path_value_style(value),
                expected,
                "{value}"
            );
        }
    }

    #[test]
    fn lexical_relative_part_preserves_spelling() {
        let root = Path::new("Sample");
        for path in [root, Path::new("Sample/sourceimages//../Example.ma")] {
            assert_eq!(
                super::path_relative_to_root(path, root)
                    .unwrap()
                    .as_os_str(),
                path.strip_prefix(root).unwrap().as_os_str()
            );
        }
    }

    #[test]
    fn sibling_with_shared_name_prefix_is_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            super::path_relative_to_root(
                &dir.path().join("SampleOther/Example.ma"),
                &dir.path().join("Sample")
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_root_resolves_existing_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("Sample");
        let alias = dir.path().join("Example");
        std::fs::create_dir_all(workspace.join("sourceimages")).unwrap();
        std::os::unix::fs::symlink(&workspace, &alias).unwrap();
        let relative = Path::new("sourceimages/Example.ma");
        let path = workspace.join(relative);
        for existing in [false, true] {
            if existing {
                fs::write(&path, []).unwrap();
            }
            assert!(path.strip_prefix(&alias).is_err());
            assert_eq!(
                super::path_relative_to_root(&path, &alias).as_deref(),
                Some(relative)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_parent_segment_resolves_back_inside_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Sample");
        fs::create_dir(&root).unwrap();
        let path = dir.path().join("Example/../Sample/Example.ma");
        assert!(path.strip_prefix(&root).is_err());
        assert_eq!(
            super::path_relative_to_root(&path, &root).as_deref(),
            Some(Path::new("Example.ma"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn root_matches_different_case() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Sample");
        fs::create_dir(&root).unwrap();
        let path = dir.path().join("sample/Example.ma");
        fs::write(root.join("Example.ma"), []).unwrap();
        assert_eq!(
            super::path_relative_to_root(&path, &root).as_deref(),
            Some(Path::new("Example.ma"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_root_matches_ordinary_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = dir.path().join("Example.ma");
        fs::write(&path, []).unwrap();
        assert_eq!(
            super::path_relative_to_root(&path, &root).as_deref(),
            Some(Path::new("Example.ma"))
        );
    }

    #[test]
    fn find_scene_workspace_root_returns_nearest_workspace() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let outer = dir.path().join("workspace");
        let inner = outer.join("shots/shot01");
        fs::create_dir_all(&inner).expect("create dirs");
        fs::write(outer.join("workspace.mel"), "// outer").expect("write outer workspace");
        fs::write(inner.join("workspace.mel"), "// inner").expect("write inner workspace");
        let scene_path = inner.join("scene.ma");
        fs::write(&scene_path, "// scene").expect("write scene");

        assert_eq!(find_scene_workspace_root(&scene_path), Some(inner));
    }

    #[test]
    fn resolve_scene_path_value_marks_relative_without_context_unresolved() {
        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::new();
        let resolution = resolver.resolve_scene_path_value("textures/albedo.png", &context);

        assert_eq!(resolution.style, ScenePathValueStyle::PlainRelative);
        assert_eq!(resolution.status, ScenePathResolutionStatus::Unresolved);
        assert_eq!(resolution.resolved_path, None);
    }

    #[test]
    fn resolve_scene_path_value_joins_plain_relative_to_workspace_root() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("textures")).expect("create textures");
        let target = workspace.join("textures/albedo.png");
        fs::write(&target, "png").expect("write texture");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let resolution = resolver.resolve_scene_path_value("textures/albedo.png", &context);

        assert_eq!(resolution.style, ScenePathValueStyle::PlainRelative);
        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(target));
    }

    #[test]
    fn resolve_scene_path_value_preserves_absolute_paths() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let absolute = dir.path().join("absolute.png");
        fs::write(&absolute, "png").expect("write absolute");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(
            dir.path().join("scenes/scene.ma"),
            Some(dir.path()),
        );
        let resolution =
            resolver.resolve_scene_path_value(absolute.to_string_lossy().as_ref(), &context);

        assert_eq!(resolution.style, ScenePathValueStyle::Absolute);
        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(absolute));
    }

    #[test]
    fn resolve_scene_path_value_uses_suffix_for_maya_double_slash_style() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("sourceimages")).expect("create sourceimages");
        let target = workspace.join("sourceimages/albedo.png");
        fs::write(&target, "png").expect("write texture");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let resolution =
            resolver.resolve_scene_path_value("C:/project//sourceimages/albedo.png", &context);

        assert_eq!(
            resolution.style,
            ScenePathValueStyle::DoubleSlashWorkspaceRelative
        );
        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(target));
    }

    #[test]
    fn resolve_scene_path_value_preserves_unc_paths() {
        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::new();
        let resolution = resolver.resolve_scene_path_value("//server/share/albedo.png", &context);

        assert_eq!(resolution.style, ScenePathValueStyle::UncAbsolute);
        assert_eq!(
            resolution.resolved_path,
            Some(PathBuf::from("//server/share/albedo.png"))
        );
        assert_eq!(resolution.status, ScenePathResolutionStatus::Missing);
    }

    #[test]
    fn resolve_scene_path_value_distinguishes_missing_candidates() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(&workspace).expect("create workspace");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let resolution = resolver.resolve_scene_path_value("textures/missing.png", &context);

        assert_eq!(resolution.style, ScenePathValueStyle::PlainRelative);
        assert_eq!(resolution.status, ScenePathResolutionStatus::Missing);
        assert_eq!(
            resolution.resolved_path,
            Some(workspace.join("textures/missing.png"))
        );
    }

    #[test]
    fn resolve_scene_path_values_matches_repeated_single_resolution() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("textures")).expect("mkdir textures");
        fs::write(workspace.join("textures/existing.tx"), "tx").expect("write texture");

        let values = [
            "textures/existing.tx",
            "textures/missing.tx",
            "C:/project//textures/existing.tx",
            "//server/share/missing.tx",
        ];
        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let batch = resolver.resolve_scene_path_values(values, &context);
        let singles = values
            .into_iter()
            .map(|value| resolver.resolve_scene_path_value(value, &context))
            .collect::<Vec<_>>();

        assert_eq!(batch, singles);
    }

    #[test]
    fn resolver_repeated_resolution_matches_batch_resolution() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("scenes")).expect("mkdir scenes");
        let target = workspace.join("scenes/child.ma");
        fs::write(&target, "// scene").expect("write scene");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let via_resolver = resolver.resolve_scene_path_value("scenes/child.ma", &context);
        let via_batch = resolver
            .resolve_scene_path_values(["scenes/child.ma"], &context)
            .into_iter()
            .next()
            .expect("resolution");

        assert_eq!(via_resolver, via_batch);
    }

    #[test]
    fn resolver_context_uses_source_parent_fallback_without_workspace() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let source_dir = dir.path().join("shots");
        fs::create_dir_all(&source_dir).expect("mkdir shots");
        let source = source_dir.join("root.ma");
        let child = source_dir.join("child.ma");
        fs::write(&source, "// root").expect("write root");
        fs::write(&child, "// child").expect("write child");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(&source, None::<&Path>);
        let resolution = resolver.resolve_scene_path_value("child.ma", &context);

        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(child));
    }

    #[test]
    fn resolver_context_prefers_existing_workspace_path_over_source_parent() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        let source_dir = dir.path().join("shots");
        fs::create_dir_all(workspace.join("assets")).expect("mkdir workspace assets");
        fs::create_dir_all(source_dir.join("assets")).expect("mkdir source assets");
        let source = source_dir.join("scene.ma");
        let workspace_target = workspace.join("assets/texture.tx");
        let source_target = source_dir.join("assets/texture.tx");
        fs::write(&source, "// scene").expect("write scene");
        fs::write(&workspace_target, "workspace").expect("write workspace target");
        fs::write(&source_target, "source").expect("write source target");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(&source, Some(&workspace));
        let resolution = resolver.resolve_scene_path_value("assets/texture.tx", &context);

        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(workspace_target));
    }

    #[test]
    fn resolver_context_uses_source_parent_when_workspace_candidate_is_missing() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        let source_dir = dir.path().join("shots");
        fs::create_dir_all(&workspace).expect("mkdir workspace");
        fs::create_dir_all(source_dir.join("assets")).expect("mkdir source assets");
        let source = source_dir.join("scene.ma");
        let source_target = source_dir.join("assets/texture.tx");
        fs::write(&source, "// scene").expect("write scene");
        fs::write(&source_target, "source").expect("write source target");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(&source, Some(&workspace));
        let resolution = resolver.resolve_scene_path_value("assets/texture.tx", &context);

        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(source_target));
    }

    #[test]
    fn resolver_context_reports_source_parent_missing_when_no_workspace_exists() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let source_dir = dir.path().join("shots");
        fs::create_dir_all(&source_dir).expect("mkdir source");
        let source = source_dir.join("scene.ma");
        fs::write(&source, "// scene").expect("write scene");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(&source, None::<&Path>);
        let resolution = resolver.resolve_scene_path_value("assets/missing.tx", &context);

        assert_eq!(resolution.status, ScenePathResolutionStatus::Missing);
        assert_eq!(
            resolution.resolved_path,
            Some(source_dir.join("assets/missing.tx"))
        );
    }

    #[test]
    fn resolver_context_uses_source_parent_for_double_slash_fallback() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        let source_dir = dir.path().join("shots");
        fs::create_dir_all(&workspace).expect("mkdir workspace");
        fs::create_dir_all(source_dir.join("sourceimages")).expect("mkdir sourceimages");
        let source = source_dir.join("scene.ma");
        let source_target = source_dir.join("sourceimages/albedo.png");
        fs::write(&source, "// scene").expect("write scene");
        fs::write(&source_target, "png").expect("write source target");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::for_scene(&source, Some(&workspace));
        let resolution =
            resolver.resolve_scene_path_value("C:/project//sourceimages/albedo.png", &context);

        assert_eq!(
            resolution.style,
            ScenePathValueStyle::DoubleSlashWorkspaceRelative
        );
        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(resolution.resolved_path, Some(source_target));
    }

    #[test]
    fn lexical_probe_key_normalizes_verbatim_drive() {
        assert_eq!(
            lexical_normalize_path_string(r"\\?\c:\Sample\..\Example.ma"),
            lexical_normalize_path_string("C:/Example.ma")
        );
    }

    #[test]
    fn lexical_probe_key_normalizes_verbatim_unc() {
        let ordinary = "//sample-host/share/Example.ma";
        assert_eq!(lexical_normalize_path_string(ordinary), ordinary);
        let volume = r"\\?\Volume{Sample}\Example.ma";
        assert_eq!(
            lexical_normalize_path_string(volume),
            "//?/Volume{Sample}/Example.ma"
        );
        assert_ne!(
            lexical_normalize_path_string(volume),
            lexical_normalize_path_string("Volume{Sample}/Example.ma")
        );
        assert_eq!(
            lexical_normalize_path_string(r"\\?\UNC\sample-host\share\Example.ma"),
            lexical_normalize_path_string(ordinary)
        );
    }

    #[test]
    fn lexical_probe_key_collapses_equivalent_parent_segments() {
        assert_eq!(
            lexical_normalize_path_string("V:/show/assets/../textures/body.tx"),
            lexical_normalize_path_string("v:\\show\\textures\\body.tx")
        );
    }

    #[test]
    fn resolve_scene_path_values_deduplicates_probe_targets() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("sourceimages")).expect("mkdir sourceimages");
        let target = workspace.join("sourceimages/body.tx");
        fs::write(&target, "tx").expect("write target");

        let candidates = [
            resolve_scene_path_candidate("sourceimages/body.tx", Some(&workspace)),
            resolve_scene_path_candidate("sourceimages/./body.tx", Some(&workspace)),
            resolve_scene_path_candidate("assets/../sourceimages/body.tx", Some(&workspace)),
        ];
        let probe_calls = Cell::new(0usize);
        let resolutions = resolve_scene_path_candidates_with_probe(candidates.to_vec(), |path| {
            probe_calls.set(probe_calls.get() + 1);
            path.is_file()
        });

        assert_eq!(probe_calls.get(), 1);
        assert!(
            resolutions
                .iter()
                .all(|resolution| resolution.status == ScenePathResolutionStatus::Exists)
        );
    }

    #[test]
    fn resolve_scene_path_values_preserves_maya_double_slash_parent_segments() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let workspace = dir.path().join("project");
        fs::create_dir_all(workspace.join("sourceimages")).expect("mkdir sourceimages");
        let target = workspace.join("sourceimages/body.tx");
        fs::write(&target, "tx").expect("write target");

        let mut resolver = SceneResourceResolver::new();
        let context = ScenePathResolutionContext::from_workspace_root(Some(&workspace));
        let resolution = resolver
            .resolve_scene_path_values(
                ["V:/show/project//assets/../sourceimages/body.tx"],
                &context,
            )
            .into_iter()
            .next()
            .expect("batch result");

        assert_eq!(
            resolution.style,
            ScenePathValueStyle::DoubleSlashWorkspaceRelative
        );
        assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
        assert_eq!(
            resolution.resolved_path,
            Some(workspace.join("assets/../sourceimages/body.tx"))
        );
    }
}

#[cfg(test)]
#[test]
fn absent_variable_target_is_unresolved() {
    let workspace = tempfile::tempdir().unwrap();
    let context = ScenePathResolutionContext::from_workspace_root(Some(workspace.path()));
    let resolution = SceneResourceResolver::new()
        .resolve_scene_path_value("$SAMPLE_ROOT/sourceimages/Sample.tx", &context);
    assert_eq!(resolution.status, ScenePathResolutionStatus::Unresolved);
    assert_eq!(resolution.resolved_path, None);
}

#[cfg(test)]
mod variable_resolution_tests {
    use std::ops::Range;

    use super::{
        super::path_variables::Notation::{self, *},
        *,
    };

    type Case = (
        &'static str,
        &'static [(&'static str, Notation, Range<usize>)],
    );
    const CASES: &[Case] = &[
        (
            "$SAMPLE_ROOT/sourceimages/Sample.tx",
            &[("SAMPLE_ROOT", Dollar, 0..12)],
        ),
        (
            "${SAMPLE_ROOT}/sourceimages/Sample.tx",
            &[("SAMPLE_ROOT", BracedDollar, 0..14)],
        ),
        (
            "%SAMPLE_ROOT%/sourceimages/Sample.tx",
            &[("SAMPLE_ROOT", Percent, 0..13)],
        ),
        (
            "%{SAMPLE_ROOT}%/sourceimages/Sample.tx",
            &[("SAMPLE_ROOT", BracedPercent, 0..15)],
        ),
        (
            "%SAMPLE_ROOT%\\sourceimages\\Sample.tx",
            &[("SAMPLE_ROOT", Percent, 0..13)],
        ),
        (
            "C:/Example/$SAMPLE_SHOT/Sample.tx",
            &[("SAMPLE_SHOT", Dollar, 11..23)],
        ),
        (
            "//sample-host/share/${SAMPLE_SHOT}/Sample.tx",
            &[("SAMPLE_SHOT", BracedDollar, 20..34)],
        ),
        (
            "//${SAMPLE_HOST}/share/Sample.tx",
            &[("SAMPLE_HOST", BracedDollar, 2..16)],
        ),
        (
            "$SAMPLE_ROOT//sourceimages/Sample.tx",
            &[("SAMPLE_ROOT", Dollar, 0..12)],
        ),
        (
            "$SAMPLE_ROOT/$SAMPLE_SHOT/Sample.tx",
            &[
                ("SAMPLE_ROOT", Dollar, 0..12),
                ("SAMPLE_SHOT", Dollar, 13..25),
            ],
        ),
        (
            "${SAMPLE_ROOT}${SAMPLE_SHOT}/Sample.tx",
            &[
                ("SAMPLE_ROOT", BracedDollar, 0..14),
                ("SAMPLE_SHOT", BracedDollar, 14..28),
            ],
        ),
        (
            "$SAMPLE_ROOT2/Sample.tx",
            &[("SAMPLE_ROOT2", Dollar, 0..13)],
        ),
        ("$SAMPLE_ROOT.tx", &[("SAMPLE_ROOT", Dollar, 0..12)]),
        ("$SAMPLE-ROOT/Sample.tx", &[("SAMPLE", Dollar, 0..7)]),
        (
            "${SAMPLE-ROOT}/Sample.tx",
            &[("SAMPLE-ROOT", BracedDollar, 0..14)],
        ),
        (
            "%SampleFiles(x86)%/Sample.tx",
            &[("SampleFiles(x86)", Percent, 0..18)],
        ),
        (
            "${SampleFiles(x86)}/Sample.tx",
            &[("SampleFiles(x86)", BracedDollar, 0..19)],
        ),
        ("${A${B}}/x", &[("B", BracedDollar, 3..7)]),
        (
            "${A${B}}/$C",
            &[("B", BracedDollar, 3..7), ("C", Dollar, 9..11)],
        ),
        ("%a/b%_C%/x", &[("_C", Percent, 4..8)]),
        ("Sample$5.tx", &[]),
        ("Sample$.tx", &[]),
        ("//sample-host/C$/Example/Sample.tx", &[]),
        ("${SAMPLE_ROOT/Sample.tx", &[]),
        ("${}/Sample.tx", &[]),
        ("${5SAMPLE}/Sample.tx", &[]),
        ("%%/Sample.tx", &[]),
        ("Sample_50%_off.tx", &[]),
        ("Sample.%04d.exr", &[]),
        ("Sample.%d.exr", &[]),
        ("Sample.%04d_%02d.exr", &[]),
        ("Sample_50%_off_20%.tx", &[("_off_20", Percent, 9..18)]),
        ("Sample.<UDIM>.tx", &[]),
        ("~/Example/Sample.tx", &[]),
        ("~", &[]),
        ("~sample/Example/Sample.tx", &[]),
        ("Example/~/Sample.tx", &[]),
        ("Sample~1.tx", &[]),
    ];

    #[test]
    fn variable_grammar_and_resolution_preserve_literal_candidates() {
        let workspace = tempfile::tempdir().unwrap();
        let context = ScenePathResolutionContext::from_workspace_root(Some(workspace.path()));
        for platform in [Platform::Windows, Platform::Unix] {
            let mut resolver = SceneResourceResolver::new();
            for &(value, expected) in CASES
                .iter()
                .chain([("sourceimages/Sample.tx", &[][..])].iter())
            {
                let home = [("HOME", Home, 0..1)];
                let expected = if value.starts_with("~/") && platform == Platform::Unix {
                    &home
                } else {
                    expected
                };
                let uses = scan(value, platform);
                assert_eq!(uses.len(), expected.len(), "{platform:?} {value}");
                for (actual, (name, notation, range)) in uses.iter().zip(expected) {
                    assert_eq!(
                        (actual.name, actual.notation, &actual.range),
                        (*name, *notation, range),
                        "{value}"
                    );
                    assert_eq!(
                        actual.notation.expandable(platform),
                        platform == Platform::Windows
                            || !matches!(notation, Percent | BracedPercent)
                    );
                }
                let (literal, candidate) =
                    resolve_scene_path_candidate(value, Some(workspace.path()));
                if value.starts_with("//") {
                    assert_eq!(literal, ScenePathValueStyle::UncAbsolute);
                    assert_eq!(candidate, Some(PathBuf::from(value)));
                    resolver
                        .file_exists
                        .insert(lexical_probe_key(Path::new(value)), false);
                }
                let resolution = resolver.resolve_for_platform(value, &context, platform);
                if platform == Platform::host() {
                    assert_eq!(resolution.style, scene_path_value_style(value), "{value}");
                }
                if expected.is_empty() {
                    let (style, path) = if value.starts_with("//") {
                        (ScenePathValueStyle::UncAbsolute, PathBuf::from(value))
                    } else {
                        (
                            ScenePathValueStyle::PlainRelative,
                            workspace.path().join(value),
                        )
                    };
                    assert_eq!(resolution.style, style, "{value}");
                    assert_eq!(resolution.resolved_path, Some(path), "{value}");
                    assert_eq!(resolution.status, ScenePathResolutionStatus::Missing);
                } else {
                    assert_eq!(resolution.style, ScenePathValueStyle::Variable);
                    assert_eq!(resolution.status, ScenePathResolutionStatus::Unresolved);
                    assert_eq!(resolution.resolved_path, None);
                }
                assert_eq!(
                    resolution.status == ScenePathResolutionStatus::Unresolved,
                    resolution.unresolved_reason.is_some()
                );
            }
        }
    }

    #[test]
    fn unresolved_reasons_follow_notation_and_platform_name_comparison() {
        let workspace = tempfile::tempdir().unwrap();
        let context = ScenePathResolutionContext::from_workspace_root(Some(workspace.path()));
        for platform in [Platform::Windows, Platform::Unix] {
            let mut resolver = SceneResourceResolver::new();
            let windows = platform == Platform::Windows;
            assert_eq!(
                platform.comparison_key("sample_root") == platform.comparison_key("SAMPLE_ROOT"),
                windows
            );
            let undefined = |names: &[&str]| ScenePathUnresolvedReason::UndefinedVariables {
                names: names.iter().map(|s| s.to_string()).collect(),
            };
            for (value, reason) in [
                (
                    "$SAMPLE_ROOT/sourceimages/Sample.tx",
                    undefined(&["SAMPLE_ROOT"]),
                ),
                (
                    "C:/Example/$SAMPLE_SHOT/Sample.tx",
                    undefined(&["SAMPLE_SHOT"]),
                ),
                (
                    "$sample_root/$SAMPLE_ROOT/Sample.tx",
                    if windows {
                        undefined(&["sample_root"])
                    } else {
                        undefined(&["SAMPLE_ROOT", "sample_root"])
                    },
                ),
                (
                    "sourceimages/Sample_50%_off_20%.tx",
                    if windows {
                        undefined(&["_off_20"])
                    } else {
                        ScenePathUnresolvedReason::NotationNotExpandedOnThisPlatform
                    },
                ),
                ("Example//", ScenePathUnresolvedReason::EmptyRelativePath),
                ("", ScenePathUnresolvedReason::EmptyRelativePath),
            ] {
                let resolution = resolver.resolve_for_platform(value, &context, platform);
                assert_eq!(resolution.unresolved_reason, Some(reason), "{value}");
                assert_eq!(resolution.status, ScenePathResolutionStatus::Unresolved);
                assert_eq!(resolution.resolved_path, None);
            }
        }
        let resolution = SceneResourceResolver::new()
            .resolve_scene_path_value("sourceimages/Sample.tx", &ScenePathResolutionContext::new());
        assert_eq!(
            resolution.unresolved_reason,
            Some(ScenePathUnresolvedReason::NoBaseDirectory)
        );
        assert_eq!(resolution.status, ScenePathResolutionStatus::Unresolved);
    }

    #[test]
    fn existing_literal_variable_paths_keep_the_file_and_variable_style() {
        let workspace = tempfile::tempdir().unwrap();
        let context = ScenePathResolutionContext::from_workspace_root(Some(workspace.path()));
        for value in [
            "$SAMPLE_ROOT/Example.ma",
            "sourceimages/Sample_50%_off_20%.tx",
        ] {
            let file = workspace.path().join(value);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "").unwrap();
            let resolution = SceneResourceResolver::new().resolve_scene_path_value(value, &context);
            assert_eq!(resolution.style, ScenePathValueStyle::Variable);
            assert_eq!(resolution.resolved_path, Some(file));
            assert_eq!(resolution.status, ScenePathResolutionStatus::Exists);
            assert_eq!(resolution.unresolved_reason, None);
        }
    }
}

#[cfg(test)]
mod registered_variable_tests {
    use std::fs;

    use super::*;

    #[test]
    fn registration_validates_names_and_values() {
        for (name, value) in [
            ("", "Example"),
            ("5SAMPLE", "Example"),
            ("SAMPLE=ROOT", "Example"),
            ("SAMPLE/ROOT", "Example"),
            ("SAMPLE", ""),
            ("SAMPLE", "Example\0"),
            ("SAMPLE", "$SAMPLE_OTHER/x"),
        ] {
            assert!(ScenePathVariables::new([(name, value)]).is_err());
        }
        assert!(
            ScenePathVariables::new([
                ("SAMPLE-ROOT", "Example=Sample"),
                ("SampleFiles(x86)", "Example")
            ])
            .is_ok()
        );
        let pairs = [("SAMPLE_ROOT", "Example"), ("sample_root", "Sample")];
        assert!(ScenePathVariables::for_platform(pairs, Platform::Windows).is_err());
        assert!(ScenePathVariables::for_platform(pairs, Platform::Unix).is_ok());
    }

    #[test]
    fn resolves_registered_paths_and_reports_incomplete_expansion() {
        let temp = tempfile::tempdir().unwrap();
        let assets = temp.path().join("Example");
        let project = temp.path().join("Sample");
        let scene = temp.path().join("TestScene");
        for root in [&assets, &project, &scene] {
            fs::create_dir_all(root.join("sourceimages")).unwrap();
            fs::write(root.join("sourceimages/Sample.tx"), []).unwrap();
        }
        fs::create_dir(project.join("$SAMPLE_ROOT")).unwrap();
        for name in ["Sample.tx", "Example.ma"] {
            fs::write(project.join("$SAMPLE_ROOT").join(name), []).unwrap();
        }
        fs::write(assets.join("Sample.tx"), []).unwrap();
        for platform in [Platform::Unix, Platform::Windows] {
            // Relative registrations keep platform-specific list separators out of the test paths.
            let root = "../Example/";
            let pairs = [
                ("SAMPLE_ROOT", root),
                ("SAMPLE-ROOT", root),
                ("SampleFiles(x86)", root),
                ("SAMPLE_SHOT", "sourceimages"),
                ("SAMPLE_DRIVE", "C:/sourceimages"),
                ("HOME", root),
                (
                    "SAMPLE_LIST",
                    if platform == Platform::Unix {
                        "Example:Sample"
                    } else {
                        "Example;Sample"
                    },
                ),
            ];
            let ctx =
                ScenePathResolutionContext::for_scene(scene.join("TestScene.ma"), Some(&project))
                    .with_variables(ScenePathVariables::for_platform(pairs, platform).unwrap());
            let resolve =
                |raw| SceneResourceResolver::new().resolve_for_platform(raw, &ctx, platform);
            let exists = |raw, expected: &Path| {
                let r = resolve(raw);
                assert_eq!(r.style, ScenePathValueStyle::Variable);
                assert_eq!(r.status, ScenePathResolutionStatus::Exists);
                assert_eq!(
                    fs::canonicalize(r.resolved_path.unwrap()).unwrap(),
                    fs::canonicalize(expected).unwrap()
                );
            };
            let unresolved = |raw, reason| {
                let result = resolve(raw);
                assert_eq!(
                    result.status,
                    ScenePathResolutionStatus::Unresolved,
                    "{raw}"
                );
                assert_eq!(result.resolved_path, None, "{raw}");
                assert_eq!(result.unresolved_reason, Some(reason), "{raw}");
            };
            for raw in [
                "$SAMPLE_ROOT/sourceimages/Sample.tx",
                "${SAMPLE_ROOT}/sourceimages/Sample.tx",
                "${SAMPLE-ROOT}/Sample.tx",
                "$SAMPLE_ROOT/Sample.tx",
                "$SAMPLE_ROOT//sourceimages/Sample.tx",
                "Example//${SAMPLE_SHOT}/Sample.tx",
                "$SAMPLE_SHOT/Sample.tx",
            ] {
                let expected = if raw.contains("//") || raw.starts_with("$SAMPLE_SHOT") {
                    project.join("sourceimages/Sample.tx")
                } else if raw.contains("sourceimages") {
                    assets.join("sourceimages/Sample.tx")
                } else {
                    assets.join("Sample.tx")
                };
                exists(raw, &expected);
            }
            for name in ["Example.ma", "TestScene.ma"] {
                let raw = format!("$SAMPLE_ROOT/{name}");
                let r = SceneResourceResolver::new().resolve_for_platform(&raw, &ctx, platform);
                assert_eq!(r.style, ScenePathValueStyle::Variable);
                assert_eq!(r.status, ScenePathResolutionStatus::Missing);
                assert_eq!(r.resolved_path, Some(project.join(root).join(name)));
            }
            for (raw, name) in [
                ("$SAMPLE-ROOT/Sample.tx", "SAMPLE"),
                ("$SAMPLE_ROOT/$SAMPLE_OTHER/Sample.tx", "SAMPLE_OTHER"),
            ] {
                unresolved(
                    raw,
                    ScenePathUnresolvedReason::UndefinedVariables {
                        names: vec![name.into()],
                    },
                );
            }
            unresolved(
                "$SAMPLE_LIST/Sample.tx",
                ScenePathUnresolvedReason::MultiLocationVariable {
                    names: vec!["SAMPLE_LIST".into()],
                },
            );
            if platform == Platform::Windows {
                exists(
                    "Example//$SAMPLE_DRIVE/Sample.tx",
                    &project.join("sourceimages/Sample.tx"),
                );
                exists(
                    "///$SAMPLE_SHOT/Sample.tx",
                    &project.join("sourceimages/Sample.tx"),
                );
                exists(
                    "$sample_root/sourceimages/Sample.tx",
                    &assets.join("sourceimages/Sample.tx"),
                );
                for raw in ["%SAMPLE_ROOT%/Sample.tx", "%SampleFiles(x86)%/Sample.tx"] {
                    exists(raw, &assets.join("Sample.tx"));
                }
                assert_eq!(
                    resolve("~/Sample.tx").style,
                    ScenePathValueStyle::PlainRelative
                );
            } else {
                exists("~/Sample.tx", &assets.join("Sample.tx"));
                unresolved(
                    "%SAMPLE_ROOT%/Sample.tx",
                    ScenePathUnresolvedReason::NotationNotExpandedOnThisPlatform,
                );
                unresolved(
                    "$sample_root/sourceimages/Sample.tx",
                    ScenePathUnresolvedReason::UndefinedVariables {
                        names: vec!["sample_root".into()],
                    },
                );
            }
            fs::remove_file(project.join("sourceimages/Sample.tx")).unwrap();
            for raw in [
                "Example//${SAMPLE_SHOT}/Sample.tx",
                "$SAMPLE_SHOT/Sample.tx",
            ] {
                exists(raw, &scene.join("sourceimages/Sample.tx"));
            }
            fs::write(project.join("sourceimages/Sample.tx"), []).unwrap();
        }
    }

    #[test]
    fn registered_directory_and_home_resolve_to_existing_files() {
        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("sourceimages/Sample.tx");
        fs::create_dir(image.parent().unwrap()).unwrap();
        fs::write(&image, []).unwrap();
        let context = ScenePathResolutionContext::new().with_variables(
            ScenePathVariables::new([("SAMPLE_ROOT", temp.path().to_str().unwrap())]).unwrap(),
        );
        for raw in [
            "$SAMPLE_ROOT/sourceimages/Sample.tx",
            "${SAMPLE_ROOT}/sourceimages/Sample.tx",
        ] {
            let result = SceneResourceResolver::new().resolve_scene_path_value(raw, &context);
            assert_eq!(result.status, ScenePathResolutionStatus::Exists);
            assert_eq!(result.style, ScenePathValueStyle::Variable);
            assert_eq!(result.resolved_path.as_ref(), Some(&image));
        }
        for value in ["sourceimages", "sourceimages/"] {
            let context = ScenePathResolutionContext::from_workspace_root(Some(temp.path()))
                .with_variables(
                    ScenePathVariables::for_platform([("HOME", value)], Platform::Unix).unwrap(),
                );
            let result = SceneResourceResolver::new().resolve_for_platform(
                "~/Sample.tx",
                &context,
                Platform::Unix,
            );
            assert_eq!(result.status, ScenePathResolutionStatus::Exists);
            assert_eq!(result.resolved_path.as_ref(), Some(&image));
        }
    }

    #[test]
    fn expanded_unc_candidates_preserve_the_share() {
        for root in ["//sample-host/share", "//sample-host/share/"] {
            let table =
                ScenePathVariables::new([("SAMPLE_ROOT", root), ("SAMPLE_HOST", "sample-host")])
                    .unwrap();
            for raw in ["$SAMPLE_ROOT/Sample.tx", "//${SAMPLE_HOST}/share/Sample.tx"] {
                let (style, value) =
                    expanded_path(raw, &scan(raw, Platform::host()), &table, Platform::host())
                        .unwrap();
                assert_eq!(style, ScenePathValueStyle::UncAbsolute);
                assert_eq!(value, "//sample-host/share/Sample.tx");
            }
        }
    }
}
