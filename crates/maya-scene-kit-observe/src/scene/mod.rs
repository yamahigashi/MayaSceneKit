pub(crate) mod analyze;
pub mod core;
pub(crate) mod decode;
pub mod dump;
mod error;
pub mod evidence;
pub mod execution;
pub mod forensics;
pub mod inspect;
mod integrity;
pub(crate) mod ir;
mod mb_extract;
mod mb_read_session;
pub mod model;
#[cfg(test)]
mod observe;
mod ops;
pub mod paths;
mod patterns;
pub mod persistent_cache;
pub(crate) mod query;
mod recover;
pub mod recovery;
pub(crate) mod schema;
pub mod scripts;
pub(crate) mod source;

pub(crate) mod public {
    mod core;
    mod dump;
    mod evidence;
    mod inspect;
    mod paths;
    mod recovery;
    mod scripts;

    pub use self::{
        core::{AsciiDecodePolicy, OperationMode, SceneFormat, ValidationState},
        dump::{SceneDumpReport, SceneDumpRequireEntry, SceneDumpRequireKind},
        evidence::{
            DependencyFact, DependencyFactDetail, DependencyFactKind, DependencyRiskClass,
            EffectCertainty, ExecutionCoverageIssue, ExecutionCoverageIssueDetail,
            ExecutionCoverageIssueKind, ExecutionCoverageState, ExecutionEffectClass,
            ExecutionLanguage, ExecutionOrigin, ExecutionReason, ExecutionReasonTemplate,
            ExecutionSemanticClass, ExecutionSourceRange, ExecutionSurfaceKind, ExecutionTrigger,
            ExecutionUnitSummary, SceneDigestSet, StaticExecutionReason, UnknownSemanticDetail,
            UnknownSemanticFact,
        },
        inspect::{MbInspectNode, MbInspectOptions, MbInspectReport},
        paths::{
            PathKind, ScenePathEntry, ScenePathMeta, ScenePathResolution,
            ScenePathResolutionStatus, ScenePathUnresolvedReason, ScenePathValueStyle,
            ScenePathsReport, SceneSourceFingerprint,
        },
        recovery::{
            AngularAttrKind, MbRecoveryBundle, recover_mb_scene,
            validate_additional_node_info_paths,
        },
        scripts::{ScriptNodeEntriesReport, ScriptNodeEntry, ScriptNodeReport},
    };
}

pub use maya_scene_kit_formats::{
    mb::{MbParseBudget, MbParseBudgetLimit},
    mel::{MelParseBudget, MelParseBudgetLimit},
};

pub(crate) use self::public::{
    DependencyFact, DependencyFactDetail, DependencyFactKind, DependencyRiskClass, EffectCertainty,
    ExecutionCoverageIssue, ExecutionCoverageIssueDetail, ExecutionCoverageIssueKind,
    ExecutionCoverageState, ExecutionEffectClass, ExecutionLanguage, ExecutionOrigin,
    ExecutionReason, ExecutionReasonTemplate, ExecutionSemanticClass, ExecutionSourceRange,
    ExecutionSurfaceKind, ExecutionTrigger, ExecutionUnitSummary, SceneDigestSet,
    StaticExecutionReason, UnknownSemanticDetail, UnknownSemanticFact,
};
pub use self::{
    error::SceneToolError,
    inspect::{inspect_mb, inspect_mb_with_max_parse_bytes},
    persistent_cache::{
        ObserveCacheAccess, ObserveCacheHit, ObserveCacheIdentity, ObserveCacheMaintenanceStats,
        ObserveCacheStore, ObservedSceneSnapshot,
    },
    public::{AsciiDecodePolicy, OperationMode, SceneFormat, ValidationState},
    query::{
        path_variables::{ScenePathVariableError, ScenePathVariables},
        resolve::{
            SceneFileIdentity, ScenePathResolutionContext, SceneResourceResolver,
            find_scene_workspace_root, path_relative_to_root, scene_path_literal_style,
            scene_path_value_style,
        },
    },
    source::{
        ExecutionObservationBundle, LoadOptions, Loader, ObservationBundle, ReadStability,
        check_script_nodes, check_script_nodes_with_options, collect_scene_dump,
        collect_scene_dump_with_options, collect_scene_paths, collect_scene_paths_with_options,
        collect_script_node_entries, collect_script_node_entries_with_options, detect_scene_format,
    },
};
