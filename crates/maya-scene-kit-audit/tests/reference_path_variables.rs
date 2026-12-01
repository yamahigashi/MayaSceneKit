use maya_scene_kit_audit::{
    audit::{audit_reference_graph_roots_with_options_and_digests, build_script_audit_plan},
    scene::{AuditDisposition, AuditOptions, AuditTraversalIssueKind},
};
use maya_scene_kit_observe::scene::{LoadOptions, paths::ScenePathResolutionStatus};

#[test]
fn variable_reference_is_unresolved_and_plain_missing_reference_keeps_its_message() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("TestScene.ma");
    let plan = build_script_audit_plan(vec![], 64).unwrap();
    for (target, status, kind) in [
        (
            "$SAMPLE_ROOT/Example.ma",
            ScenePathResolutionStatus::Unresolved,
            AuditTraversalIssueKind::UnresolvedReference,
        ),
        (
            "Sample.ma",
            ScenePathResolutionStatus::Missing,
            AuditTraversalIssueKind::MissingReference,
        ),
    ] {
        std::fs::write(&root, format!("//Maya ASCII 2026 scene\nrequires maya \"2026\";\nfile -r -rfn \"Example\" \"{target}\";\ncreateNode reference -n \"Example\";\n    setAttr \".fn\" -type \"string\" \"{target}\";\n")).unwrap();
        let graph = audit_reference_graph_roots_with_options_and_digests(
            [&root],
            &plan,
            &LoadOptions::default(),
            AuditOptions::strict_default(),
            false,
        );
        assert_eq!(graph.disposition, AuditDisposition::Review);
        let [edge] = graph.edges.as_slice() else {
            panic!("expected one edge")
        };
        let [issue] = graph.traversal_issues.as_slice() else {
            panic!("expected one issue")
        };
        assert_eq!(edge.resolution_status, status);
        assert_eq!(issue.kind, kind);
        if status == ScenePathResolutionStatus::Unresolved {
            assert_eq!(edge.resolved_path, None);
        } else {
            assert_eq!(issue.message, "reference target is missing");
        }
    }
}
