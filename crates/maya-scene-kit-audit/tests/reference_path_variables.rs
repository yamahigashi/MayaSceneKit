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

#[test]
fn traversal_uses_registered_variables_independently_of_scene_audit() {
    use maya_scene_kit_audit::{
        audit::audit_reference_graph_roots_with_traversal_options_and_digests,
        scene::ReferenceGraphOptions,
    };
    use maya_scene_kit_observe::scene::ScenePathVariables;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("TestScene.ma");
    let child = dir.path().join("Example.ma");
    let write_root = |target: &str| {
        std::fs::write(&root, format!("//Maya ASCII 2026 scene\nrequires maya \"2026\";\nfile -r -rfn \"Example\" \"{target}\";\ncreateNode reference -n \"Example\";\n    setAttr \".fn\" -type \"string\" \"{target}\";\n")).unwrap()
    };
    write_root("$SAMPLE_ROOT/Example.ma");
    std::fs::write(
        &child,
        r#"//Maya ASCII 2026 scene
requires maya "2026";
createNode script -n "ExampleScript";
    setAttr ".st" 1;
    setAttr ".b" -type "string" "exec \"Example\"";
"#,
    )
    .unwrap();
    let plan = build_script_audit_plan(vec![], 64).unwrap();
    let graph = |options| {
        audit_reference_graph_roots_with_traversal_options_and_digests(
            [&root],
            &plan,
            &LoadOptions::default(),
            AuditOptions::strict_default(),
            options,
            false,
        )
    };
    let table = ScenePathVariables::new([("SAMPLE_ROOT", dir.path().to_str().unwrap())]).unwrap();
    let recursive = graph(ReferenceGraphOptions {
        path_variables: table.clone(),
        ..ReferenceGraphOptions::default()
    });
    assert_eq!(
        recursive.edges[0].resolution_status,
        ScenePathResolutionStatus::Exists
    );
    let child_report = &recursive.reports[recursive.edges[0].target_report_index.unwrap()];
    assert_eq!(child_report.scene_path, child);
    assert!(!child_report.findings.is_empty());
    assert_eq!(recursive.disposition, AuditDisposition::DenyMalicious);
    let shallow = graph(ReferenceGraphOptions {
        path_variables: table,
        ..ReferenceGraphOptions::non_recursive()
    });
    assert_eq!(
        shallow.edges[0].resolution_status,
        ScenePathResolutionStatus::Exists
    );
    assert_eq!(shallow.reports.len(), 1);
    let empty = graph(ReferenceGraphOptions::default());
    assert_eq!(
        empty.traversal_issues[0].kind,
        AuditTraversalIssueKind::UnresolvedReference
    );
    assert_eq!(
        empty.traversal_issues[0].message,
        "reference target could not be resolved: undefined path variables: SAMPLE_ROOT"
    );
    assert_eq!(
        serde_json::to_value(&recursive.reports[0]).unwrap(),
        serde_json::to_value(&empty.reports[0]).unwrap()
    );
    write_root("Example//");
    assert_eq!(
        graph(ReferenceGraphOptions::default()).traversal_issues[0].message,
        "reference target could not be resolved"
    );
}
