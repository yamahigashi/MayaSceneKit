use gpui::{AvailableSpace, IntoElement};
use gpui_component::{menu::PopupMenu, table::TableDelegate};

use super::*;
use crate::gui::{
    PathEntryState,
    path::background::{PathTaskKind, hold_path_task},
};

fn exercise_input_and_draw(shell: &Entity<GuiShell>, visual: &mut VisualTestContext) {
    visual.update(|window, cx| window.draw(cx).clear());
    let input = visual.update(|window, cx| {
        let shell = shell.read(cx);
        let input = shell
            .path_collect_dialog
            .as_ref()
            .map(|dialog| &dialog.folder_input)
            .unwrap_or(&shell.search_input)
            .clone();
        input.read(cx).focus_handle(cx).focus(window);
        input
    });
    let before = input.read_with(visual, |input, _| input.value().to_string());
    let typed = if before.contains("Example") {
        "Sample"
    } else {
        "Example"
    };
    visual.simulate_input(typed);
    input.read_with(visual, |input, _| {
        let value = input.value();
        assert_ne!(value.as_ref(), before);
        assert!(value.contains(typed));
    });
}

fn with_pending_paths(
    cx: &mut TestAppContext,
    action: impl FnOnce(&Entity<GuiShell>, &mut VisualTestContext, &Path),
) {
    let root = tempdir().unwrap();
    fs::write(root.path().join("workspace.mel"), "").unwrap();
    fs::create_dir_all(root.path().join("asset/example")).unwrap();
    fs::write(root.path().join("asset/example/file.tx"), "Example").unwrap();
    let row = example_path_row(
        &root.path().join("TestScene.ma"),
        &[
            Path::new("asset/example/file.tx"),
            Path::new("Sample.tx"),
            Path::new("//"),
        ],
    );
    let unc = hold_path_task(PathTaskKind::ResolveUnc);
    let edit = hold_path_task(PathTaskKind::EditCheck);
    let (shell, visual) = open_test_shell(cx);
    shell.update_in(visual, |shell, window, cx| {
        shell.replace_rows(vec![row]);
        shell.state.active_tab = ResultTab::Paths;
        shell.refresh_path_table(cx);
        shell.schedule_selected_path_resolution_refresh(window, cx);
    });
    visual.run_until_parked();
    visual.executor().advance_clock(Duration::from_millis(50));
    visual.run_until_parked();
    action(&shell, visual, root.path());
    shell.read_with(visual, |shell, _| {
        assert!(matches!(
            shell.rows[0].path_entry_state(2),
            PathEntryState::Pending
        ));
    });
    exercise_input_and_draw(&shell, visual);
    edit();
    unc();
    visual.run_until_parked();
}

#[gpui::test]
fn path_menu_draws_with_unresolved_selection(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, _| {
        let table = shell.update_in(visual, |shell, _, cx| {
            shell.selected_path_rows = (0..3).map(|index| vec![(1, index)]).collect();
            let targets = shell.context_path_targets(&vec![(1, 0)]);
            assert_eq!(targets.len(), 3);
            let state = path_context_menu_state(&shell.rows, &targets);
            assert!(state.can_convert_to_absolute && state.can_search_missing_files);
            shell.refresh_path_table(cx);
            shell.path_table.clone()
        });
        let menu = visual.update(|window, app| {
            PopupMenu::build(window, app, |menu, window, cx| {
                table.update(cx, |table, cx| {
                    table.delegate_mut().context_menu(0, menu, window, cx)
                })
            })
        });
        visual.draw(
            point(px(0.), px(0.)),
            size(AvailableSpace::MinContent, AvailableSpace::MinContent),
            |_, _| menu.into_any_element(),
        );
    });
}

#[gpui::test]
fn collect_folder_picker_opens_while_paths_are_pending(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, _| {
        let probe = hold_path_task(PathTaskKind::DialogProbe);
        shell.update_in(visual, |shell, window, cx| {
            shell.open_path_collect_dialog(
                vec![(1, 0)],
                PathCollectRewriteMode::PlainRelative,
                window,
                cx,
            );
            shell.select_path_collect_folder(window, cx);
        });
        visual.run_until_parked();
        assert!(!visual.did_prompt_for_paths());
        exercise_input_and_draw(shell, visual);
        visual.executor().advance_clock(Duration::from_millis(201));
        visual.run_until_parked();
        visual.simulate_path_prompt_selection(|options| {
            assert!(options.directories && options.initial_directory.is_none());
            None
        });
        probe();
    });
}

fn assert_edit_pending(shell: &Entity<GuiShell>, visual: &mut VisualTestContext, index: usize) {
    visual.run_until_parked();
    shell.read_with(visual, |shell, _| {
        let row = &shell.rows[0];
        assert!(row.staged.overrides().contains_key(&index));
        assert!(row.staged.artifact().is_none());
    });
}

#[gpui::test]
fn conversion_returns_with_local_edit_pending(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, _| {
        shell.update_in(visual, |shell, window, cx| {
            shell.convert_path_targets_to_absolute(vec![(1, 0), (1, 2)], window, cx);
            assert!(!shell.rows[0].staged.overrides().contains_key(&2));
        });
        assert_edit_pending(shell, visual, 0);
    });
}

#[gpui::test]
fn inline_edit_returns_with_local_edit_pending(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, _| {
        shell.update_in(visual, |shell, window, cx| {
            shell.begin_path_edit(vec![(1, 0)], window, cx);
            shell
                .path_edit_input
                .update(cx, |input, cx| input.set_value("Example.tx", window, cx));
            shell.apply_path_edit(window, cx);
        });
        assert_edit_pending(shell, visual, 0);
    });
}

#[gpui::test]
fn replace_dialog_returns_with_local_edit_pending(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, _| {
        shell.update_in(visual, |shell, window, cx| {
            prepare_mutation_replace_dialog(shell, window, cx);
            shell.apply_replace_dialog(window, cx);
            assert!(shell.replace_dialog.is_none());
        });
        assert_edit_pending(shell, visual, 0);
    });
}

#[gpui::test]
fn collect_apply_returns_before_copy(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, root| {
        let collect = hold_path_task(PathTaskKind::Collect);
        shell.update_in(visual, |shell, window, cx| {
            shell.open_path_collect_dialog(
                vec![(1, 0)],
                PathCollectRewriteMode::PlainRelative,
                window,
                cx,
            );
            shell.apply_path_collect_dialog(window, cx);
            assert!(shell.path_collect_dialog.is_none());
        });
        visual.run_until_parked();
        let destination = root.join("sourceimages/file.tx");
        assert!(!destination.exists());
        exercise_input_and_draw(shell, visual);
        collect();
        assert_edit_pending(shell, visual, 0);
        assert!(destination.is_file());
    });
}

fn choose_while_pending(
    shell: &Entity<GuiShell>,
    visual: &mut VisualTestContext,
    chosen: PathBuf,
    kind: PathTaskKind,
    open: impl FnOnce(&mut GuiShell, &mut gpui::Window, &mut gpui::Context<GuiShell>),
) {
    let probe = hold_path_task(PathTaskKind::DialogProbe);
    let apply = hold_path_task(kind);
    shell.update_in(visual, open);
    visual.run_until_parked();
    assert!(!visual.did_prompt_for_paths());
    visual.executor().advance_clock(Duration::from_millis(201));
    visual.run_until_parked();
    visual.simulate_path_prompt_selection(|options| {
        assert!(options.initial_directory.is_none());
        Some(vec![chosen])
    });
    visual.run_until_parked();
    shell.read_with(visual, |shell, _| {
        assert!(shell.rows[0].staged.overrides().is_empty())
    });
    exercise_input_and_draw(shell, visual);
    probe();
    apply();
    assert_edit_pending(shell, visual, 1);
}

#[gpui::test]
fn picked_file_apply_returns_before_preparing_value(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, root| {
        choose_while_pending(
            shell,
            visual,
            root.join("asset/example/file.tx"),
            PathTaskKind::PickFile,
            |shell, window, cx| {
                shell.begin_path_edit(vec![(1, 1)], window, cx);
                shell.select_path_edit_file(window, cx);
            },
        );
    });
}

#[gpui::test]
fn search_apply_returns_before_walking_folder(cx: &mut TestAppContext) {
    with_pending_paths(cx, |shell, visual, root| {
        let folder = root.join("asset/example");
        fs::write(folder.join("Sample.tx"), "Sample").unwrap();
        choose_while_pending(
            shell,
            visual,
            folder,
            PathTaskKind::SearchWalk,
            |shell, window, cx| {
                shell.search_missing_path_files(vec![(1, 1)], window, cx);
            },
        );
    });
}

const MIXED_FORBIDDEN: &[&str] = &[
    "path_relative_to_root",
    "find_scene_workspace_root",
    "SceneResourceResolver",
    "resolve_scene_path_value",
];
const SCENE_FORBIDDEN: &[&str] = &[
    "GuiFileState::read",
    "fs::read(",
    "fs::metadata(",
    ".is_dir(",
    ".is_file(",
    ".exists(",
    "read_dir(",
    "canonicalize(",
    "symlink_metadata(",
    "collect_raw_chunks",
];
const UI_FORBIDDEN: &[&str] = &[
    ".is_file(",
    ".is_dir(",
    ".exists(",
    "canonicalize",
    "metadata(",
    "symlink_metadata",
    "read_link",
    "read_dir",
    "fs::",
    "File::open",
    "OpenOptions",
];

// Return the number of bytes occupied by a comment or literal, so its delimiters
// cannot terminate an item. A lifetime starts with an apostrophe but has no closing quote.
fn opaque_len(text: &str) -> Option<usize> {
    if text.starts_with("//") {
        return Some(text.find('\n').unwrap_or(text.len()));
    }
    if let Some(comment) = text.strip_prefix("/*") {
        let mut depth = 1;
        let mut offset = 2;
        let mut rest = comment;
        loop {
            let i = rest.find(['/', '*']).expect("unterminated block comment");
            offset += i;
            rest = &rest[i..];
            let len = if rest.starts_with("/*") {
                depth += 1;
                2
            } else if rest.starts_with("*/") {
                depth -= 1;
                if depth == 0 {
                    return Some(offset + 2);
                }
                2
            } else {
                1
            };
            offset += len;
            rest = &rest[len..];
        }
    }
    if let Some(rest) = text.strip_prefix('r') {
        let hashes = rest.len() - rest.trim_start_matches('#').len();
        if let Some(body) = rest[hashes..].strip_prefix('"') {
            let end = format!("\"{}", &rest[..hashes]);
            return Some(
                2 + hashes + body.find(&end).expect("unterminated raw string") + end.len(),
            );
        }
    }
    if let Some(character) = text.strip_prefix('\'') {
        let mut chars = character.chars();
        let first = chars.next()?;
        if first != '\\' && chars.next() != Some('\'') {
            return None;
        }
    } else if !text.starts_with('"') {
        return None;
    }
    let quote = text.as_bytes()[0];
    let mut escaped = false;
    for (index, &byte) in text.as_bytes()[1..].iter().enumerate() {
        if !escaped && byte == quote {
            return Some(index + 2);
        }
        escaped = !escaped && byte == b'\\';
    }
    panic!("unterminated quoted literal")
}

fn cfg_item_len(text: &str) -> usize {
    let mut depth = 0usize;
    let mut cursor = 0;
    let mut is_use = false;
    while cursor < text.len() {
        let rest = &text[cursor..];
        if let Some(len) = opaque_len(rest) {
            cursor += len;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        if ch.is_alphanumeric() || ch == '_' {
            let len = rest
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            is_use |= depth == 0 && &rest[..len] == "use";
            cursor += len;
            continue;
        }
        cursor += ch.len_utf8();
        match ch {
            '{' | '[' | '(' => depth += 1,
            '}' | ']' | ')' => {
                depth -= 1;
                if ch == '}' && depth == 0 && !is_use {
                    return cursor;
                }
            }
            ';' | ',' if depth == 0 => return cursor,
            _ => {}
        }
    }
    panic!("unterminated cfg(test) item")
}

fn production_source(source: &str) -> String {
    const CFG: &str = "#[cfg(test)]";
    let mut bytes = source.as_bytes().to_vec();
    let mut cursor = 0;
    while cursor < source.len() {
        let rest = &source[cursor..];
        if let Some(item) = rest.strip_prefix(CFG) {
            let end = cursor + CFG.len() + cfg_item_len(item);
            for byte in &mut bytes[cursor..end] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
            cursor = end;
        } else {
            cursor += opaque_len(rest).unwrap_or_else(|| rest.chars().next().unwrap().len_utf8());
        }
    }
    String::from_utf8(bytes).unwrap()
}

fn path_io_violations(source: &str, mixed: bool, scene: bool) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (index, line) in production_source(source).lines().enumerate() {
        if scene
            && !["// scene-io: background", "// scene-io: app-files"]
                .iter()
                .any(|marker| line.trim_end().ends_with(marker))
        {
            for &term in SCENE_FORBIDDEN {
                if line.contains(term) {
                    hits.push((index + 1, term));
                }
            }
        }
        if mixed && line.trim_end().ends_with("// path-io: scene-location") {
            continue;
        }
        for &term in MIXED_FORBIDDEN
            .iter()
            .chain(if mixed { &[][..] } else { UI_FORBIDDEN })
        {
            if line.contains(term) {
                hits.push((index + 1, term));
            }
        }
    }
    hits
}

#[test]
fn ui_sources_keep_filesystem_work_outside_path_handlers() {
    assert_eq!(
        path_io_violations(
            "#[cfg(test)]\npub use example::{Sample, Test};\nfn example() { fs::metadata(path); }",
            false,
            false
        ),
        [(3, "metadata("), (3, "fs::")]
    );
    assert!(path_io_violations(
        "#[cfg(test)]\nmod example { fn sample() { let _ = r#\"}\"#; /* } */ let _ = '}'; fs::read_dir(path); } }",
        false, false
    ).is_empty());
    macro_rules! sources {
        ($($file:literal),+) => { [$(($file, include_str!($file))),+] };
    }
    let pure = sources!(
        "path/helpers.rs",
        "path/mod.rs",
        "path/search.rs",
        "path/collect.rs",
        "path/collect_dialog.rs",
        "tables/context_menu.rs",
        "tables/path.rs",
        "results.rs"
    );
    let mixed = sources!(
        "helpers.rs",
        "mod.rs",
        "jobs.rs",
        "auto_analyze.rs",
        "shell.rs",
        "workspace.rs"
    );
    let mut hits = Vec::new();
    for (files, mixed) in [(pure.as_slice(), false), (mixed.as_slice(), true)] {
        for &(file, source) in files {
            for (line, term) in
                path_io_violations(source, mixed, mixed && file != "auto_analyze.rs")
            {
                hits.push(format!("{file}:{line} {term}"));
            }
        }
    }
    assert!(hits.is_empty(), "{}", hits.join("\n"));
}

#[test]
fn scene_io_markers_only_exempt_scene_io_terms() {
    for (source, expected) in [
        (
            "fn refresh_audit_table() { path.exists(); }",
            Some(".exists("),
        ),
        ("collect_raw_chunks(&row.path)", Some("collect_raw_chunks")),
        ("path.exists() // scene-io: background", None),
        ("path.exists() // scene-io: app-files", None),
        (
            "SceneResourceResolver::new() // scene-io: app-files",
            Some("SceneResourceResolver"),
        ),
    ] {
        assert_eq!(
            path_io_violations(source, true, true),
            expected
                .into_iter()
                .map(|term| (1, term))
                .collect::<Vec<_>>()
        );
    }
}
