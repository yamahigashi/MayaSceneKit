<div align="center">

# maya-scene-kit

Quarantine, inspect, and batch-repath Maya `.mb` and `.ma` scenes without launching Maya.

English | [日本語](./README.jp.md)

[![Releases](https://img.shields.io/github/v/release/yamahigashi/MayaSceneKit?label=Download&logo=github)](https://github.com/yamahigashi/MayaSceneKit/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64-blue)](https://github.com/yamahigashi/MayaSceneKit/releases)
[![Python](https://img.shields.io/badge/python-3.7%2B%20abi3-3776AB?logo=python&logoColor=white)](./docs/python_usage.md)
[![License](https://img.shields.io/github/license/yamahigashi/MayaSceneKit)](./LICENSE)

</div>

`maya-scene-kit` is a standalone, Rust-powered toolkit for auditing, inspecting, converting, and rewriting `.mb` and `.ma` Maya scene files. It has zero dependency on a Maya installation, `mayapy` runtime, or Maya license.

Whether you are quarantining untrusted vendor deliveries before opening them in Maya, or fixing broken reference and texture paths across hundreds of binary `.mb` files, `maya-scene-kit` handles it safely in seconds through a desktop GUI, a CLI, or a Python package.

![MayaSceneKit GUI](docs/assets/Screenshot_71.png)

---

## Why MayaSceneKit?

In most CG production pipelines, checking scene dependencies or stripping unwanted `scriptNode` payloads requires spinning up `mayapy`. That burns floating licenses, adds heavy startup latency, and risks executing code the instant an untrusted file loads. `maya-scene-kit` eliminates all three bottlenecks:

- Zero Maya runtime and zero license cost: Runs on artist workstations without Maya, ingest servers, and headless CI runners without Maya startup overhead, using built-in Maya node schemas.
- Zero-execution scene quarantine: Opening an unknown scene in Maya can trigger embedded scripts immediately. `maya-scene-kit` statically analyzes `.ma` files, `.mb` files, and their referenced scenes so you can strip unwanted script nodes before Maya ever touches the file.
- Direct `.mb` and `.ma` repathing at scale: Inspects and rewrites reference and texture paths directly on binary `.mb` and ASCII `.ma` files without reserializing unrelated scene data.
- One core with three entry points: Use the GUI for interactive triage, the CLI for directory-wide automation, and Python for pre-open pipeline gates.

---

## Core Workflows

### 1. Pre-Open Security Quarantine: `audit` and `clean`

Triage outsourced assets and external deliveries safely outside Maya:

- Static scene auditing: Audits execution-capable scene content against built-in security policies and custom `--rule` markers without running any code. Built-in profiles cover `script`, `expression`, and `renderGlobals` nodes, and `audit` traverses referenced scenes recursively by default.
- Hash-based allowlisting: Ships with a default `allowlist.json` for known benign Autodesk nodes such as LookdevX UI configuration. Studios and GUI users can allow verified script hashes while keeping real findings active.
- Script removal and staged cleanup: Strip script nodes via the CLI or Python, or review full script bodies in the GUI and stage cleanups across an entire folder with live re-audit before saving.

### 2. Bulk Path Triage, Repathing, and Asset Collection: `paths` and `replace`

Fix broken references, drive-letter changes, and studio transfer paths across `.mb` and `.ma` scenes:

- Fast path extraction: Extracts scene reference paths and `fileTextureName` asset paths, including `file`, `psdFileTex`, and `movie` nodes, across single files or directories in text or JSON format.
- Interactive and batch rewriting: Apply literal path prefix rules across directories in the CLI. In the GUI, you can also run literal or regular-expression replacements with live Before/After previews, search for missing files, convert between relative and absolute paths, collect external files into a folder, and delete path-owner nodes.
- Binary inspection and conversion: Convert `.mb` scenes to `.ma` with `to-ascii` and emit structured decode diagnostics, or inspect low-level `.mb` IFF chunk hierarchies with `inspect`.

---

## Choose Your Entry Point

| Interface | Command or Module | Best For | Folder Batching | Highlights |
| :--- | :--- | :--- | :--- | :--- |
| GUI | `maya-scene-kit-gui` | Artists, TAs, Lead TDs | Built-in workspace scanner with persistent cache | Staged edits with Undo/Redo, live Before/After previews, allowlist manager, missing-file search and asset collection, save backups, EN / JA / ZH UI |
| CLI | `maya-scene-kit` | Pipeline TDs, CI/CD, Ingest scripts | Native directory support on `audit`, `paths`, `replace`, and `dump` | JSON reports, deterministic CI exit codes, `--node-info` overlays, `--allowlist` support |
| Python | `maya_scene_kit` | Tool developers, DCC hooks | Scriptable API with `recursive=True` on `audit` | Single `abi3` wheel for Python 3.7 and later across standalone Python and `mayapy`, zero-install ZIP extraction onto `PYTHONPATH`, ready for Maya `kBeforeOpenCheck` hooks |

---

## Quick Start

Prebuilt standalone archives and Python wheels are available for Windows x86_64 and Linux x86_64. Each standalone archive bundles the GUI, the CLI, and the default `allowlist.json`.

1. Open [GitHub Releases](https://github.com/yamahigashi/MayaSceneKit/releases).
2. Download the archive for your platform: `maya-scene-kit-vX.Y.Z-windows.zip` for Windows, or `maya-scene-kit-vX.Y.Z-linux.tar.gz` for Linux.
3. Extract it anywhere and run. No installer or Maya environment is required.

### GUI: Interactive Triage and Staged Edits

```powershell
maya-scene-kit-gui.exe
```

Typical GUI workflow:

1. Open a project or delivery folder and enable `Auto` to scan `.mb` and `.ma` scenes. When caching is enabled, results are cached for fast reloads.
2. In the `Audit` tab, inspect flagged scripts, allow known-safe studio scripts if needed, or stage cleanups.
3. In the `Paths` tab, filter reference and texture paths, locate missing files, collect external files, or preview and stage literal or regular-expression path replacements.
4. Review dirty scenes in the workspace list and save selected or all modified files. Automatic backups can be created when overwriting existing files.

**Path variables.** Paths written as `$ASSET_ROOT/...`, `${ASSET_ROOT}/...` or
`%ASSET_ROOT%/...` are resolved once you register the variable with the "Path variables" item in
Settings. Rows whose variables are not registered show a `?` mark that
names them; right-click such a row to register them. Bulk path conversion
leaves these rows unchanged and reports how many it skipped.

### CLI: Batch Automation and CI Gates

| Command | Input | Description |
| :--- | :--- | :--- |
| `audit` | File or Directory | Audit execution surfaces against built-in policy, `--rule` markers, and `--allowlist` |
| `paths` | File or Directory | Extract `fileTextureName` and reference paths; supports `--kind all\|file\|reference` and `--json` |
| `replace` | File or Directory | Replace file and reference paths in forensic mode; requires `--out` for a file or `--out-dir` for a directory |
| `dump` | File or Directory | Dump `requires` headers and embedded script node bodies |
| `clean` | Single File | Remove script nodes and write a cleaned scene in forensic mode |
| `to-ascii` | Single File | Convert a Maya Binary `.mb` scene to Maya ASCII `.ma` |
| `inspect` | Single File | Inspect Maya Binary `.mb` IFF chunk structure |

Representative commands:

```bash
# Audit an incoming delivery folder. Exit codes: 0 = allow, 10 = deny, 20 = review
maya-scene-kit audit ./incoming_deliveries --allowlist ./allowlist.json

# Extract reference paths across a directory as JSON
maya-scene-kit paths ./scenes --kind reference --json

# Dump requires and script nodes from a scene for manual review
maya-scene-kit dump input.mb --out /tmp/scene_dump.txt

# Batch-rewrite path prefixes across an entire directory
maya-scene-kit replace ./scenes --rule "V:/dcc=X:/dcc" --out-dir ./scenes_repathed

# Strip script nodes from a single scene
maya-scene-kit clean input.mb output_clean.mb

# Convert .mb to .ma and record decode diagnostics
maya-scene-kit to-ascii input.mb output.ma --issues-json /tmp/issues.json

# Inspect binary chunk structure
maya-scene-kit inspect input.mb --max-depth 2
```

> Tip: Always start with `audit` or `dump` on untrusted files. When rewrite outcomes are hard to predict blindly, use the GUI or the Python `preview_replace` and `preview_clean` functions to inspect changes before saving.

### Python: Pipeline and Pre-Open Hook Integration

Install the prebuilt wheel from [GitHub Releases](https://github.com/yamahigashi/MayaSceneKit/releases). You can also extract the `.whl` directly onto `PYTHONPATH` without running `pip`; see [docs/python_usage.md](docs/python_usage.md) for instructions.

```powershell
uv pip install --system .\maya_scene_kit-*.whl
python -c "import maya_scene_kit; print('maya_scene_kit ok')"
```

Gate a scene before opening or importing it in your pipeline:

```python
from maya_scene_kit import audit

report = audit("scene.mb", max_preview=120, allowlist_paths=["allowlist.json"])

if report["blocked_on_uncertainty"]:
    raise RuntimeError("scene requires manual review before open")

if report["disposition"] not in {"allow", "allow_with_notice"}:
    raise RuntimeError(f"audit blocked scene: {report['disposition']}")

# Safe to proceed with opening, referencing, or publishing the scene.
```

Other exported functions include `collect_paths`, `preview_replace`, `replace`, `preview_clean`, `clean`, `dump_requires`, `dump_scripts`, `inspect_mb`, and `to_ascii`. Full API details and a ready-to-adapt Maya `MSceneMessage` pre-open callback example are in [docs/python_usage.md](docs/python_usage.md).

---

## Safety Model and Current Limitations

`maya-scene-kit` is intentionally conservative when auditing and modifying scenes. Review these boundaries before deploying automated workflows:

### Safety by Design

- Conservative audit gate: Incomplete coverage, unknown semantics, parse-budget limits, or degraded validation conservatively move a scene to `review` or `deny` rather than silently passing it.
- No scene-driven environment mutation: By design, scene scripts that call `loadPlugin` or `source` are denied, even for stock Maya plugins. Environment setup belongs to the pipeline, such as `Maya.env`, `userSetup`, module files, and launchers, rather than scene files. See [Loading plugins or sourcing scripts from a scene is denied](docs/advanced_usage.md#loading-plugins-or-sourcing-scripts-from-a-scene-is-denied).

### Current Scope Limitations

- Forensic rewrite mode only: `clean` and `replace` currently run only in `forensic` mode in both the CLI and the GUI. While they edit targeted byte spans or records conservatively and refuse incomplete `.mb` trees, they are intended for investigation and practical remediation and do not guarantee a Maya-validated scene rewrite.
- Profile-driven node audit coverage: Node auditing inspects execution-capable node types that have a profile. The built-in bundle covers `script`, `expression`, and `renderGlobals`. Code stored on unprofiled third-party renderer or custom plugin nodes is not audited unless you supply a profile via `--node-info`. See [Audit Model](docs/advanced_usage.md#audit-model).
- Path extraction scope: `paths` and `replace` target scene reference paths and `fileTextureName` attributes, such as `file`, `psdFileTex`, and `movie` nodes. Other external path attributes, such as Alembic, GPU cache, or geometry cache nodes, are not extracted or rewritten.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [README.jp.md](README.jp.md) | 日本語ドキュメント |
| [docs/python_usage.md](docs/python_usage.md) | Wheel installation, zero-install `PYTHONPATH` setup, Python API, and Maya `MSceneMessage` pre-open callback example |
| [docs/advanced_usage.md](docs/advanced_usage.md) | Full CLI flags, symlink traversal rules, execution modes, Audit Model, exit codes, and `allowlist.json` reference |
| [docs/node_info_authoring.md](docs/node_info_authoring.md) | Generating and curating studio-specific `--node-info` YAML overlays for custom and plugin nodes |
| [docs/development.md](docs/development.md) | Layered Rust workspace guide, test commands, wheel builds, and release process |
| [CHANGELOG.md](CHANGELOG.md) | Release history and migration notes |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Open-source license attributions |
