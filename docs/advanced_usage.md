# Advanced Usage

This document collects reference-heavy material that does not need to live in the
top-level README.

## CLI Command Summary

```bash
maya-scene-kit <command> [options]
```

Current CLI commands:

| Command | Input | Purpose | Key Output Options |
| --- | --- | --- | --- |
| `inspect` | Single File | Inspect Maya Binary chunk structure | `--max-depth`, `--preview-bytes`, `--at` |
| `dump` | File or Directory | Dump `requires` plus script nodes | `--out`, `--out-dir` |
| `paths` | File or Directory | Extract reference and `fileTextureName` paths such as `file`, `psdFileTex`, and `movie` | `--kind`, `--json`, `--out`, `--out-dir` |
| `audit` | File or Directory | Audit execution-capable surfaces | `--json`, `--summary-only`, `--rule`, `--allowlist`, `--max-preview` |
| `to-ascii` | Single File | Convert Maya Binary scenes to Maya ASCII | `--mode`, `--issues-json`, `--write-unknown-blobs`, `--embed-metadata` |
| `clean` | Single File | Remove script nodes and save in forensic mode | — |
| `replace` | File or Directory | Replace file and reference paths in forensic mode | `--rule`, `--out`, `--out-dir` |

Common options:

- `--node-info <path>` can be repeated on `dump`, `paths`, `audit`,
  `to-ascii`, `clean`, and `replace` to load additional node semantics files
- `--max-bytes <bytes>` caps scene parsing for defensive batch runs
- `dump`, `paths`, and `replace` use `--out` for single-file output and
  `--out-dir` for directory output

Command-specific options worth knowing:

- `audit --json` emits the full machine-readable report; `audit --summary-only`
  prints a one-line summary per file; `audit --rule <marker>` (repeatable) adds
  literal markers; `audit --allowlist <file>` (repeatable) marks findings listed
  in an allowlist file as allowed; `audit --max-preview <chars>` caps evidence
  preview length
- `paths --json` and `paths --kind <file|reference|all>` control path output
- `inspect --max-depth`, `--preview-bytes`, and `--at <offset>` scope the chunk dump
- `to-ascii --issues-json`, `--write-unknown-blobs`, `--embed-metadata`, and
  `--mode <strict|best-effort|forensic>` control conversion reporting

Run `maya-scene-kit <command> --help` for the authoritative flag list.

Directory walks follow file links when either the link name or the resolved target
name has a .ma or .mb extension. Canonical paths are processed once, using the first
path in sorted order; audit lists the other paths as aliases in text and JSON, and
dump, paths, and replace print alias notes to stderr. Followed links outside the
input tree are marked with outside_input_tree in audit text and JSON and a stderr
note for the other commands. Directory links discovered during the walk (including
Windows junctions and directory reparse points) are skipped without traversal.
A directory link supplied explicitly as the input is followed. Broken links are
reported only when their link names have a scene extension. Audit reports skipped
links as traversal issues and raises otherwise successful runs to review (exit 20);
denials retain precedence, and a run where every scene fails to load exits 20.
Dump, paths, and replace print one warning per skipped link and exit 2 if no scenes
remain, including inputs containing only directory links. Replace with --out-dir
writes regular files at the selected relative paths; it does not recreate links.

## Execution Modes

Commands that mutate or gate scenes run in one of three modes:

- `strict`: succeeds only when the relevant surface is validated authoritatively
- `best-effort`: allows partial structured recovery, but does not claim full validation
- `forensic`: allows heuristic or transport-level handling and reports that the result is not validated

Public reports expose `validation_state` as one of:

- `validated`
- `partial`
- `unsupported`
- `invalid`
- `copied_unvalidated`

## Audit Model

`audit` does not run scene code. It collects execution surfaces from `.ma` and
`.mb` scenes through the observe layer, classifies what each surface would do,
and returns a single gate decision plus the evidence behind it. Reference graph
traversal is included, and traversal failures are reported separately.

### Disposition

The top-level `disposition` is the gate decision. From least to most severe:

| `disposition` | Meaning |
| --- | --- |
| `allow` | No execution surface was found. |
| `allow_with_notice` | Execution surfaces exist but classify as benign, for example pure computation or diagnostic output. |
| `review` | A human is needed: uncertain semantics, incomplete coverage, degraded validation, or a review-only signal. |
| `deny_uncertain` | Uncertainty under the hardened profile (see below). Not produced by the default profile. |
| `deny_malicious` | A finding proved a dynamic-evaluation, hook-registration, or script-bearing-write sink. |

For a pre-open gate, treat only `allow` and `allow_with_notice` as passing.

### What forces review or deny

`blocked_on_uncertainty` becomes true — moving the scene to `review`, or to
`deny_uncertain` under the hardened profile — when any of the following hold:

- `coverage_state` is not `complete` (it is `incomplete` or `unsupported`)
- coverage issues were recorded
- a surface produced unknown semantics
- `validation_state` is `invalid`, `unsupported`, or `copied_unvalidated`
- an analysis budget was exceeded

### Loading plugins or sourcing scripts from a scene is denied

A scene-embedded script that calls MEL `loadPlugin` or `source`, or Python
`maya.cmds.loadPlugin`, is reported as `deny_malicious`, even when the plugin or
script is a stock Maya one. This is deliberate. A scene file is data; it should not decide
which code runs in the session that opens it. Loading tools and plugins belongs
to the pipeline: `Maya.env`, `userSetup`, module files, or a launcher that
prepares the environment before the scene is opened. Embedding that setup in a
scene skips those mechanisms and gives every copy of the file the power to run
code, so the audit treats it the same way as other dynamic code loading. If a
scene needs a plugin, declare it with `requires` and let the pipeline provide
it.

### Audit profiles

Two profiles exist:

- `strict_default`: uncertainty maps to `review`. **This is the only profile used
  by the CLI and the Python binding.**
- `hardened_untrusted`: uncertainty maps to `deny_uncertain`. It is used by
  internal harnesses and is not currently selectable from the CLI or Python, so
  `deny_uncertain` (and CLI exit code `11`) does not occur with the shipped tools.

### Coverage depends on execution profiles

Surface extraction is driven by curated `node_info.execution` profiles. The
built-in bundle profiles only three node types: `script`, `expression`, and
`renderGlobals`. A node type that executes code but is not profiled — for example
a third-party renderer's settings node or a custom plugin node — is **not**
extracted as an execution surface, and on its own will not move the scene to
`review`. To audit those nodes, supply their execution profiles with
`--node-info`. See [node_info authoring](node_info_authoring.md).

## Current Scope

- IFF chunk parsing for `.mb` (`tag / offset / aux / size`)
- Script node detection, removal, and extraction for `.ma/.mb`
- Execution-surface audit and report generation for `.ma/.mb`
- Requires extraction for `.ma/.mb`
- File and reference path extraction for `.ma/.mb`
- File and reference path rewrite for `.ma/.mb`
- Best-effort `.mb` to `.ma` conversion with structured issue reporting

## Embedded Schema And `node_info` Overlays

CLI commands use the embedded schema bundle shipped with the binary.
The only external schema-like input accepted by the CLI is repeatable `--node-info`
files.

Node-info merge order for `.mb` reads and `to-ascii` is:

1. Embedded built-in `node_info`
2. `--node-info` files in argument order, with later files winning

Angular `setAttr` conversion (radian payload to degree output) uses node-local
rules from merged `node_info` data (`node_type + attrs.{token}.unit/kind`), plus
`addAttr`-defined custom `doubleAngle` and `floatAngle` attributes in the scene.

Execution-surface extraction also uses curated node-local `node_info` profiles.
The checked-in profile set is intentionally small:

- `script`: `script_node` profile with body attrs `a` and `b`, trigger attr `st`,
  and language attr `stp`
- `expression`: `attr_callbacks` profile for `expression` and
  `internalExpression`, using MEL and the `time_changed` trigger
- `renderGlobals`: `attr_callbacks` profile for MEL render callback attrs such as
  `preRenderMel`, `preMel`, and `postRenderMel`

Profile attr references may use either short names or aliases from `attrs`, but
they are normalized to the node-local short attr. Long report labels come from
`attrs.*.aliases`; profiles do not carry their own display labels.

For plugin or custom node entries, include the full node entry because later
`--node-info` files replace earlier node entries as a whole:

```yaml
version: 1
nodes:
  ExampleRenderNode:
    typeid: 0x45584D50
    execution:
      profiles:
        - kind: attr_callbacks
          default_language: mel
          default_trigger: render
          attrs: [preRenderMel]
    attrs:
      prm: { unit: none, kind: scalar, aliases: [preRenderMel] }
```

Generated execution candidates are review input only. Runtime audit only consumes
curated `node_info.execution` profiles that are checked into the schema bundle or
provided through explicit `--node-info` files.

Additional `node_info` files are primarily for studio or pipeline administrators
who maintain site-specific Maya/plugin semantics. For guidance, see
[Supplying and extrapolating studio-specific Maya node knowledge](node_info_authoring.md).

## `to-ascii --issues-json`

When `--issues-json` is specified, the JSON includes:

- `issues` with decoder attempts and trace info
- `unknown_inventory`
- `decode_quality_distribution`
- payload totals and ratios

If you also specify `--write-unknown-blobs`, large unknown chunk payloads are
materialized as binary files:

- Directory: `<issues_json_stem>.unknown_blobs/`
- File name: `<payload_digest_hex>.bin`
- JSON link field: `payload_blob_ref`

Blob export is used when unknown payload is not embedded inline
(`payload_inline_hex` absent, for example when payload is larger than 256 bytes).
For small payloads, inline hex is kept and no blob file is written.

## Dump Artifact Privacy Defaults

`dump` output no longer embeds the local source file path by default.
`to-ascii` output embeds `//Source:` only when `--embed-metadata` is specified.

## `audit` Hit Counting Semantics

`audit --rule` counts every literal-rule match, not just the first hit per node or file.

- Per-file `hits`: total matches in all script node bodies in that file
- Top-level `hit_count` in `--json`: total matches across all files

Exit codes for audit:

- 0: allow or allow-with-notice
- 10: malicious findings triggered deny (deny_malicious)
- 11: uncertainty triggered deny (deny_uncertain; only under the hardened
  profile, so the default CLI never emits it)
- 20: review, including scene read or decode failures
- 1: schema or node-info configuration error, audit-plan processing error,
  JSON rendering failure, or stdout write failure
- 2: CLI usage, allowlist, or input enumeration error

An unreadable scene now returns 20 instead of 1, whether you pass the file alone
or its directory. This also applies when every scene fails to load. JSON mode
includes the failure under graph.traversal_issues and retains the summary shape;
text mode uses the same classification. A denial takes precedence over a read
failure when auditing multiple scenes. Configuration errors, including invalid
node-info overlays or schema configuration, remain tool errors: exit 1 with the
config error on stderr. Non-scene output failures still return 1.

## Path Variables In Reference Paths

Maya scenes can write file and reference paths with environment variables, for
example `$ASSET_ROOT/chars/Example.ma`. MayaSceneKit expands only the variables
you register. It never reads its own process environment to resolve scene
paths, so an audit gives the same result on every machine that passes the same
values, and a scene cannot make the tool look up an arbitrary environment
variable.

Register variables for `audit` with `--path-var`, once per variable:

```bash
maya-scene-kit audit incoming/ --path-var ASSET_ROOT=//server/share/assets --path-var SHOT=sh010
```

To forward a value from your shell, pass it explicitly:
`--path-var ASSET_ROOT="$ASSET_ROOT"`.

### Notations

| Notation | Expanded on |
|---|---|
| `$NAME` | all platforms |
| `${NAME}` | all platforms |
| `%NAME%` | Windows only |
| `%{NAME}%` | Windows only |
| leading `~/` | Linux and macOS (`HOME`) |

- `$NAME` takes letters, digits, and `_`, and does not start with a digit.
  A registered name with other characters, such as `SAMPLE-ROOT` or
  `SampleFiles(x86)`, must be written as `${NAME}` or `%NAME%` in the scene.
- On Windows, names are compared without regard to case.
- An unclosed `%NAME` is treated as literal text.
- A registered value must not be empty and must not contain a variable itself.

### When a path cannot be expanded

A path that contains variables is left unexpanded when a variable is not
registered, when it uses `%NAME%` on Linux or macOS, or when a registered value
lists several locations (`;` on Windows, `:` elsewhere). If the path also does
not exist as literal text, the reference is reported as `unresolved_reference`
with `resolved_path` set to null, and the message names the variables.

Before this change such references were reported as `missing_reference`.
Scripts that count missing references should also count `unresolved_reference`.

### What a registered value can affect

- Registered values appear in audit output, in expanded `resolved_path`
  values. Do not register secrets.
- A variable can stand for the host or share of a UNC path. The expanded path
  is checked for existence, so the tool contacts that host.

### GUI

The GUI keeps its own variable list in the settings (the "Path variables" item in Settings, or the context menu of a path row whose variables are undefined).
An entry is either a fixed value or "from environment"; the environment is
read only for entries you saved as "from environment".

When the GUI reads its settings from the current folder instead of your user
settings folder, path variables are turned off and a banner says so. Entries
stay in the settings but none is applied.

## Audit Allowlists

An allowlist marks findings that a reviewer has already accepted for one exact
script body. Pass it with `audit --allowlist <file>` (repeatable; when two files
list the same entry, the earlier file wins) or `audit(..., allowlist_paths=[...])`.

```json
{
  "version": 1,
  "entries": [
    {
      "hash": "sha256:<64 lowercase hex>",
      "codes": ["mel_exec"],
      "label": "optional",
      "preview": "optional",
      "reason": "optional",
      "added_at": "optional",
      "added_by": "optional"
    }
  ]
}
```

- `hash` covers the script body text together with its language, surface kind,
  attribute, trigger, and source kind. Node names and file positions are not
  part of it, so the same body under another node still matches, while the same
  body under another trigger does not. Findings inside text derived from a body
  (for example `python("...")` inside MEL) use the hash of the outer body.
- `codes` lists finding ids to allow. User markers are listed as
  `custom_rule_match:<marker>`. There is no wildcard.
- Allowed findings stay in the report with `allowed_by` and no longer count as
  findings for the disposition. Units, dependency facts, review signals, and
  coverage are unchanged, so an allowed body can still produce `review`.
- These ids are never allowed, and any of them anywhere in a body blocks every
  allowance for that body: `unknown_execution_language`,
  `unknown_execution_trigger`, `python_parse_failure`,
  `python_unresolved_call_target`, `mel_parse_diagnostics`, `mel_callback_flag`.
- An unreadable or invalid file is an error (exit code `2`), not an empty list.
- With an allowlist, text output adds `allowed=<n>` to each file line,
  `allowed=<source>` to allowed findings, and `total_allowed=<n>`; JSON output
  adds `allowed_finding_count` and per-hit `allowed_by`. Without one, output is
  unchanged.
- An allowed body that evaluates data at run time (for example `eval` of an
  attribute value) trusts that data, because the hash covers only the body.

Release archives ship a default `allowlist.json` next to the executables
(source: `dist/allowlist.json`). It allows known Autodesk-generated script
nodes such as the LookdevX UI configuration node. Administrators can edit or
replace it; pass it to the CLI with `audit --allowlist <dir>/allowlist.json`.

In the GUI, two allowlist files are merged: `allowlist.json` next to the GUI
executable (distributed by an administrator) and `allowlist.json` next to the GUI
state file (the user's own list, for example `%APPDATA%\maya-scene-kit\` on
Windows). A file that cannot be read keeps showing an error line and counts as
empty. Use **Settings > Reload allowlists** after editing a file outside the GUI.
Allowed findings are hidden in the audit table until **Show allowed** is toggled,
are not counted as threats, and are skipped by bulk threat removal.
In **Settings > Manage allowlists…**, you can view both allowlist files and remove
user entries; app entries are read-only, and a code that is also listed in the app
file or in another user entry stays allowed.

To add an entry from the GUI, open a finding's audit detail, wait for the full
script text to load, and choose **Allow this threat…**. Pick the finding ids to
allow (the opened finding's id is always included), optionally give a reason,
and choose **Add**. The GUI re-audits the scene with the candidate entry first
and writes to the user file only if the finding would actually be allowed; it
never overwrites a user file it cannot parse. The button stays disabled, with the
reason shown, for findings that are already allowed, ids that can never be
allowed, files with unsaved edits or pending re-audit, and grouped rows.

## GUI Workspace Features

The desktop GUI (`maya-scene-kit-gui`) provides folder-scale triage and staged editing across four tabs: Overview, Audit, Paths, and Log.

- Workspace scanning and cache: Open a folder and enable Auto to scan `.ma` and `.mb` files. When Settings > Enable cache is enabled, analysis results are persisted across sessions for faster reloads. Configured folder basenames such as `backup` and `autosave` can be ignored during scans.
- Audit triage and allowlists: Review findings and full script bodies, delete individual or selected script nodes, or allow verified script hashes into the user allowlist.
- Path triage and asset operations: Filter reference and `fileTextureName` paths by existence status, search for missing files on disk, stage literal or regular-expression replacements with live Before/After previews, convert between relative and absolute paths, collect external files into a target folder, or delete path-owner nodes.
- Staged saves and backups: Review dirty rows, undo or redo staged edits, and save selected or all dirty files with optional automatic backups in the same directory or a backup folder.
- Localization: Switch the interface language between English, Japanese, and Chinese.

## Related Docs

- [README](../README.md)
- [Python usage](python_usage.md)
- [Development](development.md)
- [Supplying and extrapolating studio-specific Maya node knowledge](node_info_authoring.md)
