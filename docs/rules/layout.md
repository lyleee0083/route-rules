# Repository layout

Give each file a clear consumer and each fact one authoritative home. Preserve the project's existing layout. Create directories only when needed.

## File naming templates

Use the most specific template below for new and renamed paths. Apply the same case rules to every template, including generated files, archives, and release assets.

### Letter case

1. Use lowercase English words and digits separated by single underscores for custom directory names, file stems, and free-form fields. Split distinct words before lowercasing them, including words joined in the source spelling. Separate the resulting words with `_`, for example `project_crypto` or `crypto_dev`. Treat each acronym as one word, for example `tls`, and preserve fixed names only where required by the consumer. Lowercase every part of a compound extension and every custom suffix. Keep leading dots and extension separators.
2. Preserve the exact spelling only for fixed names required by tools, language rules, operating systems, published interfaces, or signed manifests. Upstream origin alone does not establish a fixed-name exception. Preserve case-sensitive identifiers only where their case carries meaning. The exception applies only to the required part. When appending a custom suffix to a fixed filename, keep the required filename intact and apply the custom naming rules to the suffix.
3. Existing mixed case or upstream spelling alone does not establish an exception. Apply this rule to all new and renamed paths, including imported source, snapshots, patches, archives, and firmware. Leave unrelated existing paths intact. For an intentional rename, record the source spelling in provenance metadata where needed, update all references to the repository path, and [verify the destination](git.md#new-and-renamed-files). Never distinguish two custom paths solely by case, even on a case-sensitive filesystem.

Use the exact root names `AGENTS.md`, `README.md` and `LICENSE` for these standard documents when present. Fixed filenames do not exempt their parent directories or custom suffixes. Apply the [destination check](git.md#new-and-renamed-files) by entry type. Check the complete set separately for collisions.

| Entry | Verification |
| --- | --- |
| Regular file | Check the name, disk spelling, type and applicable text or byte checks. For tracked changes, verify the staged and committed entries. |
| Directory, including an empty directory | Check the directory itself on disk and include it in path collision checks. Verify its tracked contents individually. An empty directory needs no Git file entry. |
| Symbolic link | Check the link name, intended target and every resolution step within the destination. Review link mode and target in the index and commit independently of the working tree. |

### Reading the templates

- Choose the optional `[segments]` first. Include or omit each segment with its separator. Remove the optional brackets, then substitute each remaining `<field>` once. Treat brackets in supplied values as literal characters. A final slash marks a directory and is omitted when reusing its path as a field.
- `<ext>` is the complete extension without its leading dot, including any compression suffix. Use extensionless names only when appropriate. `<filename>` is the exact final name of the primary file, including existing extensions and excluding directories. Record any different source filename in provenance metadata; it does not require the repository path to preserve the source spelling. `<required-name>` includes all required punctuation, case, and extensions.
- Directory fields and `<build-tree>` can contain multiple relative path components. Use `<relative-dir>` for the parent path relative to the input root. Omit it for a top-level file. Other fields represent a single component or part of one.
- Keep the canonical version, revision, locale, and target in the source record. Use lowercase in paths when the identifier permits it. Map unsupported characters consistently and retain the original mapping. Use valid calendar dates in `YYYY-MM-DD` format (the hyphens separate date fields only) and `YYYYMMDDtHHmmssz` for UTC timestamps. Only `t` and `z` are literal letters.
- Keep working revisions in version control. Do not append informal status, copy, or backup labels to tracked files.

### Check the resolved paths

1. Choose optional fields consistently within a set. Include each dimension that varies at the destination. Different field boundaries can yield identical names when values contain underscores. Retain the original fields in the manifest when needed for lookup.
2. Check every output and companion after flattening, shortening, or character substitution. Reject empty field values, absolute paths in relative fields, drive prefixes in any component, empty components, traversal, reserved names, unsupported characters, trailing spaces or dots, and paths too long for the target. Reject symbolic links and other redirecting entries in destination parents. Inspect the final entry without following it. Check hard links, reparse points, mount boundaries and filesystem aliases before replacing an existing file. Never overwrite through an alias.
3. Compare the full set of planned and existing paths after lowercasing custom fields. Check for case-insensitive collisions as well as conflicts under the destination's Unicode rules. Include parent directories. A file cannot also serve as a directory. Distinguish an intentional rename of one record from a collision between different records.
4. Resolve conflicts using the templates below. Recheck the [complete path set](#check-a-complete-path-set) before writing. If a required path still conflicts, keep the original in a separate compatible location and report the unresolved destination. Never silently overwrite a different input or output.

| Conflict | Template |
| --- | --- |
| Disambiguated file with a freely chosen name | `<stem>_<unique-id>[.<ext>]` |
| Isolated directory for a fixed name or conflicting tree | `<stem>_<unique-id>/` |

Keep the full stem, including version dots and any leading dot. Remove only the known extension before adding the identifier. For a directory, preserve the required relative tree inside it.

For conflicts, derive `<unique-id>` from each record's original identity before any lossy conversion. Include the source namespace, original path, and relevant build fields. Keep the mapping stable when the input order or other records change. If shortened identifiers collide, extend them and recheck. Resolve primary names before deriving companion names and updating references.

### General paths and repository metadata

| Role | Template |
| --- | --- |
| Repository root | `<repository>/` |
| Directory or subdirectory | `<purpose>[_<scope>]/` |
| General file, including extensionless files | `<subject>[_<qualifier>][.<ext>]` |
| Required entry point, tool configuration, manifest, lockfile, ignore file, attributes, or editor settings | `[<directory>/]<required-name>` |
| Custom hidden file | `.<subject>[_<qualifier>][.<ext>]` |
| Custom manifest or dependency record | `<component>_<record-type>.<ext>` |
| Symbolic link | `<role>[_<qualifier>][.<ext>]` |
| Generated companion file | `<filename>.<suffix>` |

### Documentation and project records

| Role | Template |
| --- | --- |
| Root README, project instructions, license, or other standard document | `<required-name>` |
| Documentation index | `<docs-dir>/<index-stem>.md` |
| Architecture, development plan, handoff, or other current record | `<docs-dir>/[<scope>_]<record-type>.md` |
| Guide, reference, specification, or policy | `<docs-dir>/<topic>[_<purpose>].md` |
| Ordered decision | `<decisions-dir>/<sequence>_<topic>.md` |
| Dated report, audit, or verification evidence | `<evidence-dir>/<date>_<subject>_<record-type>[_<job>][_<run-id>][_<attempt>].<ext>` |
| Diagram, screenshot, or other document asset | `<assets-dir>/<topic>_<view>[_<locale>].<ext>` |
| Issue, review, or contribution template | `<templates-dir>/<purpose>[_<variant>].<ext>` |

Keep a stable path for each current record. Use dates only for independently retained snapshots. Resolve required index and template names through the consuming tool.

### Source code and interfaces

| Role | Template |
| --- | --- |
| Source, header, or interface declaration | `<source-dir>/<subject>[_<role>].<ext>` |
| User interface component, style, or view | `<ui-dir>/<component>[_<role>].<ext>` |
| Translation resource | `<locales-dir>/<subject>_<locale>.<ext>` |
| Static asset or font | `<assets-dir>/<subject>[_<variant>][_<size>].<ext>` |
| API contract or data schema | `<schema-dir>/<subject>[_<version>]_<kind>.<ext>` |
| Database migration or rollback | `<migrations-dir>/<sequence>_<verb>_<object>[_<direction>].<ext>` |
| Script or project utility | `<scripts-dir>/<verb>_<object>[.<ext>]` |
| Standalone tool | `<tools-dir>/<tool>[_<role>][.<ext>]` |

### Configuration and local files

| Role | Template |
| --- | --- |
| Configuration, build profile, or deployment definition | `<config-dir>/<component>[_<target>][_<profile>].<ext>` |
| Reusable template or sanitized sample | `<filename>.<sample-kind>` |
| Local override or environment settings | `<local-dir>/<component>[_<environment>]_<scope>[.<ext>]` |
| Private material managed as a file | `<protected-dir>/<opaque-id>[.<ext>]` |
| Local notes, investigation, or chat export | `<local-dir>/<date>_<topic>_<record-type>[_<unique-id>].<ext>` |
| Temporary file or cache entry | `<work-dir>/<purpose>_<unique-id>[.<ext>]` |
| Backup retained outside version control | `<backup-dir>/<timestamp>[_<unique-id>]/[<relative-dir>/]<filename>` |

Use a fresh identifier for each temporary file and create it exclusively. A cache key should be stable for equivalent inputs and change when a relevant input changes. Keep credentials, personal information, and sensitive values out of paths. Follow the storage and access rules in [Security and privacy](security.md).

### Tests and verification

| Role | Template |
| --- | --- |
| Unit, integration, or end-to-end test | `<subject>[_<test-kind>]_test.<ext>` |
| Fixture, input, expected result, or snapshot | `<fixtures-dir>/<subject>_<case>_<role>.<ext>` |
| Test helper, mock, or stub | `<subject>_<role>.<ext>` |
| Benchmark | `<subject>[_<scenario>]_benchmark.<ext>` |
| Test, coverage, or analysis report | `<reports-dir>/<suite>_<report-type>[_<target>][_<profile>][_<job>][_<run-id>][_<attempt>].<ext>` |

Place tests beside their subjects or in the project's test directory. Match the discovery pattern of the test runner.

### External inputs and data

| Role | Template |
| --- | --- |
| Imported dependency, firmware, archive, or notice | `<upstream-dir>/<source>/<revision>/[<relative-dir>/]<subject>[_<qualifier>].<ext>` |
| Locally authored ordered patch | `<patches-dir>/<sequence>_<verb>_<object>.patch` |
| Source record, attribution, or license inventory | `<records-dir>/[<source>_]<record-type>.<ext>` |
| Raw snapshot or derived dataset | `<data-dir>/<dataset>_<stage>[_<revision>][_<partition>].<ext>` |
| Generated rules, mappings, or indexes | `<output-dir>/<subject>_<kind>[_<target>].<ext>` |

Use a stable, zero-padded sequence for sortable files. Default to four digits for patches. Preserve upstream numbering and tool-defined migration order as content metadata. Normalize free-form path components to repository naming rules.

### Automation and builds

| Role | Template |
| --- | --- |
| CI workflow | `<workflows-dir>/<verb>[_<object>][_<target>].<ext>` |
| Build recipe, toolchain definition, or packaging script | `<build-config-dir>/<component>[_<target>]_<role>.<ext>` |
| Isolated build tree | `<build-dir>/<target>/<profile>/[<run-id>/][<job>/][<attempt>/]` |
| Intermediate object, library, or generated code | `<build-tree>/[<relative-dir>/]<subject>[_<role>][.<ext>]` |
| Job log or diagnostic trace | `<logs-dir>/<job>[_<target>][_<profile>]_<run-id>[_<attempt>].<ext>` |
| CI artifact or development build | `<project>_<revision>[_<target>][_<profile>][_<job>][_<role>]_<run-id>[_<attempt>][.<ext>]` |

Use the workflow directory and extensions recognized by the CI service. Use a distinct `<run-id>` per run, `<job>` for parallel jobs, `<role>` for multiple outputs of one job, and `<attempt>` for retries. For local builds, use a local run identifier when retaining multiple runs. A CI artifact label and the files it contains can have different names. Track both.

### Releases and distribution

| Role | Template |
| --- | --- |
| Executable, package, archive, firmware, or image | `<project>_<version>[_<component>][_<target>][_<variant>][.<ext>]` |
| Release notes, manifest, dependency inventory, or provenance | `<project>_<version>[_<component>][_<target>][_<variant>]_<record-type>.<ext>` |
| Checksum for one file | `<filename>.<algorithm>` |
| Checksums for a collection | `<project>_<version>[_<component>][_<target>][_<variant>]_<algorithm>.<ext>` |
| Detached signature | `<filename>.<signature-ext>` |

Use the same filename spelling of the published version across all assets. Include the platform, architecture, or device in `<target>` as needed. Match the component, target, and variant on records for an individual build. Omit a field for a collection spanning all its values. Finalize names before producing manifests, hashes, and signatures.

## Check a complete path set

Run this read-only check once per destination. For index and commit mode, use the verified checkout root and Git with `--no-lazy-fetch`. For list mode, specify the inventory file independently of the shell working directory. It compares file and directory spellings across entries, including names with required uppercase letters. It normalizes Unicode before and after case folding. Use the [individual destination check](git.md#new-and-renamed-files) for spelling. The collision check also handles archives with externally fixed names. It cannot certify custom separators. Check actual path length limits, link targets and any additional filesystem restrictions separately.

The default `path_scope=worktree` protects Git metadata in all modes. Exclude the existing administrative directory from the inventory. Reject incoming paths containing a `.git` component at any depth or case, including after renaming or stripping prefixes. Also protect actual Git directories, linked worktree metadata and filesystem aliases by resolving the destination before writing. Before extraction, validate the transformed member names and entry types. Reject writes through links, unsafe link targets and unsupported special entries. Extract into a fresh, isolated directory with bounded resource use, then compare the result with the reviewed inventory. Only a list for a verified independent destination outside any checkout may use `path_scope=standalone`. Recheck with worktree protection before moving files into a repository.

The default `path_target=portable` checks relative paths, trailing dots and spaces, duplicates, and collisions. These are baseline checks. They do not establish compatibility with every filesystem. Set `path_target=windows` when Windows must read or extract the files, even when running the check on Linux. This also checks each component for Windows device names, control characters, and reserved punctuation.

- Set `path_set=index` to check the complete staged tree, including unchanged tracked files. An unresolved index stops the check. Include intent-to-add paths, other planned files and generated outputs in list mode when checking the working directory.
- Set `path_set=commit` and `revision` to the full commit ID to check the whole committed tree, including explicit empty directories. Check submodule contents separately at their pinned revisions.
- Set `path_set=list` and `path_list` to a BOM-free UTF-8 file containing NUL-terminated relative paths. Include existing entries and planned outputs as they will coexist. Count an existing file updated in place once. Keep duplicate claims from distinct inputs or archive members and exclude retired names. Use forward slashes. Mark explicit directories, including empty ones, with one final slash. Check the list again after any path transformation.

```sh
python3 -IB - "${path_set:?Choose index, commit, or list}" "${revision:-}" \
    "${path_list:-}" "${path_target:-portable}" "${path_scope:-worktree}" <<'PY'
from codecs import BOM_UTF8
from pathlib import Path
from subprocess import CalledProcessError, check_output
from unicodedata import normalize
import os
import re
import sys

mode, revision, manifest, target, scope = sys.argv[1:]
if scope != "worktree" and not (scope == "standalone" and mode == "list"):
    sys.exit("Use worktree scope for Git or standalone only for an independent list")
if target not in ("portable", "windows"):
    sys.exit("Choose portable or windows for path_target")
device = re.compile(r"(?:con|con(?:in|out)\$|prn|aux|nul|(?:com|lpt)[1-9¹²³])", re.I | re.ASCII)
os.environ["GIT_OPTIONAL_LOCKS"] = "0"
git = ["git", "--no-replace-objects", "--no-lazy-fetch"]
try:
    if mode in ("index", "commit"):
        if check_output(git + ["rev-parse", "--is-inside-work-tree", "--show-prefix"]) != b"true\n\n":
            sys.exit("Run this check at the working tree root")
    if mode == "index":
        if check_output(git + ["ls-files", "--unmerged", "-z"]):
            sys.exit("Resolve index conflicts before checking the staged snapshot")
        empty = check_output(git + ["hash-object", "-t", "tree", "--stdin"], input=b"").strip()
        data = check_output(git + ["diff", "--cached", "--name-only", "--no-renames", "-z",
                                   "--ignore-submodules=none", "--ita-invisible-in-index", empty, "--"])
    elif mode == "commit":
        if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", revision):
            sys.exit("Supply a full commit ID")
        oid = check_output(git + ["rev-parse", "--verify", revision + "^{commit}"]).strip()
        if oid.decode("ascii") != revision.lower():
            sys.exit("Verify the commit ID")
        data = check_output(git + ["ls-tree", "--full-tree", "-r", "-t", "-z", oid])
    elif mode == "list":
        data = Path(manifest).read_bytes()
        if not data:
            sys.exit("Verify the empty path list")
        if data.startswith(BOM_UTF8):
            sys.exit("Supply a BOM-free UTF-8 path list")
    else:
        sys.exit("Choose index, commit, or list")
    paths = data.decode("utf-8").split("\0")
except (OSError, CalledProcessError, UnicodeError) as error:
    sys.exit(f"Cannot read the complete path set: {error}")
if paths.pop():
    sys.exit("Missing final NUL delimiter")

seen = {}
listed = set()
for row in paths:
    path = row
    if mode == "commit":
        meta, sep, path = row.partition("\t")
        if not sep or len(meta.split()) != 3:
            sys.exit("Invalid Git tree entry")
        if meta.split()[1] == "tree":
            path += "/"
    directory = path.endswith("/")
    parts = (path[:-1] if directory else path).split("/")
    if "\\" in path or any(
            not part or re.match(r"^[A-Za-z]:", part) or part.endswith((".", " "))
            for part in parts):
        sys.exit(f"Invalid relative path: {path!r}")
    if scope == "worktree" and any(part.casefold() in (".git", "git~1") for part in parts):
        sys.exit(f"Protected Git metadata path: {path!r}")
    if target == "windows":
        for part in parts:
            if (re.search(r'[\x00-\x1f<>:"|?*]', part) or
                    device.fullmatch(part.partition(".")[0].rstrip(" "))):
                sys.exit(f"Invalid Windows path: {path!r}")
    if path in listed:
        sys.exit(f"Duplicate path collision: {path!r}")
    listed.add(path)
    for depth in range(1, len(parts) + 1):
        prefix = "/".join(parts[:depth])
        key = normalize("NFC", normalize("NFD", prefix).casefold())
        leaf = depth == len(parts) and not directory
        prior = seen.get(key)
        if prior and (leaf or prior[1] or prior[0] != prefix):
            sys.exit(f"Path collision: {prior[2]!r} and {path!r}")
        seen[key] = (prefix, leaf, path)
print(f"Checked {len(paths)} paths")
PY
```

## File placement

- **Git** tracks maintained sources, useful examples, and [reviewed external inputs](sources.md). Use Git history for earlier versions.
- **Local storage** holds personal settings, credentials, notes, chat logs, scratch clones, and raw investigations. Record verified findings in project documents.
- **Build directories** hold caches, logs, and generated files. Prefer separate output trees. Test narrow ignore patterns against both outputs and required inputs.
- **GitHub** stores individual builds in Actions artifacts and published versions in Releases.

## Cleanup

1. Compare responsibilities across documentation, code, configuration, tests, scripts, workflows and artifacts. Trace inputs, decisions, consumers and outputs. Look for equivalent behavior even when names and wording differ.
2. Choose one maintained source for each responsibility. Link to the full explanation, call the shared implementation or derive the output. Keep procedures separate from current project state. Avoid repeated work on the same inputs.
3. Preserve distinct obligations such as raw evidence, independent verification and notices required in a standalone package. Explain their purpose where it could be mistaken for duplication. Verify derived copies against their source.
4. Trace references, automatic discovery, dependencies, packaging and licenses before retiring redundant or obsolete paths within scope. Update consumers and test the revised paths, behavior and outputs.

[Repository instructions](../../AGENTS.md)
