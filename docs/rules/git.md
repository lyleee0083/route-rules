# Git and review

Group each behavior change with its tests and documentation. Separate broad formatting, toolchain changes, and upstream updates into independently reviewable changes.

## Working tree

Use the repository root. Examples use a POSIX shell and Python 3.8 or later. Git snapshot examples require Git with `--no-lazy-fetch`. Equivalent checks on other systems must preserve the same evidence. Outside Git, review the files directly and defer Git checks. On an unborn branch inspect the working tree and index, then defer commit, merge-base and remote checks until their inputs exist.

Run the shell blocks from the root of the intended checkout while it is stable. Use a clean shell environment without Git directory, worktree or index overrides. Inspect repository-controlled configuration and executable integrations before running commands in an unfamiliar checkout. Use read-only inspection settings such as `GIT_OPTIONAL_LOCKS=0` throughout review. Confirm the physical root with `git rev-parse --show-toplevel` first. A nested repository may have its own root. The first block reports tracked changes, untracked paths, and submodule state. It fails on command errors, unresolved index entries, unexplained index flags or Git whitespace errors. A successful exit can still include changes. Inspect the output, untracked contents, and affected submodules separately.

Inspect index flags before inferring that a file is unchanged. Report every assume-unchanged entry and any unexpected skip-worktree entry as unverified. Only an absent path excluded by the active sparse rules qualifies as an expected omission. This classification requires Git with `sparse-checkout check-rules` when sparse checkout is active. Inspect affected files against the index separately, respecting file modes and declared transformations. Never clear flags, change sparse patterns or overwrite local files to satisfy this check.

```sh
(
  export GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1 GIT_NO_REPLACE_OBJECTS=1
  location=$(git rev-parse --is-inside-work-tree --show-prefix) || exit 1
  if [ "$location" != true ]; then
    printf '%s\n' 'Run this check at the working tree root' >&2
    exit 1
  fi
  result=0
  python3 -IB - <<'PY' || result=1
from pathlib import Path
from subprocess import CalledProcessError, PIPE, check_output, run
import os
import stat
import sys

def is_absent(rel_path):
    current = Path()
    parts = rel_path.split("/")
    for depth, part in enumerate(parts, 1):
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if (depth == len(parts) or not stat.S_ISDIR(info.st_mode) or
                (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            return False
    return False

try:
    # Read the stored flags even for sparse paths that have reappeared on disk.
    data = check_output(["git", "-c", "core.sparseCheckout=false", "ls-files", "-v", "-z"])
except (CalledProcessError, OSError) as error:
    sys.exit(f"Cannot inspect index flags: {error}")
skipped = []
failed = False
for row in data.split(b"\0"):
    if not row:
        continue
    tag, name = row[:1], row[2:]
    if tag.islower():
        print("Unverified assume-unchanged:", repr(name.decode("utf-8", "surrogateescape")))
        failed = True
    if tag.upper() == b"S":
        skipped.append(name)
if skipped:
    try:
        setting = run(["git", "config", "--bool", "core.sparseCheckout"], stdout=PIPE)
    except OSError as error:
        sys.exit(f"Cannot read sparse checkout configuration: {error}")
    if setting.returncode not in (0, 1):
        sys.exit("Cannot read sparse checkout configuration")
    included = set(skipped)
    if setting.stdout.strip() == b"true":
        try:
            matches = check_output(["git", "sparse-checkout", "check-rules", "-z"],
                                   input=b"\0".join(skipped) + b"\0")
        except (CalledProcessError, OSError) as error:
            sys.exit(f"Cannot verify sparse checkout rules: {error}")
        included = set(matches.split(b"\0"))
    expected = 0
    for name in skipped:
        try:
            label = name.decode("utf-8")
        except UnicodeDecodeError:
            print("Unverified skip-worktree:", repr(name.decode("utf-8", "surrogateescape")))
            failed = True
            continue
        if name not in included and is_absent(label):
            expected += 1
            continue
        print("Unverified skip-worktree:", repr(label))
        failed = True
    print("Expected sparse omissions:", expected)
sys.exit(int(failed))
PY
  git status --short --branch --untracked-files=all --ignore-submodules=none || result=1
  unmerged=$(git ls-files --unmerged) || result=1
  if [ -n "$unmerged" ]; then
    printf 'Unresolved index entries\n%s\n' "$unmerged" >&2
    result=1
  fi
  git diff --ignore-submodules=none --no-ext-diff --no-textconv || result=1
  git diff --cached --ignore-submodules=none --no-ext-diff --no-textconv || result=1
  git diff --ignore-submodules=none --no-ext-diff --no-textconv --check || result=1
  git diff --cached --ignore-submodules=none --no-ext-diff --no-textconv --check || result=1
  exit "$result"
)
```

## New and renamed files

All three modes check [destination spelling](layout.md#letter-case), including custom directories, compound extensions and suffixes. Review planned names before writing, then verify the files on disk before staging. On case-insensitive filesystems a case-only rename can leave Git recording the previous spelling even when the working tree appears clean.

Set `path` to the exact repository-relative destination with forward slashes and no trailing slash, including for a directory. For a rename that retires a tracked file or link, set `old_path` to the original spelling. The index compares with `HEAD` and the commit check compares with its first parent. For a different baseline, compare the two exact trees separately. If a directory or another file will reuse the original path, review the replacement separately and leave the option unset. Omit it for new files as well. Run this Python 3 check from the repository root. Outside Git, run worktree mode from the independently verified destination root. In a checkout, all three modes require its root. Clear options carried over from earlier checks, especially `old_path`, `reviewed_entry` and naming exceptions. Use the worktree mode for a directory, including an empty one. For Git snapshots, check tracked files and links individually. Git normally represents directories through their contents.

The default `file_kind=auto` distinguishes regular files, directories and symbolic links. Use `file_kind=directory` or `file_kind=symlink` to require that specific type. A text, binary, snapshot or verbatim selection requires a regular file. Check each directory and its children separately. Include explicit directories with a trailing slash in the complete path list.

A symbolic link needs review of its intended purpose and exact target. The check resolves up to 40 relative links within the selected worktree, index or commit. Review each target printed on standard error. Check the target file contents separately. Missing targets, cyclic link chains, links back to the containing directory or an ancestor, escapes, Git metadata and unsupported link types stop the check. A single path check cannot detect loops between separate directory trees. Avoid following directory links during recursive scans. For staged links, compare the index with the empty tree for this repository's object format. This includes unchanged files and excludes intent-to-add placeholders, even at previously tracked paths. A directory must contain a real staged entry. Resolve index conflicts before treating any index as a complete snapshot. Review filesystem aliases, platform-specific redirections and the actual Git administrative paths separately before writing. Never use a link as a parent for a destination write. A Git submodule requires separate verification of its recorded commit and contents.

For example, use `path=empty_dir` with `file_kind=directory` in worktree mode. For a tracked link use `file_kind=symlink` in all three modes to detect a type change. A successful link check does not authorize writing through it.

The standard filenames `AGENTS.md`, `README.md` and `LICENSE` work directly. All parent components still require validation. The check validates calendar dates in custom names. Review word boundaries, the meaning of dates, extensions, ignore rules, references and automatic discovery separately.

- Leave `required_case` and `fixed_parts` unset for custom names. For an exact fixed filename, use only the basename, for example `required_case=Makefile`. Full paths in this option are rejected.
- For fixed directories or fixed portions, supply `fixed_parts` as a JSON list of one-based component positions and exact literals. For `SDK/tools/Makefile.sample`, use `fixed_parts='[[1,"SDK"],[3,"Makefile"]]'`. Each literal must have exactly one starting position in its original component, including when matches overlap. Fixed portions must be disjoint. When `required_case` specifies a whole filename, use `fixed_parts` only for parent components. The remaining spelling, including custom suffixes, is checked in all modes.
- Derive each exception independently from the consumer's requirement and record the reason. Never generate exceptions from the candidate or include custom text. For an ambiguous literal, verify the exact fixed boundaries manually and record equivalent evidence.

Run the [complete path set check](layout.md#check-a-complete-path-set) once for the staged tree and again for the committed tree. Individual path checks cannot detect collisions with other entries.

| `path_check` | What the check verifies |
| --- | --- |
| `worktree` (default) | Exact disk spelling and type, directory names, link boundaries, absence of the supplied old spelling and ordinary text format |
| `index` | Staged type and link target in the index, stored index flags even when a sparse path is present on disk, and removal of the supplied old path. Prints the staged mode and object ID |
| `commit` | Destination type and link target at the full commit ID in `revision`. A supplied old path must exist as a file or link in the first parent and be absent from the commit. Compares the mode and object ID when `reviewed_entry` is supplied |

A rename requires evidence of the original entry and the intended move. Absence alone cannot prove its origin. Review the staged diff, origin, file type, mode, and links.

The individual index check expects a staged addition, modification or type change. For unchanged files, compare the exact stage-zero mode and object ID from `git ls-files --stage -z` with the intended tree, confirm the entry is present against the empty tree with `git diff --cached --ita-invisible-in-index` so intent-to-add placeholders on empty files are excluded, and check flags separately. To verify that the reviewed entry reached the commit unchanged, save the exact `index` output for that path and supply it as `reviewed_entry` in `commit` mode. Without it, a successful path check cannot establish content or mode equality.

In worktree mode, use `file_kind=text` for ordinary UTF-8 text. Require no BOM, LF line endings, no trailing spaces or tabs and exactly one final LF for nonempty files. Preserve intentionally empty files.

Set `file_kind=binary`, `file_kind=snapshot` or `file_kind=verbatim` for binary data, retained raw inputs or formats with significant whitespace. These modes keep path and file type checks. Verify bytes, provenance or format separately. The default `auto` mode detects NUL bytes and invalid UTF-8 and reports skipped text checks. Some binaries are valid UTF-8, so classify known inputs explicitly. Review Git whitespace diagnostics against the format and narrowly scoped attributes. Text scanning applies only to ordinary files on disk. For retained text snapshots with meaningful trailing spaces, review a narrow, versioned attribute such as `data/raw.txt -whitespace` and verify the original bytes independently. Never rewrite raw bytes to silence a diagnostic.

```sh
python3 -IB - "${path:?Set the file path}" "${path_check:-worktree}" \
    "${revision:-}" "${old_path:-}" "${reviewed_entry:-}" "${required_case:-}" "${fixed_parts:-[]}" "${file_kind:-auto}" <<'PY'
from codecs import BOM_UTF8, getincrementaldecoder
from collections import deque
from datetime import date
from pathlib import Path
from subprocess import CalledProcessError, check_output
import json
import os
import re
import stat
import sys

os.environ["GIT_OPTIONAL_LOCKS"] = "0"

def is_text(source):
    decode = getincrementaldecoder("utf-8")()
    try:
        for chunk in iter(lambda: source.read(65536), b""):
            if b"\0" in chunk:
                return False
            decode.decode(chunk)
        decode.decode(b"", final=True)
        return True
    except UnicodeDecodeError:
        return False

def git(*args, data=None):
    try:
        return check_output(["git", "--no-replace-objects", "--no-lazy-fetch",
                             "--literal-pathspecs", *args], input=data)
    except (CalledProcessError, OSError) as error:
        sys.exit(f"Git could not verify the requested snapshot: {error}")

def disk_type(name):
    p = Path(name)
    label = p.as_posix()
    try:
        if p.name not in os.listdir(p.parent):
            sys.exit(f"Check the path and case of {label!r}")
        info = p.lstat()
        if stat.S_ISLNK(info.st_mode):
            return "symlink"
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            sys.exit(f"Review the reparse point at {label!r}")
        if stat.S_ISDIR(info.st_mode):
            if any(item.rstrip(". ").casefold() in (".git", "git~1") for item in os.listdir(p)):
                return "submodule"
            return "directory"
    except OSError as error:
        sys.exit(f"Cannot inspect {label!r}: {error}")
    if stat.S_ISREG(info.st_mode):
        return "file"
    sys.exit(f"Review the file type of {label!r}")

def check_retired(name):
    parent = Path()
    parts = name.split("/")
    for depth, part in enumerate(parts, 1):
        try:
            entries = os.listdir(parent)
        except OSError as error:
            sys.exit(f"Cannot inspect {parent.as_posix()!r}: {error}")
        if part not in entries:
            return
        parent /= part
        if depth < len(parts) and disk_type(parent) != "directory":
            sys.exit(f"Review the changed parent of the old path: {parent.as_posix()!r}")
    sys.exit(f"The original spelling still exists: {name!r}")

def check_date(match):
    try:
        date.fromisoformat(match[0])
    except ValueError:
        sys.exit(f"Invalid calendar date: {match[0]}")
    return "0"

def git_type(bits):
    types = {"100644": "file", "100755": "file", "120000": "symlink",
             "040000": "directory", "160000": "submodule"}
    if bits not in types:
        sys.exit("Review the Git entry mode")
    return types[bits]

def target_entry(name, empty_tree):
    if mode == "worktree":
        entry_type = disk_type(name)
        if entry_type != "symlink":
            return entry_type, None
        try:
            target = os.readlink(name)
            target.encode("utf-8")
        except OSError as error:
            sys.exit(f"Cannot inspect {name!r}: {error}")
        except UnicodeEncodeError:
            sys.exit(f"Check UTF-8 link target for {name!r}")
        return entry_type, target
    raw_name = name.encode("utf-8")
    if mode == "index":
        # Against the empty tree, each real entry is an addition, including unchanged files.
        rows = git("diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z",
                   "--ignore-submodules=none", "--ita-invisible-in-index", empty_tree, "--", name)
        meta, _, recorded = rows.partition(b"\0")
        if recorded.startswith(raw_name + b"/"):
            return "directory", None
    else:
        rows = git("ls-tree", "-z", commit, "--", name)
        meta, _, recorded = rows.partition(b"\t")
    if recorded != raw_name + b"\0":
        sys.exit(f"Missing or ambiguous link target {name!r}")
    if mode == "index":
        _, bits, _, oid, status = meta.decode("ascii").split()
        if status != "A":
            sys.exit("Check the staged link target")
    else:
        bits, _, oid = meta.decode("ascii").split()
    entry_type = git_type(bits)
    if entry_type != "symlink":
        return entry_type, None
    try:
        return entry_type, git("cat-file", "blob", oid).decode("utf-8")
    except UnicodeDecodeError:
        sys.exit(f"Check UTF-8 link target for {name!r}")

def check_link():
    empty_tree = None
    if mode == "index":
        empty_tree = git("hash-object", "-t", "tree", "--stdin", data=b"").strip()
    pending = deque(path.split("/"))
    parent = []
    visited = set()
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not parent:
                sys.exit("Link escapes the root")
            parent.pop()
            continue
        if part.endswith((".", " ")) or part.casefold() in (".git", "git~1") or ":" in part:
            sys.exit("Review the protected or platform-specific target")
        name = "/".join(parent + [part])
        entry_type, target = target_entry(name, empty_tree)
        if entry_type == "symlink":
            step = (name, tuple(pending))
            if step in visited or len(visited) >= 40:
                sys.exit("Review a cyclic or excessively deep link chain")
            visited.add(step)
            if not target or target.startswith("/") or "\\" in target or "\0" in target:
                sys.exit("Expected a relative link target with forward slashes")
            print(f"Review link {name!r} -> {target!r}", file=sys.stderr)
            pending.extendleft(reversed(target.split("/")))
        elif entry_type == "directory" or (entry_type == "file" and not pending):
            parent.append(part)
        else:
            sys.exit(f"Review the link target type at {name!r}")
    containing_dir = path.split("/")[:-1]
    if parent == containing_dir[:len(parent)]:
        sys.exit("Review a directory link back to its containing directory or an ancestor")

def check_type(actual):
    if kind != "auto":
        expected = kind if kind in {"directory", "symlink"} else "file"
        if actual != expected:
            sys.exit(f"Expected {expected}, found {actual}")
    if actual == "symlink":
        check_link()
    elif actual == "submodule":
        print("Verify the submodule separately", file=sys.stderr)

path, mode, revision, old, reviewed, required_case, fixed_parts, kind = sys.argv[1:]
if kind not in {"auto", "text", "binary", "snapshot", "verbatim", "directory", "symlink"}:
    sys.exit("Unknown file_kind")
if kind == "directory" and mode != "worktree":
    sys.exit("Check directories on disk and their tracked contents in Git")
try:
    encoded_path = path.encode("utf-8")
except UnicodeEncodeError:
    sys.exit("Supply a valid UTF-8 destination path")
paths = [path, old] if old else [path]
for item in paths:
    if "\\" in item or any(
            re.match(r"^[A-Za-z]:", part) or
            part.rstrip(". ").casefold() in ("", ".", "..", ".git", "git~1")
            for part in item.split("/")):
        sys.exit("Use exact repository-relative paths with forward slashes")
parts = path.split("/")
if any(part.endswith((".", " ")) for part in parts):
    sys.exit("Use exact repository-relative paths without trailing dots or spaces")
if mode not in {"worktree", "index", "commit"}:
    sys.exit("Use worktree, index, or commit")
if reviewed and mode != "commit":
    sys.exit("Use reviewed_entry only with a commit")
root = Path.cwd()
if mode != "worktree" or "GIT_DIR" in os.environ or "GIT_WORK_TREE" in os.environ or any(
        os.path.lexists(base / ".git") for base in (root, *root.parents)):
    if git("rev-parse", "--is-inside-work-tree", "--show-prefix") != b"true\n\n":
        sys.exit("Run this check at the working tree root")
if old == path:
    sys.exit("The old and new paths must differ")
if mode == "worktree":
    if old:
        check_retired(old)
    p = Path()
    for depth, part in enumerate(parts, 1):
        p = p / part
        disk_kind = disk_type(p)
        if depth < len(parts) and disk_kind != "directory":
            sys.exit(f"Expected a real directory at {p.as_posix()!r}")
is_dir = mode == "worktree" and disk_kind == "directory"
if is_dir and required_case:
    sys.exit("Specify fixed directory portions with fixed_parts")
if required_case and ("/" in required_case or parts[-1] != required_case):
    sys.exit("Supply only the independently verified fixed filename")
try:
    exceptions = json.loads(fixed_parts)
except ValueError:
    sys.exit("Supply valid JSON for fixed_parts")
if not isinstance(exceptions, list):
    sys.exit("Expected a list of fixed portions")
ranges = [[] for _ in parts]
for entry in exceptions:
    if not isinstance(entry, list) or len(entry) != 2:
        sys.exit("Supply a position and literal for each fixed portion")
    pos, literal = entry
    if (type(pos) is not int or not 1 <= pos <= len(parts) or
            not isinstance(literal, str) or not literal or "/" in literal):
        sys.exit("Check the position and exact fixed portion")
    if required_case and pos == len(parts):
        sys.exit("Do not combine whole and partial filename exceptions")
    component = parts[pos - 1]
    start = component.find(literal)
    if start < 0 or start != component.rfind(literal):
        sys.exit("The fixed portion must occur exactly once, including overlapping matches")
    ranges[pos - 1].append((start, start + len(literal)))
for i, spans in enumerate(ranges):
    boundary = len(parts[i])
    for start, end in sorted(spans, reverse=True):
        if end > boundary:
            sys.exit("Overlapping fixed portions")
        parts[i] = parts[i][:start] + "fixed" + parts[i][end:]
        boundary = start
if required_case or (not is_dir and parts[-1] in {"AGENTS.md", "README.md", "LICENSE"}):
    parts.pop()
for part in parts:
    # Only numeric date fields may contain hyphens in a custom name.
    plain = re.sub(r"(?<![a-zA-Z0-9])[0-9]{4}-[0-9]{2}-[0-9]{2}(?![a-zA-Z0-9])", check_date, part)
    if not re.fullmatch(r"\.?[a-z0-9]+(?:[_.][a-z0-9]+)*", plain):
        sys.exit(f"Check lowercase words, single underscores and extensions in {part!r}")
name = encoded_path + b"\0"
if mode == "index":
    if git("ls-files", "--unmerged", "-z"):
        sys.exit("Resolve index conflicts before checking the staged snapshot")
    # Match the working-tree check without changing the checkout or its flags.
    entry = git("-c", "core.sparseCheckout=false", "ls-files", "-v", "--stage", "-z", "--", path)
    meta, _, recorded = entry.partition(b"\t")
    match = re.fullmatch(rb"H ([0-7]{6} [0-9a-f]+) 0", meta)
    if not match or recorded != name:
        sys.exit("Check index spelling, conflicts, assume-unchanged, and skip-worktree flags")
    diff = ["diff", "--cached", "--ignore-submodules=none", "--ita-invisible-in-index",
            "--no-renames", "-z"]
    if git(*diff, "--name-only", "--diff-filter=AMT", "--", path) != name:
        sys.exit("Expected a staged destination")
    if old:
        old_meta, _, old_recorded = git(*diff, "--raw", "--", old).partition(b"\0")
        if (old_recorded != os.fsencode(old) + b"\0" or
                not old_meta.startswith((b":100644 ", b":100755 ", b":120000 ")) or
                not old_meta.endswith(b" D") or
                git("-c", "core.sparseCheckout=false", "ls-files", "-z", "--", old)):
            sys.exit("Expected only deletion of the original file or link")
    check_type(git_type(match[1].split()[0].decode("ascii")))
    print(match[1].decode("ascii"))
    sys.exit(0)
if mode == "commit":
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", revision):
        sys.exit("Supply the full resulting commit ID")
    commit = git("rev-parse", "--verify", revision + "^{commit}").strip()
    if commit.decode("ascii") != revision.lower():
        sys.exit("Verify the commit ID")
    entries = {}
    for row in git("ls-tree", "-r", "-t", "-z", commit, "--", *paths).split(b"\0"):
        if row:
            meta, filename = row.split(b"\t", 1)
            file_mode, _, oid = meta.decode("ascii").split()
            entries[filename] = f"{file_mode} {oid}"
    actual = entries.get(encoded_path)
    if not actual or actual.startswith("040000 ") or (old and os.fsencode(old) in entries):
        sys.exit("Check both spellings in the committed tree")
    if old:
        previous = git("ls-tree", "-z", commit + b"^1", "--", old)
        meta, _, recorded = previous.partition(b"\t")
        if recorded != os.fsencode(old) + b"\0" or meta.split()[1] != b"blob":
            sys.exit("Expected the original file or link in the first parent")
    if reviewed and actual != reviewed:
        sys.exit("The committed mode or object ID differs from the reviewed entry")
    check_type(git_type(actual.split()[0]))
    print(actual)
    sys.exit(0)
check_type(disk_kind)
if disk_kind != "file":
    sys.exit(0)
if kind in {"binary", "snapshot", "verbatim"}:
    print(f"{path}: {kind}, check bytes or format separately")
    sys.exit(0)
try:
    with p.open("rb") as source:
        if not is_text(source):
            if kind == "text":
                sys.exit(f"{path}: expected UTF-8 text without NUL bytes")
            print(f"{path}: skipped text check, verify file type and bytes separately")
            sys.exit(0)
        source.seek(0)
        failed = False
        tail = b""
        for number, line in enumerate(source, 1):
            if number == 1 and line.startswith(BOM_UTF8):
                print(f"{path}: unexpected UTF-8 BOM")
                failed = True
            if b"\r" in line:
                print(f"{path}:{number}: expected LF line endings")
                failed = True
            if line.rstrip(b"\r\n").endswith((b" ", b"\t")):
                print(f"{path}:{number}: trailing whitespace")
                failed = True
            tail = (tail + line[-2:])[-2:]
        if tail and (not tail.endswith(b"\n") or tail == b"\n\n"):
            print(f"{path}: expected exactly one final newline")
            failed = True
except OSError as error:
    sys.exit(f"Cannot read {p.as_posix()!r}: {error}")
sys.exit(int(failed))
PY
```

## Committed branch

Set `target` to a verified branch ref or full commit ID. Use a fully qualified ref when names overlap. Resolve both revisions once and record the printed IDs and Git version. Review the working tree separately. Its local attributes can affect the earlier diagnostics.

Use an isolated bare repository with the candidate commit as the explicit attribute source for both diffs. The example requires a non-shallow source checkout. This requires Git with `--attr-source` and locally available objects. The temporary repository uses no checkout, hooks, local attribute overrides or user configuration. Choose a private temporary parent through `TMPDIR` when required. Review changes to tracked `.gitattributes` files, especially exclusions, against the affected data. If history is incomplete, the merge base is ambiguous or isolation fails, leave the comparison unverified until resolved.

```sh
python3 -IB - "${target:?Set the review target}" <<'PY'
from pathlib import Path
from subprocess import CalledProcessError, check_call, check_output, run
from tempfile import TemporaryDirectory
import os
import re
import sys

os.environ["GIT_OPTIONAL_LOCKS"] = "0"
source = ["git", "--no-lazy-fetch", "--no-replace-objects", "-c", "core.warnAmbiguousRefs=true"]

def git_source(*args):
    try:
        return check_output(source + list(args))
    except (CalledProcessError, OSError) as error:
        sys.exit(f"Cannot inspect the source checkout: {error}")

def resolve(ref):
    result = run(source + ["rev-parse", "--verify", "--end-of-options", ref + "^{commit}"],
                 capture_output=True)
    if result.returncode or result.stderr:
        sys.exit(f"Cannot resolve an unambiguous commit for {ref!r}")
    result = result.stdout.strip()
    if not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", result):
        sys.exit("Check the exact and unambiguous review ref")
    return result.decode("ascii")

if git_source("rev-parse", "--is-inside-work-tree", "--show-prefix") != b"true\n\n":
    sys.exit("Run this check at the working tree root")
if git_source("rev-parse", "--is-shallow-repository").strip() != b"false":
    sys.exit("Verify the complete history before comparing branches")
target, tip = resolve(sys.argv[1]), resolve("HEAD")
fmt = git_source("rev-parse", "--show-object-format").decode().strip()
objects = git_source("rev-parse", "--path-format=absolute", "--git-path", "objects")
env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
           GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
with TemporaryDirectory(prefix="git_review_") as scratch:
    bare = Path(scratch) / "repo.git"
    temp = Path(scratch) / "tmp"
    bare.mkdir()
    temp.mkdir()
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp))
    try:
        check_call(["git", "init", "--quiet", "--bare", "--template=", "--object-format=" + fmt],
                   cwd=bare, env=env)
        env["GIT_OBJECT_DIRECTORY"] = os.fsdecode(objects.rstrip(b"\r\n"))
        git = ["git", "--git-dir=.", "-c", "core.attributesFile=" + os.devnull]
        result = run(git + ["merge-base", "--all", target, tip],
                     cwd=bare, env=env, capture_output=True)
        bases = result.stdout.decode().splitlines()
        if result.returncode or len(bases) != 1:
            sys.exit("Verify the review merge base")
        print("target", target, "base", bases[0], "tip and attributes", tip, flush=True)
        check_call(["git", "--version"], cwd=bare, env=env)
    except (CalledProcessError, OSError) as error:
        sys.exit(f"Cannot prepare the isolated review repository: {error}")
    diff = git + ["--attr-source=" + tip, "diff", "--ignore-submodules=none",
                  "--no-ext-diff", "--no-textconv"]
    for options in ([], ["--check"]):
        result = run(diff + options + [bases[0], tip, "--"], cwd=bare, env=env)
        if result.returncode:
            sys.exit(result.returncode)
PY
```

Lead with findings ranked by impact. Give the location, trigger, consequence, and evidence. Separate open questions and verification gaps from confirmed defects.

## Commit and describe

Select intended paths or hunks and compare the complete proposed commit with the request. Preserve unrelated staging. Avoid committing the entire index when it contains unrelated changes. Follow project conventions and verify the resulting revision, parent, paths, modes and object IDs.

Before an authorized push, verify the destination repository, full ref, expected remote tip and exact outgoing commits. Stop on unexpected divergence. Confirm the remote result after pushing. Never infer permission to publish, rewrite history or merge from a local commit.

Explain impact, rationale, tests, and rollout in the pull request. Link related issues and evidence for visible changes.

## Automatic branch cleanup

Use GitHub's automatic deletion for temporary remote source branches after a pull request merges. Keep the target branch, local branches, and worktrees intact. Closing an unmerged request, passing CI, and approving a review do not qualify.

1. **Configure** — With authorization and admin access, enable **Automatically delete head branches** under **Settings → General → Pull Requests**. The setting covers the whole source repository. First verify deletion protection for long-lived branches. For a fork, check the fork's setting and the merging user's write access to the fork.
2. **Before merge** — Record the source repository, full branch ref, head commit, and target. Check whether other open requests depend on this branch. GitHub can retarget requests based on a deleted branch. Review the intended base and diff for each dependent request.
3. **After merge** — Confirm the pull request's merged state and resulting target commit. Squash and rebase can change commit IDs. Recheck dependent requests. Set `source` to the verified source remote and run `git ls-remote --heads "$source"`. Require a successful, complete listing with access to the source branches. Compare the entire second column to `refs/heads/<branch>` with exact case. A stale local ref, access failure, or missing repository cannot establish deletion.
4. **Report** — Record the setting and the observed outcome separately. If the branch is absent, report its absence. Attribute it to automatic deletion only with supporting evidence. If present, compare its current tip to the recorded head and check protections. Leave a reused name or unresolved state untouched. Never bypass protections or retry with a manual deletion.

[Repository instructions](../../AGENTS.md)
