# Project handoff

Keep one current handoff in version control. Reuse existing records at their current paths. For new records, follow the [documentation templates](layout.md#documentation-and-project-records). Combine small records under clear headings.

| Record | Responsibility |
| --- | --- |
| Project instructions | Project constraints, reading order, permitted sources, and build and test entry points |
| Documentation index | Goal, supported targets, scope, requirements, and links to decisions and evidence |
| Architecture | Component responsibilities, interfaces, data flow, and lasting trade-offs |
| Development plan | Ordered tasks, dependencies, and measurable acceptance criteria |
| Handoff | Current state and first actionable next step |

## Resume and update

Reconcile the handoff with the checkout. Resolve discrepancies before relying on the record. Resume the first ready task within the current request. Update the plan as checks pass and reference related projects by revision.

## Before the first commit

Record the working state and label the baseline as uncommitted. Check local files and links directly. Leave revision checks and independent retrieval unverified until a commit exists. Never invent a revision or publish work to satisfy a check.

## Verify the handoff commit

At the repository root, set `revision` to the full commit ID agreed for the handoff. Reuse that value for every document. Record the handoff commit ID in the delivery message or an external reference. Inside the handoff, use the known baseline and describe any pending changes. Set `path` to each document's exact repository-relative path using forward slashes. Use Python 3 and Git with `cat-file -Z` and `--no-lazy-fetch`. The check follows Git symlinks within the commit and verifies nonblank UTF-8 text. First verify the handoff path and any linked documents with the [committed path check](git.md#new-and-renamed-files) at the same revision. Review the printed targets. A readable blob alone does not establish that the link is allowed. Check Markdown links separately.

```sh
python3 -IB - "${revision:?Set the commit}" "${path:?Set the path}" <<'PY'
from subprocess import CalledProcessError, check_output
import os
import re
import sys

os.environ["GIT_OPTIONAL_LOCKS"] = "0"

revision, path = sys.argv[1:]
if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", revision):
    sys.exit("Supply the full handoff commit ID")
try:
    encoded_path = path.encode("utf-8")
except UnicodeEncodeError:
    sys.exit("Supply a valid UTF-8 repository-relative path")
if "\\" in path or any(
        not part or re.match(r"^[A-Za-z]:", part) or
        part.endswith((".", " ")) or part.casefold() in (".git", "git~1")
        for part in path.split("/")):
    sys.exit("Use the exact repository-relative path with forward slashes")

def git(*args, data=None):
    try:
        return check_output(["git", "--no-lazy-fetch", "--no-replace-objects", *args],
                            input=data)
    except (CalledProcessError, OSError) as error:
        sys.exit(f"Cannot verify the handoff: {error}")

if git("rev-parse", "--is-inside-work-tree", "--show-prefix") != b"true\n\n":
    sys.exit("Run this check at the working tree root")
commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").strip()
if revision.lower() != commit.decode("ascii"):
    sys.exit("Supply the full handoff commit ID")
data = git("cat-file", "--batch", "--follow-symlinks", "-Z",
           data=commit + b":" + encoded_path + b"\0")
header, _, body = data.partition(b"\0")
match = re.fullmatch(rb"([0-9a-f]+) blob ([0-9]+)", header)
if not match or not body.endswith(b"\0") or len(body) != int(match[2]) + 1:
    sys.exit(f"Check the committed file or link target for {path}")
try:
    text = body[:-1].decode("utf-8-sig").strip()
except UnicodeDecodeError:
    sys.exit(f"Check UTF-8 encoding for {path}")
if not text or "\0" in text or text.startswith("version https://git-lfs.github.com/spec/"):
    sys.exit(f"Supply the readable document for {path}")
print(commit.decode(), repr(path), match[1].decode())
PY
```

## Confirm readiness

1. Match the printed commit and document IDs to the intended versions. Read the committed records and follow their links.
2. Verify the goal, progress, evidence, and next action against the checkout. Label newer changes as local. Record missing inputs and authorized retrieval steps. After a merge, verify the published target commit and refresh links that relied on the temporary source branch.
3. Mark the handoff ready only when the recipient can retrieve that revision and resume from its contents.

## Current record

```markdown
# Project handoff

- Updated — <date and time zone>
- Baseline — <branch, base commit, relevant uncommitted paths>
- Objective — <link to the active requirement and acceptance test>
- Progress — <completed work, decisions, remaining scope>
- Verification — <environment, command, result, evidence link, untested cases>
- Blockers — <cause and condition for resuming, or none>
- Next — <first file or command, expected result, next decision>
```

[Repository instructions](../../AGENTS.md)
