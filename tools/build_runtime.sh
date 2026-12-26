#!/usr/bin/env bash
# Build and check the same runtime artifact for candidates and committed snapshots.
set -euo pipefail
compiler="${SING_BOX_COMPILER:?Set SING_BOX_COMPILER to the verified compiler}"
build_work="${BUILD_WORK_DIR:-work}"
artifact_dir="${ARTIFACT_DIR:-dist}"
if [[ "$compiler" != /* ]]; then
  echo "SING_BOX_COMPILER must be an absolute path" >&2
  exit 1
fi
# Refuse stale packages and redirected output paths before the first write.
python3 - "$build_work" "$artifact_dir" <<'PYTHON'
from pathlib import Path
import sys

def destination(value):
    path = Path(value)
    if ".." in path.parts or any(p.casefold() in (".git", "git~1") for p in path.parts):
        sys.exit("Output paths cannot contain traversal")
    path = path.absolute()
    if path.resolve() != path or any(p.is_symlink() for p in (path, *path.parents)):
        sys.exit("Output paths cannot contain symbolic links")
    try:
        relative = path.relative_to(Path.cwd())
    except ValueError:
        sys.exit("Choose an output directory under work/ or dist/")
    if not relative.parts or relative.parts[0] not in ("work", "dist"):
        sys.exit("Choose an output directory under work/ or dist/")
    return path

work, artifact = map(destination, sys.argv[1:])
sources = destination(work / "rule_sets")
if artifact == work or artifact in work.parents or sources in (artifact, *artifact.parents):
    sys.exit("Keep runtime artifacts separate from compiler inputs")
if artifact.exists() and (not artifact.is_dir() or any(artifact.iterdir())):
    sys.exit("Choose an empty artifact directory for this build")
PYTHON
mkdir -p "$build_work" "$artifact_dir"
mkdir "$artifact_dir/config" "$artifact_dir/notices"
runtime="$artifact_dir/config/sing_box_runtime.template.json"
go run ./cmd/route_rules -rules-output-dir "$build_work/rule_sets"
cp licenses/artifact_notice.md "$artifact_dir/notices/notice.md"
cp LICENSE "$artifact_dir/notices/project_gpl_2.0.txt"
cp licenses/gpl_3.0.txt "$artifact_dir/notices/gpl_3.0.txt"
cp config/sing_box_runtime.template.json "$runtime"
for tag in {custom,upstream}-{reject,direct,proxy}-{domain,ip,port}; do
  stem="${tag//-/_}"
  source="$build_work/rule_sets/$stem.json"
  count="$(jq '.rules | length' "$source")"
  if [ "$count" -eq 0 ]; then
    rendered="$(jq --arg tag "$tag" '
      def drop_empty_set:
        map(if has("rule_set") then
          .rule_set -= [$tag] | select(.rule_set | length > 0)
        else . end);
      .route.rule_set |= map(select(.tag != $tag)) |
      .route.rules |= drop_empty_set |
      .dns.rules |= drop_empty_set
    ' "$runtime")"
    printf '%s\n' "$rendered" > "$runtime"
    echo "Skipping empty ruleset: $tag"
    continue
  fi
  if ! jq -e --arg tag "$tag" '(.route.rule_set | any(.tag == $tag)) and ((.route.rules | any((.rule_set // []) | index($tag))) or (.dns.rules | any((.rule_set // []) | index($tag))))' "$runtime" >/dev/null; then
    echo "Error: non-empty ruleset '$tag' has no runtime route or DNS action."
    exit 1
  fi
  "$compiler" rule-set compile --output "$artifact_dir/config/$stem.srs" "$source"
done
"$compiler" check -c config/sing_box_outbound_examples.json
(
  cd "$artifact_dir"
  "$compiler" check -c config/sing_box_runtime.template.json
)
go run ./tools/output_check \
  -artifact-dir "$artifact_dir" \
  -sing-box "$compiler" \
  -source-dir "$build_work/rule_sets" \
  -examples config/sing_box_outbound_examples.json
