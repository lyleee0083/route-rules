#!/usr/bin/env bash
# Build and check the same Mihomo runtime artifact for candidates and committed snapshots.
set -euo pipefail
mihomo="${MIHOMO_BIN:?Set MIHOMO_BIN to the verified Mihomo executable}"
build_work="${BUILD_WORK_DIR:-work}"
artifact_dir="${ARTIFACT_DIR:-dist}"
if [[ "$mihomo" != /* ]]; then
  echo "MIHOMO_BIN must be an absolute path" >&2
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
if sources.exists() and (not sources.is_dir() or any(sources.iterdir())):
    sys.exit("Choose a build work directory without existing rule_sets")
if artifact.exists() and (not artifact.is_dir() or any(artifact.iterdir())):
    sys.exit("Choose an empty artifact directory for this build")
PYTHON

# Confirm the verified executable matches the version recorded in manifest.json.
version="$(jq -er '.tools["mihomo"]' upstream/records/manifest.json)"
[[ "$version" =~ ^alpha-[a-f0-9]{7,40}$ ]]
identity="$("$mihomo" -v)"
[[ "$identity" == "Mihomo Meta $version linux amd64 "* ]] || {
  echo "Expected the recorded Mihomo Alpha release ($version), got: $identity" >&2
  exit 1
}

mkdir -p "$build_work" "$artifact_dir"
mkdir "$artifact_dir/config" "$artifact_dir/notices"
runtime="$artifact_dir/config/mihomo_runtime.template.yaml"
inputs="$(go run ./cmd/route_rules \
  -rules-output-dir "$build_work/rule_sets" \
  -template config/mihomo_runtime.template.yaml \
  -runtime-output "$runtime")"
cp licenses/artifact_notice.md "$artifact_dir/notices/notice.md"
cp LICENSE "$artifact_dir/notices/project_gpl_2.0.txt"
cp licenses/gpl_3.0.txt "$artifact_dir/notices/gpl_3.0.txt"

compiled=0
while IFS=$'\t' read -r name stem behavior format count; do
  [[ "$name" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ && "$stem" =~ ^[a-z0-9_]+$ && "$count" =~ ^[0-9]+$ ]]
  if [[ "$count" == 0 ]]; then
    continue
  fi
  case "$format" in
    mrs)
      src="$build_work/rule_sets/$stem.txt"
      "$mihomo" convert-ruleset "$behavior" text "$src" "$artifact_dir/config/$stem.mrs"
      ;;
    yaml)
      src="$build_work/rule_sets/$stem.yaml"
      cp "$src" "$artifact_dir/config/$stem.yaml"
      ;;
    *)
      echo "Unsupported provider format: $format" >&2
      exit 1
      ;;
  esac
  compiled=$((compiled + 1))
done <<< "$inputs"
if (( compiled == 0 )); then
  echo "Expected at least one nonempty rule provider" >&2
  exit 1
fi

examples_home="$(mktemp -d "$build_work/examples_home_XXXXXXXX")"
trap 'rm -rf "$examples_home"' EXIT
"$mihomo" -t -d "$examples_home" -f config/mihomo_outbound_examples.yaml
"$mihomo" -t -d "$artifact_dir" -f "$runtime"
go run ./tools/output_check \
  -artifact-dir "$artifact_dir" \
  -mihomo "$mihomo" \
  -source-dir "$build_work/rule_sets" \
  -examples config/mihomo_outbound_examples.yaml
