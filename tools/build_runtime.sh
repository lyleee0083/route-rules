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
if sources.exists() and (not sources.is_dir() or any(sources.iterdir())):
    sys.exit("Choose a build work directory without existing rule_sets")
if artifact.exists() and (not artifact.is_dir() or any(artifact.iterdir())):
    sys.exit("Choose an empty artifact directory for this build")
PYTHON
mkdir -p "$build_work" "$artifact_dir"
mkdir "$artifact_dir/config" "$artifact_dir/notices"
runtime="$artifact_dir/config/sing_box_runtime.template.json"
inputs="$(go run ./cmd/route_rules -rules-output-dir "$build_work/rule_sets")"
cp licenses/artifact_notice.md "$artifact_dir/notices/notice.md"
cp LICENSE "$artifact_dir/notices/project_gpl_2.0.txt"
cp licenses/gpl_3.0.txt "$artifact_dir/notices/gpl_3.0.txt"
empty=()
nonempty=()
while IFS=$'\t' read -r tag stem count; do
  [[ "$tag" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ && "$stem" =~ ^[a-z0-9_]+$ && "$count" =~ ^[0-9]+$ ]]
  if [[ "$count" == 0 ]]; then
    empty+=("$tag")
    continue
  fi
  nonempty+=("$stem")
done <<< "$inputs"
if (( ${#nonempty[@]} == 0 )); then
  echo "Expected at least one nonempty rule set" >&2
  exit 1
fi

# Use the same release as the verified CLI without changing the repository's
# Go dependencies or passing credentials to the build helper.
version="$(jq -er '.tools["sing-box"]' upstream/records/manifest.json)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-beta\.[0-9]+$ ]]
identity="$("$compiler" version)"
revision="$(awk '$0 ~ /^Revision: [a-f0-9]{40}$/ {count++; rev=$2} END {if (count == 1) print rev}' <<< "$identity")"
[[ "$identity" == "sing-box version $version"$'\n'* && "$revision" =~ ^[a-f0-9]{40}$ ]] || {
  echo "Expected the recorded sing-box release and its source revision" >&2
  exit 1
}
(
  unset GH_TOKEN GITHUB_TOKEN
  writer="$PWD/cmd/compile_rules/main.go"
  sources="$(realpath "$build_work/rule_sets")"
  target="$(realpath "$artifact_dir/config")"
  writer_dir="$(realpath "$(mktemp -d "$build_work/writer_XXXXXXXX")")"
  trap 'rm -rf "$writer_dir"' EXIT
  cd "$writer_dir"
  export GOWORK=off GOTOOLCHAIN=local GOPRIVATE= GONOPROXY=none GONOSUMDB=none GOINSECURE= GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org GOFLAGS=
  module=github.com/sagernet/sing-box
  go mod init github.com/lyleee0083/route-rules/cmd/compile_rules
  go mod edit -require="$module@v$version"
  download_info="$(go mod download -json "$module@v$version")"
  read -r sum mod_sum <<<"$(jq -er --arg mod "$module" --arg sha "$revision" --arg v "v$version" '
    if .Error != null or .Path != $mod or .Version != $v or
       .Origin.VCS != "git" or ((.Origin.URL // "") | ascii_downcase) != "https://github.com/sagernet/sing-box" or
       .Origin.Hash != $sha or .Origin.Ref != ("refs/tags/" + $v) or
       ((.Sum // "") | test("^h1:") | not) or ((.GoModSum // "") | test("^h1:") | not)
    then error("sing-box Go module does not match the verified CLI") end |
    "\(.Sum) \(.GoModSum)"' <<<"$download_info")"
  printf 'Verified sing-box writer v%s %s %s\n' "$version" "$revision" "$sum"
  go list -mod=mod -deps "$writer" >/dev/null
  test "$(go list -m -f '{{.Version}}' "$module")" = "v$version"
  grep -Fxq "$module v$version $sum" go.sum
  grep -Fxq "$module v$version/go.mod $mod_sum" go.sum
  go mod verify
  go vet -mod=readonly "$writer"
  go run -mod=readonly "$writer" "$sources" "$target" "${nonempty[@]}"
)
# Drop only known empty inputs. The output checker verifies every remaining reference.
jq -e --args '
  def drop_empty_sets:
    map(if has("rule_set") then
      .rule_set -= $ARGS.positional | select(.rule_set | length > 0)
    else . end);
  .route.rule_set |= map(select(.tag as $tag | $ARGS.positional | index($tag) == null)) |
  .route.rules |= drop_empty_sets |
  .dns.rules |= drop_empty_sets
' -- "${empty[@]}" < config/sing_box_runtime.template.json > "$runtime"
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
