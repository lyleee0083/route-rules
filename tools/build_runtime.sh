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
mkdir -p "$build_work" "$artifact_dir/config" "$artifact_dir/notices"
go run ./cmd/route_rules -rules-output-dir "$build_work/rule_sets"
cp licenses/artifact_notice.md "$artifact_dir/notices/notice.md"
cp LICENSE "$artifact_dir/notices/project_gpl_2.0.txt"
cp licenses/gpl_3.0.txt "$artifact_dir/notices/gpl_3.0.txt"
cp config/sing_box_runtime.template.json "$build_work/sing_box_runtime.json"
for tag in {custom,upstream}-{reject,direct,proxy}-{domain,ip,port}; do
  stem="${tag//-/_}"
  source="$build_work/rule_sets/$stem.json"
  count="$(jq '.rules | length' "$source")"
  if [ "$count" -eq 0 ]; then
    jq --arg tag "$tag" '
      def drop_empty_set:
        map(if has("rule_set") then
          .rule_set -= [$tag] | select(.rule_set | length > 0)
        else . end);
      .route.rule_set |= map(select(.tag != $tag)) |
      .route.rules |= drop_empty_set |
      .dns.rules |= drop_empty_set
    ' "$build_work/sing_box_runtime.json" > "$build_work/sing_box_runtime.json.tmp"
    mv "$build_work/sing_box_runtime.json.tmp" "$build_work/sing_box_runtime.json"
    echo "Skipping empty ruleset: $tag"
    continue
  fi
  if ! jq -e --arg tag "$tag" '(.route.rule_set | any(.tag == $tag)) and ((.route.rules | any((.rule_set // []) | index($tag))) or (.dns.rules | any((.rule_set // []) | index($tag))))' "$build_work/sing_box_runtime.json" >/dev/null; then
    echo "Error: non-empty ruleset '$tag' has no runtime route or DNS action."
    exit 1
  fi
  "$compiler" rule-set compile --output "$artifact_dir/config/$stem.srs" "$source"
done
"$compiler" check -c config/sing_box_outbound_examples.json
cp "$build_work/sing_box_runtime.json" "$artifact_dir/config/sing_box_runtime.template.json"
(
  cd "$artifact_dir"
  "$compiler" check -c config/sing_box_runtime.template.json
)
go run ./tools/output_check \
  -artifact-dir "$artifact_dir" \
  -sing-box "$compiler" \
  -source-dir "$build_work/rule_sets" \
  -examples config/sing_box_outbound_examples.json
