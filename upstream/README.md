# Upstream index and action mapping

The [policy map](aether_sailor_policy_map.json) assigns actions independently of provider target groups. The importer and review tools share a [strict reader](../internal/policy/map.go) that checks action mappings, port ranges, download origins and schema, while [policy order](../internal/policy/order.go) defines runtime precedence. See the [source notice](../upstream_notice.md) for approved origins and licenses.

## Index changes

The [baseline](aether_sailor_index_manifest.json) records the declarations accepted by maintainers. The [current index](records/aether_sailor/index.json) is regenerated from each candidate INI with `-export-current`. They coincide after approval and must remain independent so that the next change is detectable.

Before comparing or updating the baseline, `go run ./tools/index_check` reparses the retained INI and checks it against the current index. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs require review. The report lists both unmapped index sources and stale mappings absent from the index. Either mismatch blocks the build and baseline acceptance. Only the GeoIP option `no-resolve` is ignored when identifying categories. The classical YAML importer expects a single `payload:` list of plain rule strings. The parser checks a declared `# TOTAL` against payload rows before expanding port lists. Duplicate declarations, mismatched totals, invalid UTF-8 and mismatched IP address families stop import.

The six mapped payloads must match the canonical Aethersailor repository, filenames and raw URLs. The index must declare MRS files with `clash-domain` and YAML files with `clash-classic`. A change in format or an unsupported declaration remains visible as an unmapped source, even if the URL is unchanged. Inspect `work/index_change_report.md` and the retained INI before accepting a deliberate change with `go run ./tools/index_check -init-baseline`. Review the diff and rerun the check.

## Loyalsoldier release and policy

The sync job pins both DAT files to one [Loyalsoldier release](https://github.com/Loyalsoldier/v2ray-rules-dat/releases). It checks each file against both the asset digest and its published checksum. [Release metadata](data/loyal_soldier/release.json) records that tag and both digests. Duplicate or unknown release metadata fields stop import. The importer decodes all categories into [normalized records](records/README.md), including source IPv6 CIDRs. It selects the mapped GeoSite categories with any requested attributes and the mapped IPv4 prefixes. Missing or empty selections, invalid data, duplicate selectors and unsupported wire fields stop import.

The fixed [policy](aether_sailor_policy_map.json) defines category boundaries before actions are combined. Each GeoSite exclusion removes parent matchers covered by the named selection from the same DAT, using immutable selections throughout. The map names attribute selections explicitly. For example, both `category-games` and `category-games@cn` exclude Steam. Microsoft excludes GitHub and Bing. Exact domains may be covered by a suffix, keyword or regex. Suffixes use label boundaries, keywords use containment and regexes require equality for subtraction. A broad direct matcher can still cover a narrower proxy entry.

## Review

Run `go run ./cmd/snapshot_records -check` and `go run ./tools/geo_data_check`. The second command replays both DAT files, verifies the complete JSONL files and [effective fingerprints](records/loyal_soldier/geo_data_content_snapshot.json), and checks both build records against the union of Geo and provider domain/IP inputs. The audit also compares source and destination port coverage independently for every port from 1 through 65535. It applies `nonstandard_direct_port_ranges` to the normalized Custom Port Direct record. Other provider files retain their own explicit ports. The report is written to `work/geo_data_review.md`.

The [review baseline](geo_data_manifest.json) covers selectors, actions, matcher kinds, active and inactive exclusions, and directional coverage between selections of the same data type. It also pins individual exclusions and remaining covered items where a direct selection excludes a proxy selection. Inactive boundaries remain intentional. A change to their status requires review.

Coverage measures how many matchers in one selection are provably covered by single matchers in another, before boundary subtraction. The audit checks both directions, including `gfw`, attribute selections and IPv4 prefix containment. Flattened DAT files do not expose source include paths. Partial intersections and arbitrary regex equivalence cannot be inferred from this test. Counts and fingerprints track routine data changes without freezing the release. Changes to the accepted baseline block compilation.

Review the report and record diff before running `go run ./tools/geo_data_check -init-baseline` to accept a deliberate change. Inspect the baseline diff, then rerun both checks. Automation never updates the review baseline.

## Report privacy

Index reports redact arbitrary target groups, URLs and unrecognized declarations using stable SHA-256 fingerprints. Review the retained index and fixed mapping locally to identify a fingerprint. The privacy check rejects common private keys, GitHub tokens, URL credentials and sensitive URL parameters before publishing snapshots or reports. The [scanner](../tools/snapshot_privacy/main.go) checks every filter line. It recognizes empty operands followed by known filter modifiers and wildcard placeholders. Six reviewed public filter patterns with literal or mixed operands are identified by whole-line SHA-256. Review any newly flagged input before accepting another digest. The check cannot recognize every possible secret in other input formats.
