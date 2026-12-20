# Upstream index and action mapping

`aethersailor-index-manifest.json` records the accepted semantic baseline of the upstream index. `aethersailor-policy-map.json` is the maintainer-owned fixed action mapping and records custom before upstream, `reject > direct > proxy` within each source and the custom destination-port 123 direct rule. The index checker, importer and Geo audit share one strict policy reader. It checks priority, download origins and the policy schema. Upstream target groups never determine the mapping. The latest downloaded raw source snapshots are retained under [`data/`](data/).

Every build checks the committed index record against the accepted baseline. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs require review. The report lists both unmapped index sources and stale mappings absent from the index. Either mismatch blocks the build and baseline acceptance. Mapped Aethersailor rule payloads are imported into the SRS outputs after this check passes.

## Loyalsoldier release and policy

The sync job pins both DAT files to one [Loyalsoldier release](https://github.com/Loyalsoldier/v2ray-rules-dat/releases). It checks each file against both the asset digest and its published checksum. [Release metadata](data/loyalsoldier/release.json) records that tag and both digests. Duplicate or unknown release metadata fields stop import. The importer decodes all categories into [normalized records](records/README.md), including source IPv6 CIDRs. It selects the mapped GeoSite categories with any requested attributes and the mapped IPv4 prefixes. Missing or empty selections, invalid data, duplicate selectors and unsupported wire fields stop import.

The fixed [policy](aethersailor-policy-map.json) defines category boundaries before actions are combined. Each GeoSite exclusion removes parent matchers covered by the named selection from the same DAT, using immutable selections throughout. The map names attribute selections explicitly. For example, both `category-games` and `category-games@cn` exclude Steam. Microsoft excludes GitHub and Bing. Exact domains may be covered by a suffix, keyword or regex. Suffixes use label boundaries, keywords use containment and regexes require equality for subtraction. A broad direct matcher can still cover a narrower proxy entry. These upstream groups apply only when no custom rule matched. The custom direct rule for destination port 123 precedes upstream reject.

## Review

Run `go run ./cmd/snapshot-records -check` and `go run ./tools/geodata-check`. The second command replays both DAT files, verifies the complete JSONL files and [effective fingerprints](records/loyalsoldier/geodata-content-snapshot.json), and checks both build records against the union of Geo and provider domain/IP inputs. The audit accepts single values and lists through the shared rule decoder. Missing rule arrays, null values, empty matchers and compound rules fail validation. It also compares source and destination port coverage separately for every port from 1 through 65535. The review applies `nonstandard_direct_port_ranges` to the normalized Custom Port Direct record independently of the importer. Other provider files retain their own explicit port rules. It writes `work/geodata-review.md`.

The [review baseline](geodata-manifest.json) covers selectors, actions, matcher kinds, active and inactive exclusions, and directional coverage between selections of the same data type. It also pins individual exclusions and remaining covered items where a direct selection excludes a proxy selection. Inactive boundaries remain intentional. A change to their status requires review.

Coverage measures how many matchers in one selection are provably covered by single matchers in another, before boundary subtraction. The audit checks both directions, including `gfw`, attribute selections and IPv4 prefix containment. Flattened DAT files do not expose source include paths. Partial intersections and arbitrary regex equivalence cannot be inferred from this test. Counts and fingerprints track routine data changes without freezing the release. Changes to the accepted baseline block compilation.

Review the report and record diff before running `go run ./tools/geodata-check -init-baseline` to accept a deliberate change. Inspect the baseline diff, then rerun both checks. Automation never updates the review baseline.

Do not put credentials, subscriptions or personal node data here. Put project-specific rules under [custom](../custom/).
