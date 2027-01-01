# Normalized upstream records

These records are reproducible from the [retained snapshots](../data/README.md). The merge consumes the committed build records, Clang lists and normalized adblock text rules. Per-source records allow independent [policy review](../README.md#review).

## Record layout

- `217_heidai/ad_block_dns_rules.jsonl` and `ad_block_filter_rules.jsonl`: canonical supported host-wide records from the DNS and filter text sources. Each row identifies a domain suffix or IPv4 CIDR, whether it blocks or exempts, and whether the source marks it important.
- `217_heidai/ad_block_dns_import.json` and `ad_block_filter_import.json`: deterministic per-source line, import, skipped-rule and matcher totals.
- `clang/*.txt`: normalized, masked, sorted, deduplicated IPv4 CIDR lines.
- `loyal_soldier/geo_site.jsonl`: every GeoSite category matcher, one JSON object per line, including category, matcher type, value, and enabled attributes.
- `loyal_soldier/geo_ip.jsonl`: every GeoIP category CIDR, one JSON object per line. IPv4 and IPv6 source entries are retained even though runtime policy may exclude IPv6.
- `loyal_soldier/geo_data_content_snapshot.json` records the release, category totals, effective selection fingerprints and exclusion counts. The [Geo review](../README.md) checks these values against the retained DAT files.
- `aether_sailor/index.json`: canonical [index declarations](../README.md#index-changes).
- `aether_sailor/rules/*.json`: each mapped MRS/YAML source converted to canonical matcher records. The importer writes the full record before excluding IPv6 and filtering destination ports for the build.
- `build/*.json`: normalized upstream matcher aggregates consumed by the final rule merge.

JSONL rows are sorted and deduplicated. Each row is a complete source data record, so Git diffs show changed categories and matcher values instead of only a binary snapshot hash.

## Generating records

Follow the [sync job](../../.github/workflows/build.yml) for verified downloads, conversion and provenance arguments. Export the index first. Then run `go run ./cmd/upstream_import -records-dir upstream/records` to write the provider records and both aggregates directly to their final locations. The importer requires an explicit destination. Run `go run ./cmd/snapshot_records` with verified Mihomo and source metadata to normalize both adblock text files and the Clang records, then write the manifest. Both Clang lists come from the `clang/` subdirectory of `-data-dir`.

For a local replay, use a fresh directory under `work/` for both commands' `-records-dir` and point the index export's `-record` at `aether_sailor/index.json` inside it.

## Rule format

Canonical JSON matcher records (`aether_sailor/rules/*.json` and `build/*.json`) use `{"rules": [...]}` where each rule object contains exactly one nonempty matcher array (`domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `ip_cidr`, `source_port`, `source_port_range`, `port`, or `port_range`). Single ports are sorted numerically and strings lexically. Empty matcher arrays, nulls, unknown fields, duplicate keys and omitted `rules` arrays fail validation. Mapped provider inputs require nonempty records. Derived build aggregates may use an explicit empty array.

The [route generator](../../cmd/route_rules/) exports Mihomo provider inputs into `work/rule_sets/`:

- `domain` providers emit exact domains (`example.com`) and inclusive suffixes (`+.example.org`) compiled by `mihomo convert-ruleset domain text` into binary `.mrs`.
- `ipcidr` providers emit masked IPv4 CIDRs compiled by `mihomo convert-ruleset ipcidr text` into binary `.mrs`.
- `classical` providers emit `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `SRC-PORT`, `DST-PORT` (hyphenated ranges) and `AND` logic rules in single-line `payload:` YAML (`.yaml`).

## Manifest and integrity

`manifest.json` (schema version 5) records the SHA-256 and size of every retained raw snapshot and normalized data record, maps each upstream snapshot to its record paths, and records the Mihomo Alpha version and release-asset SHA-256 digest. It also records the full GitHub commits used for the adblock and Aethersailor snapshots. The manifest has no generation timestamp, so identical inputs and tool versions produce no noise. Directory documentation is excluded from the snapshot hashes.

The sync job generates `manifest.json` only after all records are written. The build job runs `go run ./cmd/snapshot_records -check` before compiling. It also checks the snapshots and Mihomo Alpha release against GitHub metadata with `go run ./tools/source_check`, which requires GitHub API access. Set `GH_TOKEN` for authenticated requests when needed. Changes to files or their digests, missing records and unlisted records stop the build until the manifest matches.

Both generation and verification replay the adblock parser and the two Clang lists from raw snapshots, then compare normalized records byte for byte.

`go run ./tools/provider_check` replays every mapped provider snapshot and compares the canonical JSON byte for byte before publication and again on the build commit. It independently decodes MRS domain tries with bounded Zstandard decompression and reuses the [classical YAML parser](../../internal/provider/classical.go) for the other payloads. These comparisons cover complete records before build-only IPv6 and port filtering.

The mapped MRS files support exact names and inclusive suffixes. Use the pinned Mihomo conversion output directly. For example, a suffix is written as `+.example.org`. Typed text such as `DOMAIN-SUFFIX,example.org` is rejected in MRS conversion output. The classical YAML format still uses typed entries.

## Adblock text records

The [parser](../../internal/ad_block/parse.go) reads both files at the same Git revision. Both headers must declare the same nonempty version. The parser checks the DNS block and exception totals separately and counts all filter rules, including unsupported browser rules. It checks these totals before deduplication and cross-file cancellation. A missing or repeated required declaration, count mismatch or unsupported DNS line stops the import. Review any upstream format change against both original files before updating the parser.

It normalizes ASCII host names, including underscores, and represents individual IPv4 addresses as `/32` prefixes. It applies exact `$badfilter` directives across both files and removes duplicate records within each input. The route generator reads both JSONL files from `-ad-block-dir` (default `upstream/records/217_heidai`).

For each match, the highest priority wins. In descending order these are important exception, important block, normal exception and normal block. A domain suffix matches the name itself and its descendants. An exception suppresses an upstream rejection and allows subsequent policy checks. IPv4 conflicts are resolved before subtracting rejected addresses from lower-priority ranges. See [coverage and clipping](../../docs/architecture.md#coverage-and-clipping).

Cosmetic rules, scriptlets, URL paths, wildcards, request context, browser-only modifiers, plain keywords, IPv6 and port-specific patterns cannot be imported as host-wide matches. See the [DNS report](217_heidai/ad_block_dns_import.json) and [filter report](217_heidai/ad_block_filter_import.json) for current import and exclusion totals.

## Tool releases

The Mihomo `Prerelease-Alpha` tag is updated in place, so the sync job selects the single standard Linux AMD64 asset (`mihomo-linux-amd64-alpha-<commit>.gz`, excluding `compatible` and `v1`/`v2`/`v3` variants) and records `alpha-<commit>` together with its SHA-256 digest. Missing, ambiguous or unverified assets stop the workflow. Run `jq -L tools/release_check -ne -f tools/release_check/release_test.jq` to check release selection offline.

The source check compares the recorded Mihomo Alpha version, asset name and digest with its GitHub release. It rejects ambiguous JSON responses, trailing data and responses larger than 4 MiB. If the moving Mihomo Alpha tag no longer contains the recorded asset, the source check stops and a fresh snapshot sync is required.

The [release checker](../../tools/release_check/main.go) verifies the downloaded SHA-256 before decompressing the gzip payload to `work/mihomo/mihomo`. The destination path must be new. An invalid gzip trailer or oversized payload stops installation.
