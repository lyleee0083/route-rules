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

Follow the [sync job](../../.github/workflows/build.yml) for verified downloads, conversion and provenance arguments. Export the index first. Then run `go run ./cmd/upstream_import -records-dir upstream/records` to write the provider records and both aggregates directly to their final locations. The importer requires an explicit destination. Run `go run ./cmd/snapshot_records` with verified tool and source metadata to normalize both adblock text files and the Clang records, then write the manifest. Both Clang lists come from the `clang/` subdirectory of `-data-dir`.

For a local replay, use a fresh directory under `work/` for both commands' `-records-dir` and point the index export's `-record` at `aether_sailor/index.json` inside it. Remove the old importer output flag, snapshot import directory and individual Clang path overrides from local scripts.

## Rule format

The [decoder](../../internal/rule_set/source.go) accepts a scalar or list from sing-box. Each leaf rule must contain exactly one matcher kind. Logical rules preserve conjunctions, disjunctions and inversions, so exception conditions remain intact. Empty matcher lists, nulls and omitted `rules` arrays fail validation. Adblock and mapped provider inputs require nonempty records. Derived groups may use an explicit empty array. The [writer](../../internal/rule_set/sets.go) emits version 2 with one array per kind, sorting single ports numerically and strings lexically.

## Manifest and integrity

`manifest.json` records the SHA-256 and size of every retained raw snapshot and normalized data record, maps each upstream snapshot to its record paths, and records the sing-box and Mihomo versions and release-asset SHA-256 digests. It also records the full GitHub commits used for the adblock and Aethersailor snapshots. The manifest has no generation timestamp, so identical inputs and tool versions produce no noise. Directory documentation is excluded from the snapshot hashes.

The sync job generates `manifest.json` only after all records are written. The build job runs `go run ./cmd/snapshot_records -check` before compiling. It also checks the snapshots against their recorded GitHub commits and release digests with `go run ./tools/source_check`, which requires GitHub API access. Set `GH_TOKEN` for authenticated requests when needed. Changes to files or their digests, missing records and unlisted records stop the build until the manifest matches.

Both generation and verification replay the adblock parser and the two Clang lists from raw snapshots, then compare normalized records byte for byte. The adblock parser imports host-wide domain and IPv4 rules. IPv4 addresses become `/32` CIDRs. It applies exact `$badfilter` directives across both files, deduplicates within each source record, and preserves exceptions and `$important` priority metadata. The route generator encodes normal exceptions as logical exclusions, lets important blocks override normal exceptions, and lets important exceptions override all blocks. It excludes higher-priority repository matchers from upstream reject rules.

Cosmetic and scriptlet rules, URL/path or wildcard patterns, request-context and browser-only modifiers, unsupported plain keyword rules, and IPv6 rules are reported and skipped. These rules cannot be represented as accurate domain-wide TUN matches. The current pinned snapshots import 224,425 records from `adblockdns.txt` and one record from `adblockfilters.txt`; the report JSON contains the category counts. The DNS source contributes 224,176 domain blocks, 195 domain exceptions and 54 IPv4 blocks. The filter source contributes one important domain exception. No port matcher is generated.

The output checker decompiles the final domain and IP SRS files and compares their logical rule trees with the exact compiler input, so exception handling cannot silently flatten into independent allow/block entries.

`go run ./tools/provider_check` independently decodes the retained Aethersailor domain MRS files and compares their matchers with the committed records. The workflow runs it against both candidates and committed snapshots. The Go tests also replay the classical YAML records. The MRS reader uses `github.com/klauspost/compress` for bounded Zstandard decoding and rejects unsupported trie formats.

## Tool releases

The sync job selects the latest published sing-box `vX.Y.Z-beta.N` prerelease by publication time across all release pages. It records `X.Y.Z-beta.N`. The Mihomo `Prerelease-Alpha` tag is updated in place, so the manifest records the `alpha-<commit>` version from the Linux AMD64 compatible asset name. Missing, ambiguous or unverified assets stop the workflow. Run `jq -L tools/release_check -ne -f tools/release_check/release_test.jq` to check release selection offline.

The source check compares both recorded tool versions, asset names and digests with their GitHub releases. It rejects ambiguous JSON responses, trailing data and responses larger than 4 MiB. If the moving Mihomo Alpha tag no longer contains the recorded asset, the source check stops and a fresh snapshot sync is required.

The [release checker](../../tools/release_check/main.go) verifies the downloaded SHA-256 before decompressing either tool. It checks the versioned sing-box directory, the compiler and any license or Cronet library entries. Only the compiler is written to `work/sing_box/sing_box`. The Mihomo gzip payload is written to `work/mihomo`. Both paths must be new. An unexpected archive layout requires review.
