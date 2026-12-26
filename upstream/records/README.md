# Normalized upstream records

These records are reproducible from the [retained snapshots](../data/README.md). The merge consumes the committed build records, Clang lists and decompiled adblock rules. Per-source records allow independent [policy review](../README.md#review).

## Record layout

- `217_heidai/ad_block_sing_box.json`: Rule 13 SRS (rule-set version 3) decompiled by the pinned sing-box compiler.
- `clang/*.txt`: normalized, masked, sorted, deduplicated IPv4 CIDR lines.
- `loyal_soldier/geo_site.jsonl`: every GeoSite category matcher, one JSON object per line, including category, matcher type, value, and enabled attributes.
- `loyal_soldier/geo_ip.jsonl`: every GeoIP category CIDR, one JSON object per line. IPv4 and IPv6 source entries are retained even though runtime policy may exclude IPv6.
- `loyal_soldier/geo_data_content_snapshot.json` records the release, category totals, effective selection fingerprints and exclusion counts. The [Geo review](../README.md) checks these values against the retained DAT files.
- `aether_sailor/index.json`: canonical [index declarations](../README.md#index-changes).
- `aether_sailor/rules/*.json`: each mapped MRS/YAML source converted to canonical matcher records. The importer writes the full record before excluding IPv6 and filtering destination ports for the build.
- `build/*.json`: normalized upstream matcher aggregates consumed by the final rule merge.

JSONL rows are sorted and deduplicated. Each row is a complete source data record, so Git diffs show changed categories and matcher values instead of only a binary snapshot hash.

## Generating records

Follow the [sync job](../../.github/workflows/build.yml) for verified downloads, conversion and provenance arguments. Export the index first. Then run `go run ./cmd/upstream_import -records-dir upstream/records` to write the provider records and both aggregates directly to their final locations. The importer requires an explicit destination. Run `go run ./cmd/snapshot_records` with the verified tool and source metadata to normalize adblock and Clang records and write the manifest. Both Clang lists come from the `clang/` subdirectory of `-data-dir`.

For a local replay, use a fresh directory under `work/` for both commands' `-records-dir` and point the index export's `-record` at `aether_sailor/index.json` inside it. Remove the old importer output flag, snapshot import directory and individual Clang path overrides from local scripts.

## Rule format

The [decoder](../../internal/rule_set/source.go) accepts a scalar or list from sing-box. Each rule must contain exactly one matcher kind. Separating a compound condition could broaden the match. Empty matcher lists, nulls and omitted `rules` arrays fail validation. Adblock and mapped provider inputs require nonempty records. Derived groups may use an explicit empty array. The [writer](../../internal/rule_set/sets.go) emits version 2 with one array per kind, sorting single ports numerically and strings lexically.

## Manifest and integrity

`manifest.json` records the SHA-256 and size of every retained raw snapshot and normalized data record, maps each upstream snapshot to its record paths, and records the sing-box and Mihomo versions and release-asset SHA-256 digests. It also records the full GitHub commits used for the adblock and Aethersailor snapshots. The manifest has no generation timestamp, so identical inputs and tool versions produce no noise. Directory documentation is excluded from the snapshot hashes.

The sync job generates `manifest.json` only after all records are written. The build job runs `go run ./cmd/snapshot_records -check` before compiling. It also checks the snapshots against their recorded GitHub commits and release digests with `go run ./tools/source_check`, which requires GitHub API access. Set `GH_TOKEN` for authenticated requests when needed. Changes to files or their digests, missing records and unlisted records stop the build until the manifest matches.

Both generation and verification replay the two Clang lists from raw snapshots and compare their normalized IPv4 records byte for byte. Each list must contain IPv4 prefixes and may contain blank lines. Comments and other text are rejected so that unused raw content cannot be published. The build also decompiles the committed adblock SRS using the verified sing-box release and runs `go run ./cmd/snapshot_records -check -check-adblock-json work/ad_block_sing_box.json` to compare the canonical result with the committed record.

`go run ./tools/provider_check` independently decodes the retained Aethersailor domain MRS files and compares their matchers with the committed records. The workflow runs it against both candidates and committed snapshots. The Go tests also replay the classical YAML records. The MRS reader uses `github.com/klauspost/compress` for bounded Zstandard decoding and rejects unsupported trie formats.

## Tool releases

The sync job selects the latest published sing-box `vX.Y.Z-beta.N` prerelease by publication time across all release pages. It records `X.Y.Z-beta.N`. The Mihomo `Prerelease-Alpha` tag is updated in place, so the manifest records the `alpha-<commit>` version from the Linux AMD64 compatible asset name. Missing, ambiguous or unverified assets stop the workflow. Run `jq -L tools/release_check -ne -f tools/release_check/release_test.jq` to check release selection offline.

The source check compares both recorded tool versions, asset names and digests with their GitHub releases. It rejects ambiguous JSON responses, trailing data and responses larger than 4 MiB. If the moving Mihomo Alpha tag no longer contains the recorded asset, the source check stops and a fresh snapshot sync is required.

The [release checker](../../tools/release_check/main.go) verifies the downloaded SHA-256 before decompressing either tool. It checks the versioned sing-box directory, the compiler and any license or Cronet library entries. Only the compiler is written to `work/sing_box/sing_box`. The Mihomo gzip payload is written to `work/mihomo`. Both paths must be new. An unexpected archive layout requires review.
