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

Both commands use the verified compiler at `work/sing_box/sing_box` by default. Supply `-sing-box` to both commands when the verified executable is elsewhere. Offline manifest checks do not execute the compiler.

For a local replay, use a fresh directory under `work/` for both commands' `-records-dir` and point the index export's `-record` at `aether_sailor/index.json` inside it.

## Rule format

Each sync asks the verified Beta for its current JSON rule-set version. The [probe](../../internal/rule_set/source.go) runs `rule-set upgrade stdin` on a synthetic version 1 port rule because the command skips newer inputs. The probe must return a single JSON document with a valid version of at least 5. Failure stops the sync. The importer writes this version to every provider and aggregate record. Manifest generation probes independently and checks all eight records before storing `rule_set_version` in [manifest.json](manifest.json).

The [generator](../../cmd/route_rules/) uses the recorded version for every compiler input. The [output checker](../../tools/output_check/) compares that version with the verified compiler's current format. The [SRS writer](../../cmd/compile_rules/main.go) passes the current format directly to the official library. The checker requires the same version in the source and decompiled output, then compares all matchers and logical conditions. For example, source version 5 requires binary version 5 even when a rule contains only a port.

The [decoder](../../internal/rule_set/source.go) accepts a scalar or list from sing-box. Each leaf rule must contain exactly one matcher kind. Logical rules preserve conjunctions, disjunctions and inversions, so exception conditions remain intact. Empty matcher lists, nulls and omitted `rules` arrays fail validation. Adblock and mapped provider inputs require nonempty records. Derived groups may use an explicit empty array. The [writer](../../internal/rule_set/sets.go) uses the recorded source version with one array per kind, sorting single ports numerically and strings lexically.

## Manifest and integrity

`manifest.json` records the SHA-256 and size of every retained raw snapshot and normalized data record, maps each upstream snapshot to its record paths, and records the sing-box and Mihomo versions and release-asset SHA-256 digests. It also records the full GitHub commits used for the adblock and Aethersailor snapshots. The manifest has no generation timestamp, so identical inputs and tool versions produce no noise. Directory documentation is excluded from the snapshot hashes.

The sync job generates `manifest.json` only after all records are written. The build job runs `go run ./cmd/snapshot_records -check` before compiling. It also checks the snapshots against their recorded GitHub commits and release digests with `go run ./tools/source_check`, which requires GitHub API access. Set `GH_TOKEN` for authenticated requests when needed. Changes to files or their digests, missing records and unlisted records stop the build until the manifest matches.

Both generation and verification replay the adblock parser and the two Clang lists from raw snapshots, then compare normalized records byte for byte.

`go run ./tools/provider_check` replays every mapped provider snapshot and compares the canonical JSON byte for byte before publication and again on the build commit. It independently decodes MRS domain tries with bounded Zstandard decompression and reuses the [classical YAML parser](../../internal/provider/classical.go) for the other payloads. These comparisons cover complete records before build-only IPv6 and port filtering.

The mapped MRS files support exact names and inclusive suffixes. Use the pinned Mihomo conversion output directly. For example, a suffix is written as `+.example.org`. Typed text such as `DOMAIN-SUFFIX,example.org` is rejected in MRS conversion output. The classical YAML format still uses typed entries.

## Adblock text records

The [parser](../../internal/ad_block/parse.go) reads both files at the same Git revision. Both headers must declare the same nonempty version. The parser checks the DNS block and exception totals separately and counts all filter rules, including unsupported browser rules. It checks these totals before deduplication and cross-file cancellation. A missing or repeated required declaration, count mismatch or unsupported DNS line stops the import. Review any upstream format change against both original files before updating the parser.

It normalizes ASCII host names, including underscores, and represents individual IPv4 addresses as `/32` prefixes. It applies exact `$badfilter` directives across both files and removes duplicate records within each input. The route generator reads both JSONL files from `-ad-block-dir` (default `upstream/records/217_heidai`).

For each match, the highest priority wins. In descending order these are important exception, important block, normal exception and normal block. A domain suffix matches the name itself and its descendants. An exception suppresses an upstream rejection and allows subsequent policy checks. IPv4 conflicts are resolved before subtracting rejected addresses from lower-priority ranges. See [coverage and clipping](../../docs/architecture.md#coverage-and-clipping).

Cosmetic rules, scriptlets, URL paths, wildcards, request context, browser-only modifiers, plain keywords, IPv6 and port-specific patterns cannot be imported as host-wide matches. See the [DNS report](217_heidai/ad_block_dns_import.json) and [filter report](217_heidai/ad_block_filter_import.json) for current import and exclusion totals.

## Tool releases

The sync job selects the latest published sing-box `vX.Y.Z-beta.N` prerelease by publication time across all release pages. It records `X.Y.Z-beta.N`. The Mihomo `Prerelease-Alpha` tag is updated in place, so the manifest records the `alpha-<commit>` version from the Linux AMD64 compatible asset name. Missing, ambiguous or unverified assets stop the workflow. Run `jq -L tools/release_check -ne -f tools/release_check/release_test.jq` to check release selection offline.

The source check compares both recorded tool versions, asset names and digests with their GitHub releases. It rejects ambiguous JSON responses, trailing data and responses larger than 4 MiB. If the moving Mihomo Alpha tag no longer contains the recorded asset, the source check stops and a fresh snapshot sync is required.

The [release checker](../../tools/release_check/main.go) verifies the downloaded SHA-256 before decompressing either tool. It checks the versioned sing-box directory, the compiler and any license or Cronet library entries. Only the compiler is written to `work/sing_box/sing_box`. The Mihomo gzip payload is written to `work/mihomo`. Both paths must be new. An unexpected archive layout requires review.
