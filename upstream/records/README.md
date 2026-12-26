# Normalized upstream records

`upstream/data/` keeps the exact raw upstream snapshots for provenance and future reprocessing. `upstream/records/` stores stable, readable records generated from those snapshots. The daily and push-triggered sync flow regenerates both; when raw snapshots or records change, the bot commits them together. The build job verifies the manifest and reads upstream build inputs only from the committed records.

## Record layout

- `217_heidai/ad_block_sing_box.json`: Rule 13 SRS (rule-set version 3) decompiled by the sing-box version recorded in the manifest.
- `clang/*.txt`: normalized, masked, sorted, deduplicated IPv4 CIDR lines.
- `loyal_soldier/geo_site.jsonl`: every GeoSite category matcher, one JSON object per line, including category, matcher type, value, and enabled attributes.
- `loyal_soldier/geo_ip.jsonl`: every GeoIP category CIDR, one JSON object per line. IPv4 and IPv6 source entries are retained even though runtime policy may exclude IPv6.
- `loyal_soldier/geo_data_content_snapshot.json` records the release, category totals, effective selection fingerprints and exclusion counts. The [Geo review](../README.md) checks these values against the retained DAT files.
- `aether_sailor/index.json`: canonical semantic index declarations; comments, ordering, formatting, and polling intervals are excluded.
- `aether_sailor/rules/*.json`: each mapped MRS/YAML source converted to canonical matcher records. Record filenames use lowercase underscore-separated words derived from the source stem; raw snapshot filenames are mapped to upstream names in the [snapshot provenance table](../data/README.md). These are source records; the separate `build/*.json` records apply the existing runtime exclusions, such as excluded destination ports and IPv6 policy.
- `build/*.json`: normalized upstream matcher aggregates consumed by the final rule merge.

JSONL rows are sorted and deduplicated. Each row is a complete source data record, so Git diffs show changed categories and matcher values instead of only a binary snapshot hash.

## Manifest and integrity

`manifest.json` records the SHA-256 and size of every retained raw snapshot and normalized data record, maps each upstream snapshot to its record paths, and records the sing-box and Mihomo versions and release-asset SHA-256 digests. It also records the full GitHub commits used for the adblock and Aethersailor snapshots. The workflow verifies each tool archive against the digest returned by the matching GitHub release before extracting or executing it. The manifest has no generation timestamp, so identical inputs and tool versions produce no noise. Directory documentation is excluded from the snapshot hashes.

Git preserves the original line endings under each provider directory in `upstream/data/`. The workflow tests the Git filters with a CRLF sample before publishing snapshots.

The sync job generates `manifest.json` only after all records are written. The build job runs `go run ./cmd/snapshot_records -check` before compiling. It also checks the snapshots against their recorded GitHub commits and release digests with `go run ./tools/source_check`, which requires GitHub API access. Set `GH_TOKEN` for authenticated requests when needed. Changes to files or their digests, missing records and unlisted records stop the build until the manifest matches.

Both generation and verification replay the two Clang lists from raw snapshots and compare their normalized IPv4 records byte for byte. Each list must contain IPv4 prefixes and may contain blank lines. Comments and other text are rejected so that unused raw content cannot be published. The adblock and mapped Aethersailor rule records must contain matchers, with exactly one matcher kind per rule. The build also decompiles the committed adblock SRS using the verified sing-box release and runs `go run ./cmd/snapshot_records -check -check-adblock-json work/ad_block_sing_box.json` to compare the canonical result with the committed record. The sync job performs the same comparison before publication. These checks apply to required inputs. A derived policy group can still be empty after filtering. Repository-generated rule and build records use rule-set version 2.

`go run ./tools/provider_check` independently decodes the retained Aethersailor domain MRS files and compares their matchers with the committed records. The workflow runs it against both candidates and committed snapshots. The Go tests also replay the classical YAML records. The MRS reader uses `github.com/klauspost/compress` for bounded Zstandard decoding and rejects unsupported trie formats.

The sync job selects the latest published sing-box `vX.Y.Z-beta.N` prerelease by publication time across all release pages. It records `X.Y.Z-beta.N`. The Mihomo `Prerelease-Alpha` tag is updated in place, so the manifest records the `alpha-<commit>` version from the Linux AMD64 compatible asset name. Missing, ambiguous or unverified assets stop the workflow. Run `jq -L tools/release_check -ne -f tools/release_check/release_test.jq` to check release selection offline.

The source check compares both recorded tool versions, asset names and digests with their GitHub releases. It rejects ambiguous JSON responses, trailing data and responses larger than 4 MiB. If the moving Mihomo Alpha tag no longer contains the recorded asset, the source check stops and a fresh snapshot sync is required.

The [release checker](../../tools/release_check/main.go) verifies the downloaded SHA-256 before decompressing either tool. It checks the versioned sing-box directory, the compiler and any license or Cronet library entries. Only the compiler is written to `work/sing_box/sing_box`. The Mihomo gzip payload is written to `work/mihomo`. Both paths must be new. An unexpected archive layout requires review.

## Updating

The sync job downloads raw sources, converts them into the records above, and checks the candidate Geo data and index against their accepted baselines. It verifies provenance, scans for common credential formats, and builds and validates the complete runtime artifact before passing snapshots and records to the [publication checks](../../docs/architecture.md#publication-checks). The build replays the two DAT files and the adblock SRS for verification and uses the committed records for the merge.

Raw snapshots remain available under `upstream/data/`. If a converter changes the records while the raw source is unchanged, the tool-version change and record diff make that transformation change visible.
