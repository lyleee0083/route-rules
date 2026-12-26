# Project handoff

## Current state

Updated 2026-12-26 UTC. The active branch is `sing-box`. Start with the [repository instructions](../AGENTS.md) and the [acceptance checklist](rules/checklist.md). The [build workflow](../.github/workflows/build.yml) validates release downloads, snapshot ZIP contents, staged Git blobs, the published tree and the final checkout. See [publication checks](architecture.md#publication-checks).

For the latest [Actions run](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml), verify all required jobs and match the source SHA in `route_rules_<source SHA>_build_<run ID>_<attempt>` to the actual build checkout. The synchronization job can advance the branch after the triggering push. Verify the ZIP digest and [runtime files](runtime_configuration.md#files-and-local-use) before use. Device operation and recovery remain unverified.

## Local verification

The audit used `cbfe5b7d6b63cae11cffe60421bcf44bf5a60dde` as its comparison baseline. Rerun the [local checks](../README.md#本地检查) after snapshot or tool changes. If Geo coverage or the source index changes, inspect the [review reports](../upstream/README.md#review) before accepting any baseline update.

- On Linux AMD64 with Go 1.27.5, `go mod verify`, `go vet ./...` and the [local checks](../README.md#本地检查) passed. All 20 packages passed with no skipped tests. The index retained 63 declarations. The Geo audit verified release `202612252203` with 56 selectors, 63 boundaries and 356 directional coverage relationships.
- `go run ./tools/source_check` verified eight pinned GitHub snapshots, two DAT files and both tool releases. Replaying the retained inputs with the [recorded tools](../upstream/records/manifest.json) reproduced all 15 data records and the manifest byte for byte.
- Temporary integration tests compared the baseline with the working tree. All 18 compiler inputs and 15 runtime files matched by name, mode and SHA-256. The runtime package contained 11 nonempty SRS files, one configuration and three notices.
- A disposable checkout exercised the workflow's snapshot validation and commit steps with both changed and unchanged inputs. The changed tree matched the baseline tree, unchanged input produced no commit, and incorrect archive digests and checkout revisions were rejected. The test had no publication remote.

## Invariants

- [Custom rules](custom_rules.md) precede every upstream rule. Custom actions use reject > direct > proxy across all matcher types. Upstream rules use domain > IP > port with the same action order inside each family. DNS and routing share domain sets. Destination port 123 is custom direct, after DNS hijacking, the global IPv6 guard, and custom rejects. DNS answers `AAAA` queries locally with empty `NOERROR` before policy matching.
- The [runtime template](runtime_configuration.md) uses native TUN DNS and a loopback Dashboard. Keep private nodes and platform overrides in local copies.
- The build validates the rendered template, sanitized examples, every non-empty SRS and its references. Project-authored code, configuration, documentation and custom rules use GPL-2.0 under [`LICENSE`](../LICENSE). The [upstream notice](../upstream_notice.md) covers third-party data attribution and terms; those terms remain separate.
