# Project handoff

## Checkout and verification

The review started on `sing-box` at `2ec160875f30a1ebbc99e8bd549aa4e25ece2765`. [Actions run 178](https://github.com/lyleee0083/route-rules/actions/runs/51707302046) successfully built that baseline after syncing snapshots from a push at `8405b35cd987310c7e88c11fe239e4ea6e61240c`. Its runtime artifact contained 11 SRS files, one configuration and three notice files. The artifact SHA-256 was `f0361c3c057f2dacb44bb5c57d6246a237da11668cbada7c8f31e804c210f264`.

The current changes verify pinned GitHub blobs and release digests, replay MRS records, reject unsupported subdomain-only patterns, derive destination port exclusions from policy, and check snapshots for common credentials. Candidate snapshots must pass the same runtime build and artifact checks as the committed build before the write-enabled job can publish them. Provider paths use underscore-separated names. The notices identify Clang as the source for this project's non-commercial public distribution and retain the IPNetDB and APNIC provenance notes.

Local tests and static checks passed with Go 1.27.5. A temporary integration test used the recorded, digest-verified sing-box release and validated 11 SRS files. Local outputs are for testing only. The commit containing this handoff still needs a successful GitHub Actions run. Review the Geo and index reports and verify the artifact name and digest from that run. Clang redistribution rights remain independently unverified. Device operation and recovery remain unverified.

## Build and review

The active branch is `sing-box`. Use the [build workflow](../.github/workflows/build.yml) and [Actions history](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) to identify the build revision. Push and scheduled runs can commit updated snapshots before compiling, so use the source SHA in the artifact name. Download the runtime artifact with the pattern `route_rules_<source SHA>_build_<run ID>_<attempt>`.

Pull requests build from committed records with read-only permissions. The sync job reviews candidate Loyalsoldier geodata and the Aethersailor index, verifies source provenance and privacy checks, and validates the complete runtime artifact before the write-enabled job can publish snapshots. Review the reports before accepting new baselines. See [upstream mapping](../upstream/README.md) and the [record manifest](../upstream/records/README.md).

## Invariants

- [Custom rules](custom_rules.md) precede every upstream rule. Custom actions use reject > direct > proxy across all matcher types. Upstream rules use domain > IP > port with the same action order inside each family. DNS and routing share domain sets. Destination port 123 is custom direct, after DNS hijacking, the global IPv6 guard, and custom rejects. DNS answers `AAAA` queries locally with empty `NOERROR` before policy matching.
- The [runtime template](runtime_configuration.md) uses native TUN DNS and a loopback Dashboard. Keep private nodes and platform overrides in local copies.
- The build validates the rendered template, sanitized examples, every non-empty SRS and its references. Project-authored code, configuration, documentation and custom rules use GPL-2.0 under [`LICENSE`](../LICENSE). The [upstream notice](../upstream_notice.md) covers third-party data attribution and terms; those terms remain separate.
