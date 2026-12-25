# Project handoff

## Checkout and verification

The latest verified code revision is `ddb6f8bcdeaf0e71167369fd5e14e1af5c370c0c` on `sing-box`. [Actions run 179](https://github.com/lyleee0083/route-rules/actions/runs/51722168035) completed all four jobs successfully and built that revision without a new snapshot commit.

The [runtime artifact](https://github.com/lyleee0083/route-rules/actions/runs/51722168035/artifacts/17824120737) is named `route_rules_ddb6f8bcdeaf0e71167369fd5e14e1af5c370c0c_build_51722168035_1`. Its ZIP SHA-256 is `15cdaa28f40e11bce1f8faac2a0c5b508cc05bde31fe5e9a246fc59a09aad64f`. The archive contains 11 nonempty SRS files, one configuration and three notice files. The configuration references match the SRS files. The Geo and index review artifacts were also downloaded and their SHA-256 digests verified. The index report found no semantic changes.

The current changes validate Clang snapshots as IPv4 CIDR lines, enforce the public outbound placeholders and options, and verify both tool release assets against GitHub metadata. Regression tests cover private text, modified outbound options and release mismatches. Candidate snapshots must pass the same runtime build and artifact checks as the committed build before the write-enabled job can publish them. The notices identify Clang as the source for this project's non-commercial public distribution and retain the IPNetDB and APNIC provenance notes.

Go tests, vet, snapshot and policy checks, and a temporary integration build passed locally. The source check also passed against live GitHub release metadata. Local outputs are for testing only. Device operation and recovery remain unverified.

## Build and review

The active branch is `sing-box`. Use the [build workflow](../.github/workflows/build.yml) and [Actions history](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) to identify the build revision. Push and scheduled runs can commit updated snapshots before compiling, so use the source SHA in the artifact name. Download the runtime artifact with the pattern `route_rules_<source SHA>_build_<run ID>_<attempt>`.

Pull requests build from committed records with read-only permissions. The sync job reviews candidate Loyalsoldier geodata and the Aethersailor index, verifies source provenance and privacy checks, and validates the complete runtime artifact before the write-enabled job can publish snapshots. Review the reports before accepting new baselines. See [upstream mapping](../upstream/README.md) and the [record manifest](../upstream/records/README.md).

## Invariants

- [Custom rules](custom_rules.md) precede every upstream rule. Custom actions use reject > direct > proxy across all matcher types. Upstream rules use domain > IP > port with the same action order inside each family. DNS and routing share domain sets. Destination port 123 is custom direct, after DNS hijacking, the global IPv6 guard, and custom rejects. DNS answers `AAAA` queries locally with empty `NOERROR` before policy matching.
- The [runtime template](runtime_configuration.md) uses native TUN DNS and a loopback Dashboard. Keep private nodes and platform overrides in local copies.
- The build validates the rendered template, sanitized examples, every non-empty SRS and its references. Project-authored code, configuration, documentation and custom rules use GPL-2.0 under [`LICENSE`](../LICENSE). The [upstream notice](../upstream_notice.md) covers third-party data attribution and terms; those terms remain separate.
