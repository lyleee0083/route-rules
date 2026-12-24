# Project handoff

## Build and review

The active branch is `sing-box`. Use the [build workflow](../.github/workflows/build.yml) and [Actions history](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) to identify the build revision. Push and scheduled runs can commit updated snapshots before compiling, so use the source SHA in the artifact name. Download the runtime artifact with the pattern `route-rules-<source SHA>-build-<run ID>-<attempt>`.

Pull requests build from committed records with read-only permissions. For upstream changes, review the Loyalsoldier geodata and Aethersailor index reports before accepting new baselines. See [upstream mapping](../upstream/README.md) and the [record manifest](../upstream/records/README.md).

## Invariants

- [Custom rules](custom_rules.md) precede every upstream rule. Custom actions use reject > direct > proxy across all matcher types. Upstream rules use domain > IP > port with the same action order inside each family. DNS and routing share domain sets. Destination port 123 is custom direct, after DNS hijacking, the global IPv6 guard, and custom rejects. DNS answers `AAAA` queries locally with empty `NOERROR` before policy matching.
- The [runtime template](runtime_configuration.md) uses native TUN DNS and a loopback Dashboard. Keep private nodes and platform overrides in local copies.
- The build validates the rendered template, sanitized examples, every non-empty SRS and its references. Project-authored code, configuration, documentation and custom rules use GPL-2.0 under [`LICENSE`](../LICENSE). The [upstream notice](../upstream_notice.md) covers third-party data attribution and terms; those terms remain separate.
