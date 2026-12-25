# Project handoff

## Checkout and verification

The 2026-12-25 review started on `sing-box` at `c878446a9aa898ac977a0fcaff4e730a4e4dfc9e`. The review fixes were checked again after syncing the snapshots at `94342de`.

Go tests and vet passed with Go 1.27.5. The snapshot manifest, adblock replay, index and Geo checks passed. A local integration check compiled 11 nonempty rule sets with the recorded sing-box release, then passed the configuration and artifact checks. The updated GitHub Actions workflow had not yet run for these changes at the time of review.

After the changes are committed through the normal review process, run the [build workflow](../.github/workflows/build.yml) and verify the artifact for that source revision. Review any candidate Geo or index reports before accepting a new baseline. The source channel and redistribution permissions for Clang-derived data remain unverified. See the [upstream notice](../upstream_notice.md#china-ipv4-direct-sources) before public distribution.

## Build and review

The active branch is `sing-box`. Use the [build workflow](../.github/workflows/build.yml) and [Actions history](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) to identify the build revision. Push and scheduled runs can commit updated snapshots before compiling, so use the source SHA in the artifact name. Download the runtime artifact with the pattern `route_rules_<source SHA>_build_<run ID>_<attempt>`.

Pull requests build from committed records with read-only permissions. The sync job reviews candidate Loyalsoldier geodata and the Aethersailor index before the write-enabled job can publish snapshots. Review the reports before accepting new baselines. See [upstream mapping](../upstream/README.md) and the [record manifest](../upstream/records/README.md).

## Invariants

- [Custom rules](custom_rules.md) precede every upstream rule. Custom actions use reject > direct > proxy across all matcher types. Upstream rules use domain > IP > port with the same action order inside each family. DNS and routing share domain sets. Destination port 123 is custom direct, after DNS hijacking, the global IPv6 guard, and custom rejects. DNS answers `AAAA` queries locally with empty `NOERROR` before policy matching.
- The [runtime template](runtime_configuration.md) uses native TUN DNS and a loopback Dashboard. Keep private nodes and platform overrides in local copies.
- The build validates the rendered template, sanitized examples, every non-empty SRS and its references. Project-authored code, configuration, documentation and custom rules use GPL-2.0 under [`LICENSE`](../LICENSE). The [upstream notice](../upstream_notice.md) covers third-party data attribution and terms; those terms remain separate.
