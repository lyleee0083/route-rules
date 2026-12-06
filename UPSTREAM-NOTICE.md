# Upstream rule data notice

The merged reject ruleset incorporates the full sing-box rules published by [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters). Its upstream sources, update policy, and license are described in that repository. The upstream repository identifies its license as GPL-3.0; a copy is retained at [`LICENSES/217heidai-adblockfilters-LICENSE.txt`](LICENSES/217heidai-adblockfilters-LICENSE.txt).

The build downloads the upstream Rule 12 sing-box JSON source, normalizes and deduplicates its matcher values, removes upstream entries fully covered by higher-priority custom rules, and compiles the remaining upstream reject rules into SRS with sing-box 1.12.0. Custom reject/direct/proxy rules are emitted in the generated config and take precedence over the upstream list. Rule 12 is the source JSON representation; Rule 13 is the upstream binary SRS representation.

The generated `custom-rules.json`, `reject-rules.json`, and `reject-rules.srs` are available in the **Artifacts** section of each successful GitHub Actions run. Scheduled runs occur every eight hours; artifacts are retained for 30 days. The repository does not publish generated files to a separate branch.

The upstream's included lists may carry additional source-specific terms. Review the upstream's current notices before redistributing or modifying generated rule data.
