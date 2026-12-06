# Upstream rule data notice

The merged reject ruleset incorporates the full sing-box rules published by [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters). Its upstream sources, update policy, and license are described in that repository. The upstream repository identifies its license as GPL-3.0; a copy is retained at [`LICENSES/217heidai-adblockfilters-LICENSE.txt`](LICENSES/217heidai-adblockfilters-LICENSE.txt).

The build downloads the upstream Rule 12 sing-box JSON source, merges it with this repository's custom reject rules, removes duplicate matcher values, and compiles one combined SRS ruleset with sing-box 1.12.0. Rule 12 is the source JSON representation; the generated and published output is binary SRS.

The generated merged ruleset is published to the [`dist` branch](https://github.com/lyleee0083/route-rules/tree/dist) every eight hours and whenever rule or generator inputs change. It is available at:

```text
https://raw.githubusercontent.com/lyleee0083/route-rules/dist/reject-rules.srs
```

The upstream's included lists may carry additional source-specific terms. Review the upstream's current notices before redistributing or modifying generated rule data.
