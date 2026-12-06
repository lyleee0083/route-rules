# Upstream rule data notice

Reject matching data is sourced from the full sing-box JSON feed published by [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters). The upstream repository identifies its license as GPL-3.0; a copy is retained at [`LICENSES/217heidai-adblockfilters-LICENSE.txt`](LICENSES/217heidai-adblockfilters-LICENSE.txt). The JSON source is downloaded for build-time normalization, deduplication, precedence filtering, and compilation. The published runtime rule file is `reject-rules.srs`.

China IPv4 direct ranges are merged from [IPNetDB all_cn.txt](https://ispip.clang.cn/all_cn.txt) and [APNIC all_cn_apnic.txt](https://ispip.clang.cn/all_cn_apnic.txt), then published as `direct-cn.srs`. The two sources are deduplicated and ranges shadowed by higher-priority reject/custom rules are omitted.

Each successful GitHub Actions run uploads `runtime-rules.json` and five matcher-only SRS files as an Artifact retained for 30 days. Temporary JSON source rule sets are not uploaded. Builds use the latest stable sing-box release to compile SRS. No generated `dist` branch or command-line binaries are published.

Review upstream notices and source terms before redistributing or modifying generated rule data.
