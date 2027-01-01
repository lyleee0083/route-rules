# Runtime artifact notices

The runtime configuration and project-authored rules are distributed under GPL-2.0. The license is included in `project_gpl_2.0.txt`. The compiled rule providers also contain data from the sources below.

- [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) provides the reject rules under GPL-3.0. The license is included in `gpl_3.0.txt`.
- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) provides GeoSite and GeoIP data under GPL-3.0. The license is included in `gpl_3.0.txt`.
- [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) provides rule data under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The adapted Aethersailor data remains under CC BY-SA 4.0.
- [Clang IPNetDB list](https://ispip.clang.cn/all_cn.txt) and [Clang APNIC list](https://ispip.clang.cn/all_cn_apnic.txt) provide China IPv4 lists. This project uses these lists to produce publicly distributed, non-commercial IPv4 routing rules.

## Clang data warning and attribution

Clang publishes the following warning on its [source homepage](https://ispip.clang.cn/).

> The data can be used for most applications but do not use data for mission-critical or in systems that require absolute accuracy. Use of data is entirely at your own risk.

Clang does not state separate licensing terms for these lists on its source page. Permission to redistribute the lists or transformed outputs has not been verified. See the [source and permission notes](https://github.com/lyleee0083/route-rules/blob/mihomo/upstream_notice.md#china-ipv4-direct-sources) before redistribution.

These statements do not grant third-party rights or change the GPL-2.0 license for project-authored material.

## Transformations

The project converts, normalizes, filters, and combines the selected data into matcher-only Mihomo rule providers (binary `.mrs` and classical `.yaml`). Route actions are assigned in the accompanying YAML configuration. Source attribution, policy mappings, and transformation details are available in the [repository notice](https://github.com/lyleee0083/route-rules/blob/mihomo/upstream_notice.md).
