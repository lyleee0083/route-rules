# Runtime artifact notices

The runtime configuration and project-authored rules are distributed under GPL-2.0. The license is included in `project_gpl_2.0.txt`. The compiled rule sets also contain data from the sources below.

- [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) provides the reject rules under GPL-3.0. The license is included in `gpl_3.0.txt`.
- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) provides GeoSite and GeoIP data under GPL-3.0. The license is included in `gpl_3.0.txt`.
- [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) provides rule data under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The adapted Aethersailor data remains under CC BY-SA 4.0.
- [Clang IPNetDB](https://ispip.clang.cn/all_cn.txt) and [Clang APNIC](https://ispip.clang.cn/all_cn_apnic.txt) provide China IPv4 lists. This project uses these lists and their derivatives for non-commercial purposes only.

## Clang data warning and attribution

Clang publishes the following warning on its [source homepage](https://ispip.clang.cn/).

> The data can be used for most applications but do not use data for mission-critical or in systems that require absolute accuracy. Use of data is entirely at your own risk.

Internet information provided by [IPNetDB.com](https://ipnetdb.com/). [IPNetDB's terms](https://ipnetdb.com/#licencing) specify attribution and CC BY-NC-ND 4.0 for non-commercial use. Commercial applications require a commercial license. The [CC license](https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode.en) limits sharing adapted material.

APNIC is a source identified by Clang. See the [APNIC RIR statistics specification](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) for public access and interpretation. It does not state a blanket redistribution license. The [APNIC WHOIS agreement](https://www.apnic.net/manage-ip/using-whois/bulk-access/copyright/) applies if WHOIS data is used and restricts copying and bulk redistribution. The exact APNIC input channel and permissions for transformed outputs remain unverified. See the [source and permission notes](https://github.com/lyleee0083/route-rules/blob/sing-box/upstream_notice.md#china-ipv4-direct-sources) before redistribution.

These statements do not grant third-party rights or change the GPL-2.0 license for project-authored material.

## Transformations

The project converts, normalizes, filters, and combines the selected data into matcher-only sing-box rule sets. Route actions are assigned in the accompanying configuration. Source attribution, policy mappings, and transformation details are available in the [repository notice](https://github.com/lyleee0083/route-rules/blob/sing-box/upstream_notice.md).
