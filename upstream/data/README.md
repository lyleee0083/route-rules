# Upstream snapshots

This directory stores the latest raw inputs used by the scheduled rule build. GitHub Actions checks them daily at 00:00 China Standard Time (16:00 UTC) and commits changed snapshots to the `sing-box` branch. The same downloaded bytes are used for that run's output, and Git history preserves previous versions.

| Path | Source | Contents |
| --- | --- | --- |
| `217heidai/adblocksingbox.srs` | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box Rule 13 reject rules |
| `clang/all_cn.txt` | [Clang IPNetDB](https://ispip.clang.cn/all_cn.txt) | China IPv4 CIDRs |
| `clang/all_cn_apnic.txt` | [Clang APNIC](https://ispip.clang.cn/all_cn_apnic.txt) | China IPv4 CIDRs |
| `loyalsoldier/geosite.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoSite categories |
| `loyalsoldier/geoip.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoIP categories |
| `aethersailor/Custom_Clash_Full.ini` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Category/source index used for change review |
| `aethersailor/rule/*` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Six mapped MRS/YAML payloads used in rule generation |

The mapped Aethersailor rule data is attributed to Aethersailor and identified by GitHub as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). This project converts selected inputs to sing-box matchers, normalizes and deduplicates them, applies its fixed action priority, and compiles SRS output. Adapted Aethersailor rule data is shared under CC BY-SA 4.0.

These are source snapshots, not generated SRS outputs. Build intermediates remain temporary, and the downloadable build Artifact contains only the runtime JSON and non-empty SRS files.
