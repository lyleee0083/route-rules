# Upstream snapshots

This directory stores retained raw upstream snapshots, not the build inputs. GitHub Actions downloads upstream data daily at 00:00 China Standard Time (16:00 UTC), transforms it into readable per-source records under `../records/`, and commits both together when either changes. The build job reads only the committed records. Git history preserves both raw snapshots and their converted records.

| Path | Source | Contents |
| --- | --- | --- |
| `217heidai/adblocksingbox.srs` | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box Rule 13 reject rules |
| `clang/all_cn.txt` | [Clang IPNetDB](https://ispip.clang.cn/all_cn.txt) | China IPv4 CIDRs |
| `clang/all_cn_apnic.txt` | [Clang APNIC](https://ispip.clang.cn/all_cn_apnic.txt) | China IPv4 CIDRs |
| `loyalsoldier/geosite.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoSite categories |
| `loyalsoldier/geoip.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoIP categories |
| `loyalsoldier/geodata-content-snapshot.json` | Loyalsoldier artifacts and mapped policy | Release tag, artifact checksums, and per-category content fingerprints for GeoSite and GeoIP |
| `v2fly/geosite-include-snapshot.json` | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | All reachable include directives under mapped GeoSite categories, with source commit |
| `aethersailor/Custom_Clash_Full.ini` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Category/source index used for change review |
| `aethersailor/rule/*` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Six mapped MRS/YAML payloads used in rule generation |

The mapped Aethersailor rule data is attributed to Aethersailor and identified by GitHub as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). This project converts selected inputs to sing-box matchers, normalizes and deduplicates them, applies its fixed action priority, and compiles SRS output. Adapted Aethersailor rule data is shared under CC BY-SA 4.0.

The GeoSite include relationship snapshot is derived from the V2Fly domain-list-community category files, distributed under MIT; see [`../../LICENSES/v2fly-domain-list-community-LICENSE.txt`](../../LICENSES/v2fly-domain-list-community-LICENSE.txt). The Loyalsoldier content snapshot fingerprints the final mapped category data from the published `.dat` files; it is not a copy of their source lists.

These are source snapshots, not generated SRS outputs. Build intermediates remain temporary, and the downloadable build Artifact contains only the runtime JSON and non-empty SRS files.
