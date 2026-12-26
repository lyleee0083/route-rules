# Upstream snapshots

This directory stores retained raw upstream snapshots, not the build inputs. GitHub Actions downloads upstream data daily at 00:00 China Standard Time (16:00 UTC), transforms it into readable per-source records under `../records/`, and commits both together when either changes. The audit replays the two DAT files. The rule merge uses committed records. Git history preserves both raw snapshots and their converted records.

| Path | Source | Contents |
| --- | --- | --- |
| `217_heidai/ad_block_sing_box.srs` | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box Rule 13 reject rules |
| `clang/all_cn.txt` | [Clang list 1](https://ispip.clang.cn/all_cn.txt) | China IPv4 CIDRs |
| `clang/all_cn_apnic.txt` | [Clang list 2](https://ispip.clang.cn/all_cn_apnic.txt) | China IPv4 CIDRs |
| `loyal_soldier/geo_site.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoSite categories |
| `loyal_soldier/geo_ip.dat` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoIP categories |
| `loyal_soldier/release.json` | Loyalsoldier release metadata | Release tag and published SHA-256 digests for the two DAT files |
| `aether_sailor/custom_clash_full.ini` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Category/source index used for change review |
| `aether_sailor/rule/*` | [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | Six mapped MRS/YAML payloads used in rule generation |

The mapped Aethersailor rule data is attributed to Aethersailor and identified by GitHub as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). This project converts selected inputs to sing-box matchers, normalizes and deduplicates them, applies its fixed action priority, and compiles SRS output. Adapted Aethersailor rule data is shared under CC BY-SA 4.0.

The build keeps intermediate files separate from these snapshots. The downloadable runtime artifact contains the rendered JSON and nonempty SRS files under `config/`, plus attribution and license files under `notices/`.

Stored filenames use lowercase underscores. The exact upstream filenames remain in the fixed policy, release metadata and the provenance table below. The Loyalsoldier release metadata is generated from the GitHub release response and the DAT files are verified against its asset digests. Raw file contents are unchanged.

| Stored path | Upstream filename |
| --- | --- |
| `217_heidai/ad_block_sing_box.srs` | `adblocksingbox.srs` |
| `aether_sailor/custom_clash_full.ini` | `Custom_Clash_Full.ini` |
| `loyal_soldier/geo_site.dat` | `geosite.dat` |
| `loyal_soldier/geo_ip.dat` | `geoip.dat` |
| `aether_sailor/rule/custom_direct_domain.mrs` | `Custom_Direct_Domain.mrs` |
| `aether_sailor/rule/custom_proxy_domain.mrs` | `Custom_Proxy_Domain.mrs` |
| `aether_sailor/rule/custom_port_direct.yaml` | `Custom_Port_Direct.yaml` |
| `aether_sailor/rule/custom_proxy_classical_ip.yaml` | `Custom_Proxy_Classical_IP.yaml` |
| `aether_sailor/rule/custom_direct_classical_ip.yaml` | `Custom_Direct_Classical_IP.yaml` |
| `aether_sailor/rule/steam_cdn_classical.yaml` | `Steam_CDN_Classical.yaml` |
