# Snapshot provenance

Preserve each download byte for byte, including line endings. The [source notice](../../upstream_notice.md) identifies publishers, download URLs, attribution and redistribution terms. The [record manifest](../records/manifest.json) pins revisions and digests and maps these snapshots to [normalized records](../records/README.md).

| Stored path | Upstream filename |
| --- | --- |
| `217_heidai/ad_block_dns.txt` | `adblockdns.txt` |
| `217_heidai/ad_block_filters.txt` | `adblockfilters.txt` |
| `aether_sailor/custom_clash_full.ini` | `Custom_Clash_Full.ini` |
| `clang/all_cn.txt` | `all_cn.txt` |
| `clang/all_cn_apnic.txt` | `all_cn_apnic.txt` |
| `loyal_soldier/geo_site.dat` | `geosite.dat` |
| `loyal_soldier/geo_ip.dat` | `geoip.dat` |
| `aether_sailor/rule/custom_direct_domain.mrs` | `Custom_Direct_Domain.mrs` |
| `aether_sailor/rule/custom_proxy_domain.mrs` | `Custom_Proxy_Domain.mrs` |
| `aether_sailor/rule/custom_port_direct.yaml` | `Custom_Port_Direct.yaml` |
| `aether_sailor/rule/custom_proxy_classical_ip.yaml` | `Custom_Proxy_Classical_IP.yaml` |
| `aether_sailor/rule/custom_direct_classical_ip.yaml` | `Custom_Direct_Classical_IP.yaml` |
| `aether_sailor/rule/steam_cdn_classical.yaml` | `Steam_CDN_Classical.yaml` |

The sync job generates [`loyal_soldier/release.json`](loyal_soldier/release.json) from the release metadata for both DAT files. It records the shared release tag and the two published SHA-256 digests.
