# Custom settings

| Setting | Value |
| --- | --- |
| sing-box compatibility target | Each GitHub Actions run resolves the official latest stable release. The selected release asset is checked against its GitHub SHA-256 digest and recorded in the data manifest. |
| Reject source | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters), Rule 13 sing-box SRS; decompiled with sing-box before merging. |
| Reject SRS URL | <https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs> |
| China IPv4 direct sources | [Clang IPNetDB `all_cn.txt`](https://ispip.clang.cn/all_cn.txt); [Clang APNIC `all_cn_apnic.txt`](https://ispip.clang.cn/all_cn_apnic.txt) |
| GeoSite/GeoIP source | [Loyalsoldier `geosite.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) and [`geoip.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat); only categories in the fixed manual mapping are imported. |
| GeoSite category includes | When a parent category recursively includes another separately mapped category, the child's contribution is removed from the parent's effective matchers. The child's remaining matchers are kept under its fixed action unless covered by a higher-priority rule. A computable intersection between a direct parent and a proxy child is recorded in audit JSON and does not change the final `reject > direct > proxy` order. |
| GeoSite include review | The sync job builds and commits a relationship snapshot from `v2fly/domain-list-community`. The build compares only the committed snapshot with the accepted baseline and exclusion mapping. Relationship changes or mapping mismatches produce a report and stop the build. |
| Aethersailor source | The [index](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini) and its six mapped MRS/YAML files. Mihomo converts MRS; the YAML subset is parsed directly. |
| Custom rule priority | `reject > direct > proxy`; custom rules as a whole take precedence over upstream rules. |
| Upstream rule order | Aggregate groups use `reject > direct` (including deferred GeoSite direct parents) `> proxy`. GeoSite parent/child exceptions remain in intermediate audit JSON. If a matcher overlaps both direct and proxy, direct wins. Custom reject/direct/proxy priority sets run before aggregate upstream groups. Unresolvable custom domain intersections stop the build. China IPv4 lists are included in direct. |
| Default action | `PROXY` |
| DNS | The TUN uses native system DNS at `172.19.0.2`; only queries sent to port 53 at that address enter sing-box DNS. Reverse mapping associates resolved IPs with domains, and reject/direct/proxy domain routing runs before IP CIDR rules. Unclassified domains use `PROXY`. Reject queries return `REFUSED`; direct queries use AliDNS DoH with the default direct dial; proxy and unclassified queries use Cloudflare DoH through `PROXY`. Application-owned DoH/DoT follows ordinary route rules. |
| Automatic build | Push, manual dispatch, and daily at 00:00 China Standard Time (16:00 UTC). The workflow first prepares upstream snapshots, commits them through a separate write-enabled job, then builds from the committed records. Build and review artifacts are retained for 30 days; the temporary upstream handoff artifact is retained for 1 day. |

## File responsibilities

- `config/sing-box.runtime.template.json` is the manually maintained full runtime template. It defines rule-set references, route actions, DNS, TUN, and sanitized outbound examples.
- The six upstream matcher-only SRS files are `route-upstream-{reject,direct,proxy}.srs` and `dns-upstream-{reject,direct,proxy}.srs`. Up to six custom priority SRS files cover reject/direct/proxy actions. Custom priority sets precede aggregate upstream action groups. China IPv4, Aethersailor, and mapped DAT categories enter upstream route sets. DNS SRS files contain domain matchers only; upstream DNS SRS files contain upstream domains only. Empty groups are omitted, and Actions removes their references from the delivered runtime configuration.
- `custom/rules.json` is the repository-maintained policy input, not a runtime rule file. Downloaded upstream data and merged intermediate files stay in the Actions workspace and are not uploaded as an Artifact.
- A personal subscription configuration generator is outside this public repository. Personal nodes are maintained by editing a local copy manually.

The global IPv6 `::/0` reject rule stays first in the runtime route rules. No other IPv6 CIDR is retained. The two China IPv4 sources are merged and deduplicated; CIDRs covered by higher-priority rules are removed from the direct SRS. See [Custom routing rules](custom-rules.md), [Runtime configuration](sing-box-runtime.md), and [Upstream sources and licenses](../UPSTREAM-NOTICE.md).
