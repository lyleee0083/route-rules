# Upstream rule data notice

## Project-authored material

Project-authored code, configuration, documentation and the rules written in [`custom/rules.json`](custom/rules.json) are licensed under GPL-2.0; see the repository [`LICENSE`](LICENSE). This license does not replace or change the terms of upstream snapshots, normalized or derived records, imported rule data, or other third-party material described below. Each third-party component retains its applicable terms.

GitHub-hosted projects are fetched from GitHub's official raw or release URLs. Non-GitHub publishers are fetched from their own official source domains. The Aethersailor index retains its declared CDN URL for change monitoring, while its six payload downloads use the mapped GitHub raw URLs below.

## Reject source

- Project: [`217heidai/adblockfilters`](https://github.com/217heidai/adblockfilters)
- Inputs: [`adblockdns.txt`](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdns.txt) and [`adblockfilters.txt`](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilters.txt).
- Use: retain byte-for-byte source snapshots, normalize supported host-wide domain and IPv4 rules, then compile effective reject rule providers for Mihomo. Normal exceptions are represented as separate exception layers excluded from matching block layers. Important blocks override normal exceptions, and important exceptions override blocks. Custom policy takes precedence at runtime.
- Scope: cosmetic, scriptlet, URL/path, wildcard, request-context, browser-only, and IPv6 rules are counted in source import reports and omitted from TUN rule providers. IPv4 addresses become `/32` matchers. The importer does not convert port-specific patterns or produce a reject-port set. See [normalized record handling](upstream/records/README.md#adblock-text-records) for exact counts and replay checks.
- License: upstream identifies GPL-3.0; its identical license text is retained once at [`licenses/gpl_3.0.txt`](licenses/gpl_3.0.txt), which also applies to Loyalsoldier's source below.

## China IPv4 direct sources

- Clang IPNetDB list: [`https://ispip.clang.cn/all_cn.txt`](https://ispip.clang.cn/all_cn.txt)
- Clang APNIC list: [`https://ispip.clang.cn/all_cn_apnic.txt`](https://ispip.clang.cn/all_cn_apnic.txt)
- Use: merge and deduplicate IPv4 CIDR matchers with the mapped DIRECT sources, omit ranges covered by custom rules or upstream reject IPs, then include them in `upstream_direct_ip.mrs`.
- Non-commercial use: this project uses the Clang lists to produce publicly distributed, non-commercial IPv4 routing rules. This statement does not grant third-party rights or change the GPL-2.0 license for project-authored material.
- Provenance: [Clang](https://ispip.clang.cn/) publishes both lists. It states that the lists are generated from IPNetDB and APNIC databases. Its page does not state separate licensing terms. Permission to redistribute the lists or transformed outputs has not been independently verified.

Clang publishes the following warning.

> The data can be used for most applications but do not use data for mission-critical or in systems that require absolute accuracy. Use of data is entirely at your own risk.

### IPNetDB attribution and terms

Internet information provided by [IPNetDB.com](https://ipnetdb.com/).

IPNetDB specifies attribution for displays of its data and [CC BY-NC-ND 4.0 for non-commercial use](https://ipnetdb.com/#licencing). Commercial applications require a commercial license. The [CC license](https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode.en) does not permit sharing adapted material under that license alone. Whether the transformed lists and MRS outputs require additional permission depends on the applicable rights and the changes made.

### APNIC attribution and terms

APNIC is identified as a source by Clang. See the [APNIC RIR statistics specification](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) for public access and data interpretation. The specification does not state a blanket redistribution license. If the source includes APNIC WHOIS data, the [APNIC WHOIS acceptable use agreement](https://www.apnic.net/manage-ip/using-whois/bulk-access/copyright/) restricts copying and bulk redistribution. Confirm the source and applicable permissions before redistributing derived data.

## Aethersailor sources and index monitoring

- Index: [`Custom_Clash_Full.ini`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini)
- Purpose: identify upstream rule categories, source references, and original target groups for change review. The index does not determine this repository's actions.
- Fixed action map: [`upstream/aether_sailor_policy_map.json`](upstream/aether_sailor_policy_map.json). It preserves the maintainer's explicit DIRECT/PROXY choices.
- License and attribution: GitHub identifies this project as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The Aethersailor rule data imported below is attributed to [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules); this repository normalizes and merges the selected data into Mihomo rule providers. Adapted Aethersailor rule data remains subject to CC BY-SA 4.0.
- The index declares jsDelivr mirrors for Aethersailor payloads. `downloads` in the fixed map points those declarations to the same files on GitHub's `raw.githubusercontent.com` origin; the monitor still compares the index's original declarations.
- [Index review](upstream/README.md#index-changes) describes how the monitor handles changes.
- Imported payloads:
  - DIRECT domain: [`Custom_Direct_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Domain.mrs)
  - DIRECT classical IP/ports: [`Custom_Direct_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Classical_IP.yaml)
  - DIRECT Steam CDN domains/IPs: [`Steam_CDN_Classical.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Steam_CDN_Classical.yaml)
  - DIRECT non-standard destination ports: [`Custom_Port_Direct.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Port_Direct.yaml)
  - PROXY domain: [`Custom_Proxy_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Domain.mrs)
  - PROXY classical IP: [`Custom_Proxy_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Classical_IP.yaml)
- Mapped MRS domain files are converted to text with Mihomo; classical YAML files are parsed into canonical matcher records. All selected categories and files enter the mapped DIRECT/PROXY sets, then are deduplicated and clipped by priority before compilation.
- The importer omits IPv6 prefixes from build inputs and applies the [port exclusions](upstream/README.md#review) to `Custom_Port_Direct`. See the [runtime policy](docs/runtime_configuration.md#route-order-and-domain-association) for the resulting fallback.

## Loyalsoldier GeoSite and GeoIP

- Project: [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
- GeoSite data: [`geosite.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat)
- GeoIP data: [`geoip.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat)
- Use: retain all categories and import the selections listed in the fixed Aethersailor action map. GeoSite domain types become `domain`, `domain_suffix`, `domain_keyword`, or `domain_regex`; GeoIP entries become IPv4 CIDRs. IPv6 CIDRs are discarded by policy.
- Both files come from [one release](upstream/data/loyal_soldier/release.json). See [Geo policy and review](upstream/README.md#loyalsoldier-release-and-policy).
- License: upstream identifies GPL-3.0; see the shared [`licenses/gpl_3.0.txt`](licenses/gpl_3.0.txt) copy.

## Transformation tools and Go dependencies

- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases): the verified Alpha CLI converts mapped Aethersailor MRS files to text, compiles generated `domain` and `ipcidr` provider inputs into binary `.mrs` files, decompiles packaged `.mrs` files during verification and tests the public outbound examples and rendered runtime YAML via `mihomo -t`. See [tool selection](upstream/records/README.md#tool-releases) and the [record manifest](upstream/records/manifest.json) for the verified version, release digest and upstream data commits. The CLI does not ship in the runtime artifact.
- [klauspost/compress](https://github.com/klauspost/compress): used by the Go MRS reader for Zstandard decoding. The dependency version and checksums are recorded in `go.mod` and `go.sum`. Licensed under [BSD-3-Clause](https://github.com/klauspost/compress/blob/v1.21.0/LICENSE).
- [yaml/go-yaml (`go.yaml.in/yaml/v4`)](https://github.com/yaml/go-yaml): used for strict YAML loading (unique keys, known fields, single document) and deterministic YAML rendering. The dependency version and checksums are recorded in `go.mod` and `go.sum`. Licensed under [Apache-2.0](https://github.com/yaml/go-yaml/blob/v4.0.0/LICENSE).

The standalone package carries [runtime notices](licenses/artifact_notice.md) and license copies so attribution remains available without a checkout.
