# Upstream rule data notice

## Project-authored material

Project-authored code, configuration, documentation and the rules written in [`custom/rules.json`](custom/rules.json) are licensed under GPL-2.0; see the repository [`LICENSE`](LICENSE). This license does not replace or change the terms of upstream snapshots, normalized or derived records, imported rule data, or other third-party material described below. Each third-party component retains its applicable terms.

GitHub-hosted projects are fetched from GitHub's official raw or release URLs. Non-GitHub publishers are fetched from their own official source domains. The Aethersailor index retains its declared CDN URL for change monitoring, while its six payload downloads use the mapped GitHub raw URLs below.

## Reject source

- Project: [`217heidai/adblockfilters`](https://github.com/217heidai/adblockfilters)
- Build input (sing-box SRS / Rule 13): [`https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs`](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs)
- Use: decompile with the official sing-box CLI to temporary JSON, normalize and deduplicate matchers, remove matchers covered by custom rules, then split the remaining matchers by type. DNS and routing share `upstream_reject_domain.srs`. Upstream reject runs first within each upstream matcher family.
- License: upstream identifies GPL-3.0; its identical license text is retained once at [`licenses/gpl_3.0.txt`](licenses/gpl_3.0.txt), which also applies to Loyalsoldier's source below.

## China IPv4 direct sources

- Clang IPNetDB list: [`https://ispip.clang.cn/all_cn.txt`](https://ispip.clang.cn/all_cn.txt)
- Clang APNIC list: [`https://ispip.clang.cn/all_cn_apnic.txt`](https://ispip.clang.cn/all_cn_apnic.txt)
- Use: merge and deduplicate IPv4 CIDR matchers with the mapped DIRECT sources, omit ranges covered by custom rules or upstream reject IPs, then include them in `upstream_direct_ip.srs`.
- Non-commercial use: this project uses the Clang lists to produce publicly distributed, non-commercial IPv4 routing rules. This statement does not grant third-party rights or change the GPL-2.0 license for project-authored material.
- Provenance: [Clang](https://ispip.clang.cn/) publishes both lists. It states that the lists are generated from IPNetDB and APNIC databases. Its page does not state separate licensing terms. Permission to redistribute the lists or transformed outputs has not been independently verified.

Clang publishes the following warning.

> The data can be used for most applications but do not use data for mission-critical or in systems that require absolute accuracy. Use of data is entirely at your own risk.

### IPNetDB attribution and terms

Internet information provided by [IPNetDB.com](https://ipnetdb.com/).

IPNetDB specifies attribution for displays of its data and [CC BY-NC-ND 4.0 for non-commercial use](https://ipnetdb.com/#licencing). Commercial applications require a commercial license. The [CC license](https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode.en) does not permit sharing adapted material under that license alone. Whether the transformed lists and SRS outputs require additional permission depends on the applicable rights and the changes made.

### APNIC attribution and terms

APNIC is identified as a source by Clang. See the [APNIC RIR statistics specification](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) for public access and data interpretation. The specification does not state a blanket redistribution license. If the source includes APNIC WHOIS data, the [APNIC WHOIS acceptable use agreement](https://www.apnic.net/manage-ip/using-whois/bulk-access/copyright/) restricts copying and bulk redistribution. Confirm the source and applicable permissions before redistributing derived data.

## Aethersailor sources and index monitoring

- Index: [`Custom_Clash_Full.ini`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini)
- Purpose: identify upstream rule categories, source references, and original target groups for change review. The index does not determine this repository's actions.
- Fixed action map: [`upstream/aether_sailor_policy_map.json`](upstream/aether_sailor_policy_map.json). It preserves the maintainer's explicit DIRECT/PROXY choices. Custom actions run before upstream domains, IPs and ports. Each upstream family uses reject > direct > proxy.
- License and attribution: GitHub identifies this project as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The Aethersailor rule data imported below is attributed to [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules); this repository converts and merges the selected data into sing-box matchers. Adapted Aethersailor rule data remains subject to CC BY-SA 4.0.
- The index declares jsDelivr mirrors for Aethersailor payloads. `downloads` in the fixed map points those declarations to the same files on GitHub's `raw.githubusercontent.com` origin; the monitor still compares the index's original declarations.
- Accepted semantic baseline: [`upstream/aether_sailor_index_manifest.json`](upstream/aether_sailor_index_manifest.json). Formatting, comments, ordering, and polling intervals are ignored. Changes to categories, URLs, or target groups produce a report and hold the build for review.
- Imported payloads:
  - DIRECT domain: [`Custom_Direct_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Domain.mrs)
  - DIRECT classical IP/ports: [`Custom_Direct_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Classical_IP.yaml)
  - DIRECT Steam CDN domains/IPs: [`Steam_CDN_Classical.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Steam_CDN_Classical.yaml)
  - DIRECT non-standard destination ports: [`Custom_Port_Direct.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Port_Direct.yaml)
  - PROXY domain: [`Custom_Proxy_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Domain.mrs)
  - PROXY classical IP: [`Custom_Proxy_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Classical_IP.yaml)
- Mapped MRS domain files are converted to text with Mihomo; classical YAML files are parsed into sing-box matchers. All selected categories and files enter the mapped DIRECT/PROXY sets, then are deduplicated and clipped by priority before compilation.
- Direct sources include domain matchers, IPv4 CIDRs, source/destination ports, Steam CDN domain/IP entries, and non-standard destination port ranges. Proxy sources include domain matchers and IPv4 CIDRs. All IPv6 CIDRs from upstream sources are discarded; only the runtime template's global `::/0` reject remains. `upstream_direct_port.srs` retains `Custom_Port_Direct` as a fallback after all upstream domain and IP rules and before `route.final`. Broad non-standard destination-port ranges from `Custom_Port_Direct` exclude 53, 80, 443, 3478, and 19302, even if a future upstream range includes them. Explicit port rules from other providers retain their own values.

## Loyalsoldier GeoSite and GeoIP

- Project: [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
- GeoSite data: [`geosite.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat)
- GeoIP data: [`geoip.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat)
- Use: retain all categories and import the selections listed in the fixed Aethersailor action map. GeoSite domain types become `domain`, `domain_suffix`, `domain_keyword`, or `domain_regex`; GeoIP entries become IPv4 CIDRs. IPv6 CIDRs are discarded by policy.
- Both files come from [one release](upstream/data/loyal_soldier/release.json). The workflow verifies their published checksums and release asset digests. The [Geo audit](upstream/README.md) checks all source records, mapped content, exclusions, actual coverage and build inputs against those files.
- License: upstream identifies GPL-3.0; see the shared [`licenses/gpl_3.0.txt`](licenses/gpl_3.0.txt) copy.

## Transformation tools

- [SagerNet/sing-box](https://github.com/SagerNet/sing-box/releases): the CLI decompiles the 217heidai SRS input and compiles the final SRS files.
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases): the CLI converts the mapped Aethersailor MRS files to text.
- The sync job selects the most recently published numbered sing-box Beta and the current commit-specific build from [Mihomo Prerelease-Alpha](https://github.com/MetaCubeX/mihomo/releases/tag/Prerelease-Alpha) for Linux AMD64, verifies their SHA-256 digests from the matching GitHub release metadata before execution, and records the versions and digests in [`upstream/records/manifest.json`](upstream/records/manifest.json). These tools are build inputs and are not included in the downloadable Artifact.
- The Go MRS reader uses [klauspost/compress](https://github.com/klauspost/compress) for Zstandard decoding. The dependency version and checksums are recorded in `go.mod` and `go.sum`. The dependency is licensed under [BSD-3-Clause](https://github.com/klauspost/compress/blob/v1.21.0/LICENSE).
- The sync resolves the adblock and Aethersailor branches to full commits before fetching snapshots. The [record manifest](upstream/records/manifest.json) records those revisions.

## Build and outputs

Pull requests build from committed [records](upstream/records/). Pushes to `sing-box`, manual runs on that branch and daily runs at 16:00 UTC refresh [snapshots](upstream/data/) and records together. The build verifies their manifest and the two review baselines before merging the committed records with [custom rules](custom/rules.json).

Each successful build publishes the rendered template and up to 18 SRS files for 30 days. Each source and action has separate domain, IP and port sets. DNS and connection routing share the domain files. Empty sets and their references are omitted. The template assigns all actions. The artifact includes the [runtime notices](licenses/artifact_notice.md) and license copies under `notices/`. It excludes intermediate data, binaries and personal settings.
