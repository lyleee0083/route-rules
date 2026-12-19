# Upstream rule data notice

GitHub-hosted projects are fetched from GitHub's official raw or release URLs. Non-GitHub publishers are fetched from their own official source domains. The Aethersailor index retains its declared CDN URL for change monitoring, while its six payload downloads use the mapped GitHub raw URLs below.

## Reject source

- Project: [`217heidai/adblockfilters`](https://github.com/217heidai/adblockfilters)
- Build input (sing-box SRS / Rule 13): [`https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs`](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs)
- Use: decompile with the official sing-box CLI to temporary JSON, normalize and deduplicate matchers, remove entries duplicated by custom reject matchers, then merge the residual reject matchers into `route-upstream-reject.srs`. Reject rules from either source precede every direct and proxy rule.
- License: upstream identifies GPL-3.0; its identical license text is retained once at [`licenses/gpl-3.0.txt`](licenses/gpl-3.0.txt), which also applies to Loyalsoldier's source below.

## China IPv4 direct sources

- Clang IPNetDB list: [`https://ispip.clang.cn/all_cn.txt`](https://ispip.clang.cn/all_cn.txt)
- Clang APNIC list: [`https://ispip.clang.cn/all_cn_apnic.txt`](https://ispip.clang.cn/all_cn_apnic.txt)
- Use: merge and deduplicate IPv4 CIDR matchers with the mapped DIRECT sources, omit ranges covered by any reject rule, then include them in `route-upstream-direct.srs`.
- Accuracy note: the publisher warns that the data may contain errors and is not suitable for use requiring absolute accuracy; see the [source homepage](https://ispip.clang.cn/).
- License and provenance: Clang says these lists are generated from IPNetDB and APNIC data, but its page does not state separate licensing terms. IPNetDB's [published license](https://ipnetdb.com/#licencing) permits non-commercial use with attribution under CC BY-NC-ND 4.0 and requires a commercial license for commercial applications. On 2026-12-15, the repository maintainer confirmed that public redistribution of the Clang-derived lists and converted SRS outputs is authorized. Keep the applicable written permission or license reference with this notice when available.

## Aethersailor sources and index monitoring

- Index: [`Custom_Clash_Full.ini`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini)
- Purpose: identify upstream rule categories, source references, and original target groups for change review. The index does not determine this repository's actions.
- Fixed action map: [`upstream/aethersailor-policy-map.json`](upstream/aethersailor-policy-map.json). It preserves the maintainer's explicit DIRECT/PROXY choices; runtime action priority is globally reject > direct > proxy across custom and upstream sources.
- License and attribution: GitHub identifies this project as [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The Aethersailor rule data imported below is attributed to [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules); this repository converts and merges the selected data into sing-box matchers. Adapted Aethersailor rule data remains subject to CC BY-SA 4.0.
- The index declares jsDelivr mirrors for Aethersailor payloads. `downloads` in the fixed map points those declarations to the same files on GitHub's `raw.githubusercontent.com` origin; the monitor still compares the index's original declarations.
- Accepted semantic baseline: [`upstream/aethersailor-index-manifest.json`](upstream/aethersailor-index-manifest.json). Formatting, comments, ordering, and polling intervals are ignored. Changes to categories, URLs, or target groups produce a report and hold the build for review.
- Imported payloads:
  - DIRECT domain: [`Custom_Direct_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Domain.mrs)
  - DIRECT classical IP/ports: [`Custom_Direct_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Direct_Classical_IP.yaml)
  - DIRECT Steam CDN domains/IPs: [`Steam_CDN_Classical.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Steam_CDN_Classical.yaml)
  - DIRECT non-standard destination ports: [`Custom_Port_Direct.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Port_Direct.yaml)
  - PROXY domain: [`Custom_Proxy_Domain.mrs`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Domain.mrs)
  - PROXY classical IP: [`Custom_Proxy_Classical_IP.yaml`](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/rule/Custom_Proxy_Classical_IP.yaml)
- Mapped MRS domain files are converted to text with Mihomo; classical YAML files are parsed into sing-box matchers. All selected categories and files enter the mapped DIRECT/PROXY sets, then are deduplicated and clipped by priority before compilation.
- Direct sources include domain matchers, IPv4 CIDRs, source/destination ports, Steam CDN domain/IP entries, and non-standard destination port ranges. Proxy sources include domain matchers and IPv4 CIDRs. All IPv6 CIDRs from upstream sources are discarded; only the runtime template's first global `::/0` reject remains. Broad non-standard destination-port ranges exclude 53, 80, 443, 3478, and 19302, even if a future upstream range includes them.

## Loyalsoldier GeoSite and GeoIP

- Project: [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
- GeoSite data: [`geosite.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat)
- GeoIP data: [`geoip.dat`](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat)
- Use: decode only categories listed in the fixed Aethersailor action map. GeoSite domain types become `domain`, `domain_suffix`, `domain_keyword`, or `domain_regex`; GeoIP entries become IPv4 CIDRs. IPv6 CIDRs are discarded by policy.
- Audit: both files are downloaded from one release tag and checked against upstream SHA-256 files. `upstream/data/loyalsoldier/geodata-content-snapshot.json` fingerprints the effective mapped category contents after this project's GeoSite attribute/exclusion and GeoIP IPv4 policies, so changes from Loyalsoldier processing and GeoIP data are visible by category.
- Provenance: the snapshot records current observed source HEADs for V2Fly, Loyalsoldier's builder and source repositories. Loyalsoldier does not publish a complete per-release input revision manifest, so those HEADs are not asserted as the exact commits used to build the tagged artifact.
- License: upstream identifies GPL-3.0; see the shared [`licenses/gpl-3.0.txt`](licenses/gpl-3.0.txt) copy.

## GeoSite include relationship snapshot

- Source: [`v2fly/domain-list-community`](https://github.com/v2fly/domain-list-community), category files under `data/`.
- Snapshot: [`upstream/data/v2fly/geosite-include-snapshot.json`](upstream/data/v2fly/geosite-include-snapshot.json), generated from include paths that connect mapped GeoSite categories.
- Use: compare the committed snapshot with [`upstream/geosite-include-manifest.json`](upstream/geosite-include-manifest.json) and the fixed exclusion map. Relationship additions/removals or path/attribute changes produce a review report and hold the build.
- License: MIT; see [`licenses/v2fly-domain-list-community-license.txt`](licenses/v2fly-domain-list-community-license.txt).

## Transformation tools

- [SagerNet/sing-box](https://github.com/SagerNet/sing-box/releases): the CLI decompiles the 217heidai SRS input and compiles the final SRS files.
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases): the CLI converts the mapped Aethersailor MRS files to text.
- The sync job selects the required Linux AMD64 release assets, verifies their SHA-256 digests from the matching GitHub release metadata before execution, and records the versions and digests in [`upstream/records/manifest.json`](upstream/records/manifest.json). These tools are build inputs and are not included in the downloadable Artifact.

## Build and outputs

GitHub Actions runs on pull requests targeting `sing-box`, pushes to `sing-box`, manual dispatch, and daily at 00:00 China Standard Time (16:00 UTC). Pull requests run the complete build against their committed records with read-only repository permissions; they do not download or publish refreshed upstream snapshots. Push, manual, and scheduled runs download upstream inputs, synchronize and commit changed snapshots under [`upstream/data/`](upstream/data/), then copy those committed files into the build workspace. The GeoSite include review reads the committed relationship snapshot, not a second live download. The workflow decompiles the 217heidai SRS with the latest stable sing-box, converts Aethersailor MRS with Mihomo, decodes mapped Loyalsoldier DAT categories, merges all inputs by fixed priority, and compiles up to six matcher-only SRS files grouped by route/DNS purpose and final action. Each successful run uploads the rendered runtime template and non-empty SRS files as an Artifact retained for 30 days. Empty rule sets and intermediate files are omitted from the Artifact. Custom policy input lives under `custom/`; upstream source snapshots, fixed mappings, and index baseline live under `upstream/`. No command-line binaries or `dist` branch are published.

The template JSON is a runtime configuration maintained in the repository; it is manually edited and contains no personal subscription data. Custom policy input is maintained separately under `custom/`. SRS files contain matchers only; routing actions are defined by the runtime template.
