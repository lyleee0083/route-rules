# sing-box rules build plan and current design

## Goal

Maintain a sanitized runtime template and a rule build pipeline on the `sing-box` branch. The runtime JSON is edited manually and documents TUN, DNS, outbounds, SRS references, and the route action assigned to each set. SRS files provide matcher data only.

## Build inputs

- `custom/rules.json`: repository-maintained custom policy input. Actions uses it to group matcher conditions.
- `217heidai/adblockfilters` Rule 13 sing-box SRS: <https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs>. Actions decompiles it with sing-box into temporary JSON before merging.
- China IPv4 direct lists: <https://ispip.clang.cn/all_cn.txt> and <https://ispip.clang.cn/all_cn_apnic.txt>.
- Aethersailor rule index: <https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini>. The workflow monitors category, source URL, and original target-group changes. Six mapped MRS/YAML payloads are downloaded for merging; Mihomo converts MRS to text.
- Loyalsoldier GeoSite/GeoIP DAT files: <https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat> and <https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat>. Raw DAT files are retained as snapshots. Every category and matcher is converted to line-oriented JSONL records; the build selects categories from the manual mapping.

## Fixed manual mapping and index review

`upstream/aethersailor-policy-map.json` holds the maintainer's fixed DIRECT/PROXY mapping. It is not inferred from or overridden by index target groups. `upstream/aethersailor-index-manifest.json` stores the accepted semantic baseline. Each workflow compares categories, sources, and target groups. Comments, ordering, formatting, and refresh intervals do not trigger review. Semantic changes or unmapped sources produce a report and stop the build until the baseline or manual mapping is deliberately updated.

Changes to rule data do not change the fixed action mapping. When the index mapping is unchanged and all sources remain mapped, the workflow merges and deduplicates data by priority and rebuilds outputs.

## Build outputs

Actions runs daily, on pushes, and on manual dispatch. It downloads upstream snapshots, converts them into source-specific records in a read-only job, and commits both from a separate write-enabled job when either changes. The build verifies the record manifest and reads matcher data from committed records; the build job does not parse raw snapshots. It compiles only non-empty matcher sets into SRS files and uploads them with the manually maintained runtime template. The Artifact contains six upstream-only SRS files grouped by purpose and action, plus up to six custom reject/direct/proxy priority SRS files. DNS SRS files contain domain matchers only. DNS reject queries return `REFUSED`; direct queries use AliDNS; proxy queries use Cloudflare. Empty sets and their runtime references are omitted. The final Artifact check validates runtime configuration, DNS, cache settings, sniffing, priority, IPv6, matcher uniqueness, and every file reference. Temporary JSON sources are not uploaded. Build and review artifacts are retained for 30 days; the temporary upstream handoff artifact is retained for 1 day. The project does not publish a `dist` branch or command-line binaries. The official sing-box CLI compiles SRS files.

The sync job verifies the sing-box and Mihomo release assets against SHA-256 digests from the matching GitHub release metadata. Their exact versions and digests are recorded in `upstream/records/manifest.json`. The build job verifies the recorded sing-box digest again before compiling final SRS files.

## Route order

The global IPv6 `::/0` reject rule comes first. Next, custom reject/direct/proxy rules run before upstream reject/direct/proxy rules. DNS uses the same two-layer order. Custom rules therefore take priority over upstream rules; the validator checks action uniqueness within each layer, both reference orders, and complete SRS references. GeoSite proxy-child exceptions overlapping direct parents remain only in intermediate audit JSON and are omitted from the upstream proxy SRS. Custom and upstream SRS files remain separate. Before building, upstream sets are clipped by custom matchers, and custom/upstream action priority is validated. Unmatched traffic falls through to the runtime template's `PROXY` final action. China IPv4 lists are merged into `route-upstream-direct`. Source rules are normalized, deduplicated by action, and clipped by higher-priority matchers. CIDR and port-range overlaps are split. Domain intersections that cannot be represented safely stop import. Empty rule sets are omitted.

IPv6 CIDRs from upstream GeoIP and classical IP rules are discarded; only the runtime template's first global `::/0` reject rule remains. Broad direct destination-port ranges exclude ports 53, 80, 443, 3478, and 19302.

The TUN uses native mode to set system-interface DNS to `172.19.0.2`. Only port 53 queries to that address enter the sing-box DNS module; queries to other DNS addresses are not redirected. Final reject domains return `REFUSED` from the DNS module. Direct domain queries use AliDNS DoH with the default direct dial. Proxy and unclassified queries use Cloudflare DoH through `PROXY`. With `dns.reverse_mapping` enabled, the same DNS domain rules route connections before IP rules. Unclassified domains fall back to `PROXY`; only literal IP connections with no domain association proceed to IP CIDR classification.

## Local configuration

Personal subscriptions, node selection, and real credentials are not part of the public repository. Copy the runtime template and edit a local copy as needed. This public repository does not include a personal subscription generator.

For the current audit and next action, see the [project handoff](PROJECT_HANDOFF.md).
