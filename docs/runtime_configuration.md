# Runtime configuration

## Files and local use

[`config/sing_box_runtime.template.json`](../config/sing_box_runtime.template.json) is the manually maintained, sanitized TUN configuration. [`config/sing_box_outbound_examples.json`](../config/sing_box_outbound_examples.json) demonstrates optional settings beyond the template, including AnyTLS idle sessions and VLESS uTLS. Neither file is generated from personal subscriptions.

After [verifying the download](../README.md#正式构建与下载), copy the rendered configuration together with its SRS files. Replace placeholder nodes in the local copy. Keep subscriptions, node addresses, credentials and certificate data private. Git ignores all local files in `config/` except for the two public files linked above.

The build checks that the rendered template enables logging at `warn` and that every example proxy appears in the `PROXY` selector in the order AnyTLS, Shadowsocks, VLESS. AnyTLS is the initial default. The public configuration checks reject unrecognized fields, including TUN route exclusions or DNS strategies that would change traffic handling before the policy rules run. Keep platform overrides in local copies. Use `debug` temporarily in a local copy to trace routing decisions.

## sing-box Dashboard

The template enables the native sing-box API on `127.0.0.1:9090` and serves the official web dashboard at `http://127.0.0.1:9090/dashboard/`. It uses the top-level `services` array with `type: "api"` and `dashboard: true`. The dashboard archive is downloaded into the `dashboard` directory in the working directory when that directory is empty. The listener is bound to loopback and has no API secret. Selector groups can be changed through the native API. Restart sing-box after changing this service configuration.

## TUN and DNS

The build requires one TUN inbound with both template addresses, `172.19.0.1/30` and `fdfe:dcba:9876::1/126`. The TUN uses `dns_mode: native` and sets the system-interface DNS address to `172.19.0.2`. The route rule hijacks TCP and UDP DNS when a connection targets `172.19.0.2` on port 53. It has no network restriction. Queries sent to other DNS addresses and application-owned DoH/DoT connections follow ordinary routing rules.

When sing-box stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not change the physical adapter's original DNS setting.

The DNS module uses pure-IP AliDNS DoH (`dns-alidns`, `https://223.5.5.5/dns-query`) without a proxy detour and pure-IP Cloudflare DoH (`dns-cloudflare`, `https://1.1.1.1/dns-query`) through `PROXY`, verifying each server's TLS certificate IP SAN directly without a hostname SNI. Its first rule answers intercepted `AAAA` queries locally with an empty `NOERROR` response (`predefined`). A [separate resolver setting](#outbound-server-name-resolution) restricts proxy node and direct destination lookups to IPv4.

Remaining queries stop at the first matching domain rule. Custom reject, direct and proxy precede upstream reject and direct. Reject rules return `REFUSED` without forwarding the query. Direct domains use AliDNS. Custom proxy domains use Cloudflare even when they also match an upstream reject or direct rule. Both upstream proxy domains and unmatched names use Cloudflare through `dns.final`, so DNS skips the last proxy lookup. Keep this equivalence in mind when changing the final resolver in a local copy.

## Route order and domain association

Each entry in `route.rule_set` declares one local `<source>_<action>_<kind>.srs` file. DNS reuses the connection domain sets except for `upstream-proxy-domain`. Only connection rules reference that tag, `*-ip` and `*-port`. Tags retain their hyphens. Only nonempty sets have files and tags.

The template sets `dns.reverse_mapping` to `false` and omits the `sniff` action. TUN connections arrive with IP destinations. The router neither associates them with previous DNS answers nor waits for a client payload to recover the domain. DNS filtering and resolver selection still use the query name. Applications that use a different resolver can therefore miss domain filtering entirely.

The first matching connection policy wins.

1. Hijack port 53 traffic addressed to `172.19.0.2` into the DNS module.
2. Reject destination IPv6 `::/0`.
3. Apply custom reject, custom direct (including destination port 123), then custom proxy. Each action matches if either its IP or port set matches.
4. Evaluate upstream IPs in reject, direct and proxy order. Then check upstream direct ports. Upstream filters supply no port rejects and the final proxy already covers all remaining ports.
5. Send remaining connections to `PROXY` via `route.final`.

The template retains domain rules for destinations supplied by name, such as those from a SOCKS inbound added locally. In that case custom rules can also match the name, and upstream domains precede upstream IPs and ports.

An upstream filter exception skips the corresponding rejection. It does not select a DNS resolver or outbound. For example, an exempt child of a blocked suffix may match a direct domain, a proxy domain or a later IP rule. An exempt IP cannot cancel a domain rejection that already matched.

Some [reviewed GeoSite boundaries](../upstream/README.md#loyalsoldier-release-and-policy) leave proxy services under broad direct suffixes. The [custom rules](../custom/rules.json) select Cloudflare through `PROXY` for Apple TV+ and Copilot queries before those suffixes apply. For example, `tv.apple.com` and `copilot.microsoft.com` include their subdomains. The Apple TV+ host `hls.itunes.apple.com` is an exact match. Other hosts such as `music.apple.com` and `www.microsoft.com` use AliDNS. The resulting TUN connections can take different routes even when DNS used the same resolver.

The [configured ranges](../upstream/aether_sailor_policy_map.json) for `Custom_Port_Direct` cover all destination ports except 53, 80, 443, 3478 and 19302. The provider also specifies destination port 7844 and source port 41641 independently. A source port of 41641 can therefore select DIRECT even for destination port 443. An upstream proxy IP takes precedence over these upstream ports.

With no earlier match, ports 22, 853, 8096 and 8443 go direct. For example, an SSH connection to an unclassified IP uses DIRECT even if a previous DNS query for `github.com` used Cloudflare through `PROXY`. Use a [custom IP or port rule](custom_rules.md) for exceptions. An IP rule affects all services sharing that address.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. For an IPv4 connection, a custom reject beats the custom direct rule for destination port 123. That direct rule overrides custom proxy and every upstream rule, including upstream reject. An upstream DNS reject can still return `REFUSED` and prevent the application from initiating the connection.

## Outbound server name resolution

`DIRECT` and the proxy nodes inherit `route.default_domain_resolver` with `{"server": "dns-alidns", "strategy": "ipv4_only"}`. When sing-box needs to resolve a direct destination or a proxy server hostname, it requests only A records from AliDNS over direct DoH. A hostname with only AAAA records is unavailable. Keep the shared setting when editing local outbounds. See sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver).

An IP destination from the TUN requires no additional lookup. The application's earlier DNS query, if intercepted, follows the domain rules and defaults to Cloudflare through `PROXY`.

## Outbound examples

The build runs `sing-box check` on the [outbound examples](../config/sing_box_outbound_examples.json) as well as the rendered template. The build requires TLS with certificate verification for the public AnyTLS and VLESS examples. The VLESS example uses XUDP packet encoding. The public template and standalone examples must retain the approved placeholder endpoints, credentials, TLS settings and other outbound options. The selector may reorder the public examples and choose any of them as its default.

## Branch parity and approved differences

Both templates use the configured default selector on every startup and disable core-level hosts resolution. sing-box explicitly disables `experimental.cache_file.enabled` and declares no hosts DNS server. Mihomo sets `profile.store-selected: false`, `dns.use-hosts: false` and `dns.use-system-hosts: false`. Operating systems or clients may still resolve hosts before a request reaches the core.

The `sing-box` and `mihomo` branches share identical custom rules, upstream snapshots, fixed policy mappings, priority order, pure-IP DoH upstreams (`223.5.5.5` direct and `1.1.1.1` via `PROXY`, verifying TLS IP SAN without hostname SNI), IPv6 rejection (`::/0` + empty `NOERROR` for `AAAA`), disabled reverse IP mapping and sniffing, loopback `127.0.0.1:9090` dashboard without API secret, placeholder proxies with verified TLS, `65535` DNS cache capacity, and strict CI/artifact verification.

Only the following core-imposed differences are approved between the two branches; any unrecorded divergence is a policy violation:

| Area | `sing-box` branch | `mihomo` branch | Approved rationale |
| --- | --- | --- | --- |
| Core, config, dependencies, and manifest | Latest `sing-box` Beta (JSON templates, native `services` API dashboard, `manifest.json` schema 4 with `rule_set_version: 5` and `sing-box` + `mihomo` tools, versioned build records). | Latest `Mihomo Meta` Alpha (YAML templates, `external-controller` + `external-ui: ui` `metacubexd`, `go.yaml.in/yaml/v4` for strict YAML, `manifest.json` schema 5 with `mihomo` tool only, tool-independent build records; `udp: true` set on proxies because Mihomo defaults `udp` to `false`). | Separate target cores with zero cross-core legacy remnants; `sing-box` retains Mihomo Alpha solely to convert Aethersailor `.mrs` snapshots. |
| Rule-provider format | All nonempty sets compile to binary `.srs` (version 5). | `domain` and `ipcidr` compile to binary `.mrs`; `classical` regex, keyword, and port providers ship as single-line `payload:` YAML (`.yaml`). | Mihomo `.mrs` supports flat domain tries and IPv4 CIDRs only; classical `.yaml` was explicitly selected over `.txt`. |
| AdGuard multi-layer exceptions | Single nested `AND`/`OR`/`invert` logical rule inside `upstream_reject_domain.srs` shared by DNS and route. | Per-layer `.mrs` (`L0`–`L3`) combined via `AND`/`NOT` in `rules`, plus ordered `dns.nameserver-policy` with precomputed `*-exception-direct` intersection providers. | Preserves identical four-layer DNS and connection precedence despite flat `.mrs` domain tries. |
| TUN IPv4 address and DNS hijack | `172.19.0.1/30` + `fdfe:dcba:9876::1/126`, `dns_address: ["172.19.0.2"]`, route rule hijacking TCP and UDP at `172.19.0.2:53` without a network restriction. | Default TUN IPv4 `198.18.0.1/30` + `inet6-address: [fdfe:dcba:9876::1/126]`, `dns-hijack: [198.18.0.2:53, tcp://198.18.0.2:53]` (Mihomo also registers `[fdfe:dcba:9876::2]:53` internally). | `fake-ip` and `fake-ip-range` are explicitly prohibited; Mihomo has no separate non-fake-ip IPv4 TUN address knob. |
| DNS cache and stale refresh | `cache_capacity: 65535` with `optimistic: { enabled: true, timeout: "1d" }`. | `cache-max-size: 65535` with Mihomo's default `lru` cache (`cache-algorithm` omitted; built-in stale refresh without a configurable timeout). | Explicitly selected Mihomo default `lru` cache rather than adding `cache-algorithm: arc`. |
| Scheduled CI trigger | Default repository branch (`sing-box`): `on.schedule` runs automatically daily at UTC 16:00. | Non-default branch (`mihomo`): has its own Mihomo build workflow, but GitHub Actions runs `on.schedule` only on the default branch (trigger via `push`, `pull_request`, or `workflow_dispatch`). | GitHub Actions platform constraint without adding cross-branch credentials or custom tokens. |
