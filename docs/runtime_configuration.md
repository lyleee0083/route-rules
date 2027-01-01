# Runtime configuration

## Files and local use

[`config/mihomo_runtime.template.yaml`](../config/mihomo_runtime.template.yaml) is the manually maintained, sanitized Mihomo Alpha TUN configuration. [`config/mihomo_outbound_examples.yaml`](../config/mihomo_outbound_examples.yaml) demonstrates optional proxy settings beyond the template, including AnyTLS idle session parameters and VLESS uTLS client fingerprinting. Neither file is generated from personal subscriptions.

After [verifying the download](../README.md#正式构建与下载), copy the rendered configuration together with all `.mrs` and `.txt` provider files under `config/`. Replace placeholder proxies in the local copy and run Mihomo from the parent directory containing `config/` (for example `mihomo -d . -f config/mihomo_runtime.template.yaml`). Keep subscriptions, node addresses, credentials and certificate data private. Git ignores local YAML, MRS and TXT files in `config/` except for the two public files linked above.

The build checks that the rendered template sets `mode: rule`, `log-level: warning`, `find-process-mode: off` and includes every example proxy in the `PROXY` selector group. Strict YAML decoding rejects duplicate keys and unrecognized fields, including TUN route exclusions or DNS fallback options that would change traffic handling before the policy rules run. Keep platform overrides in local copies. Use `debug` temporarily in a local copy to trace routing decisions.

## External controller and dashboard

The template enables Mihomo's external controller on `127.0.0.1:9090` with `external-ui: ui` and no API secret. When `<home-dir>/ui` is empty on startup, Mihomo automatically downloads the default `metacubexd` web dashboard and serves it at `http://127.0.0.1:9090/ui/`. `external-controller-cors` restricts allowed origins to `http://127.0.0.1:9090` with `allow-private-network: false` so unrelated browser tabs cannot invoke the unauthenticated loopback API. Selector groups such as `PROXY` can be changed from the dashboard or API. Restart Mihomo after changing controller settings.

## TUN and DNS

The template enables Mihomo's TUN listener with `stack: mips` (Mihomo Alpha's default userspace stack), `auto-route: true`, `strict-route: true`, `auto-detect-interface: true`, `dns-mode: native` and `inet6-address: [fdfe:dcba:9876::1/126]`. Top-level `ipv6: true` ensures Mihomo keeps `inet6-address` on dual-stack hosts so IPv6 packets enter TUN and are immediately rejected by the top route rule (`IP-CIDR6,::/0,REJECT,no-resolve`), while Mihomo's default `198.18.0.1/30` IPv4 TUN address exposes the TUN DNS endpoint at `198.18.0.2:53`. `tun.dns-hijack` is pinned explicitly to `198.18.0.2:53` (overriding Mihomo's broad `0.0.0.0:53` default), so queries sent to other DNS addresses and application-owned DoH/DoT connections follow ordinary routing rules.

When Mihomo stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not modify the physical adapter's original DNS setting.

The DNS module enables `cache-algorithm: arc` (which serves stale entries while refreshing asynchronously) with `cache-max-size: 65535`, `ipv6: false` (answering intercepted `AAAA` queries locally with an empty `NOERROR` response), and `enhanced-mode: normal`. It uses AliDNS DoH (`https://223.5.5.5/dns-query#disable-ipv6=true`) directly without a proxy detour and Cloudflare DoH (`https://1.1.1.1/dns-query#PROXY&disable-ipv6=true`) through `PROXY`.

Remaining DNS queries stop at the first matching entry in `dns.nameserver-policy`:

1. Custom reject (`rcode://refused`), custom direct (AliDNS), then custom proxy (Cloudflare).
2. Upstream reject exception layers (`L3`, then `L1`) are evaluated before their broader block layers (`L2`, then `L0`): exempt domains matching `upstream-direct-domain` route to AliDNS via precomputed intersection providers (`*-exception-direct`), and all other exempt domains route to Cloudflare, while non-exempt blocked domains return `rcode://refused`.
3. Upstream direct domains route to AliDNS.
4. Both upstream proxy domains and unmatched names fall through to `dns.nameserver` (Cloudflare via `PROXY`), avoiding a redundant lookup. Keep this equivalence in mind when changing `dns.nameserver` in a local copy.

## Route order and domain association

Each entry in `rule-providers` declares one local `type: file` provider under `config/`:

- Bulk exact domains and inclusive suffixes use `behavior: domain`, `format: mrs` (`.mrs` binary tries).
- IPv4 CIDRs use `behavior: ipcidr`, `format: mrs` (`.mrs` binary range sets).
- Domain keywords/regexes and port rules use `behavior: classical`, `format: text` (`.txt`).

Only nonempty providers have files, declarations and references.

The template sets `dns.enhanced-mode: normal` and `sniffer.enable: false`. TUN connections arrive with IP destinations. Mihomo neither maps them back to previous DNS answers (`redir-host` / `fake-ip`) nor inspects client payloads to recover a domain. DNS filtering and resolver selection still use the query name. Applications that bypass the TUN DNS address can therefore miss domain filtering entirely.

The first matching connection rule wins. All IP rules carry `,no-resolve` so domain-bearing connections (for example from a local SOCKS/mixed listener) never trigger premature DNS lookups before domain rules run:

1. Reject destination IPv6 (`IP-CIDR6,::/0,REJECT,no-resolve`).
2. Apply custom reject, custom direct (including destination port 123), then custom proxy (`domain`, `domain-classical`, `ip`, `port`).
3. Evaluate `upstream-reject-domain` via `AND`/`NOT` over active binary `.mrs` layers (`L0` blocks excluding `L1` exceptions, recursively through `L2`/`L3`).
4. Evaluate `upstream-direct-domain` and `upstream-proxy-domain` (binary `.mrs` followed by optional `-classical` `.txt`) for domain-bearing connections.
5. Evaluate upstream IPs in reject, direct and proxy order (`no-resolve`), then `upstream-direct-port`. Upstream filters supply no port rejects and `MATCH,PROXY` already covers all remaining ports.
6. Send remaining connections to `PROXY` via `MATCH,PROXY`.

An upstream filter exception skips the corresponding rejection. It does not force a specific DNS resolver or outbound. For example, an exempt child of a blocked suffix may match a direct domain, a proxy domain or a later IP rule. An exempt IP cannot cancel a domain rejection that already matched.

Some [reviewed GeoSite boundaries](../upstream/README.md#loyalsoldier-release-and-policy) leave proxy services under broad direct suffixes. The [custom rules](../custom/rules.json) select Cloudflare through `PROXY` for Apple TV+ and Copilot queries before those suffixes apply. For example, `tv.apple.com` and `copilot.microsoft.com` include their subdomains. The Apple TV+ host `hls.itunes.apple.com` is an exact match. Other hosts such as `music.apple.com` and `www.microsoft.com` use AliDNS. The resulting TUN connections can take different routes even when DNS used the same resolver.

The [configured ranges](../upstream/aether_sailor_policy_map.json) for `Custom_Port_Direct` cover all destination ports except 53, 80, 443, 3478 and 19302. The provider also specifies destination port 7844 and source port 41641 independently. A source port of 41641 can therefore select DIRECT even for destination port 443. An upstream proxy IP takes precedence over these upstream ports.

With no earlier match, ports 22, 853, 8096 and 8443 go direct. For example, an SSH connection to an unclassified IP uses DIRECT even if a previous DNS query for `github.com` used Cloudflare through `PROXY`. Use a [custom IP or port rule](custom_rules.md) for exceptions. An IP rule affects all services sharing that address.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. For an IPv4 connection, a custom reject beats the custom direct rule for destination port 123. That direct rule overrides custom proxy and every upstream rule, including upstream reject. An upstream DNS reject can still return `REFUSED` and prevent the application from initiating the connection.

## Outbound server name resolution

`dns.default-nameserver`, `dns.direct-nameserver` (with `direct-nameserver-follow-policy: false`), and `dns.proxy-server-nameserver` all use `https://223.5.5.5/dns-query#disable-ipv6=true`. When Mihomo resolves a proxy server hostname or a `DIRECT` destination hostname, it queries only IPv4 A records from AliDNS over direct DoH without sending `AAAA` requests upstream. A hostname with only `AAAA` records is unavailable. Keep these settings when editing local proxies.

An IP destination from TUN requires no additional lookup. The application's earlier DNS query, if intercepted at `198.18.0.2:53`, follows `dns.nameserver-policy` and defaults to Cloudflare through `PROXY`.

## Outbound examples

The build runs `mihomo -t` on [`config/mihomo_outbound_examples.yaml`](../config/mihomo_outbound_examples.yaml) as well as the rendered template. The build requires TLS with certificate verification (`skip-cert-verify: false`) for the public AnyTLS and VLESS examples, `udp: true` on all public proxies so UDP traffic is not silently skipped by proxy rules, and `packet-encoding: xudp` on VLESS. The public template and standalone examples must retain the approved placeholder endpoints, credentials, TLS settings and other proxy options. The `PROXY` selector may reorder the public examples.
