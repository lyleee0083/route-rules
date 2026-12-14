# Custom routing rules

This document records the repository-maintained custom rules. The only global IPv6 rule must remain the first entry in the final sing-box `route.rules` list, where it has the highest priority. The project does not globally redirect or hijack queries sent to other DNS addresses.

The source rules are grouped and deduplicated by matcher type and action. The build produces six aggregate SRS files grouped by purpose and action, plus up to six custom-priority SRS files. The runtime template applies the custom-priority sets first, then evaluates aggregate actions in `reject > direct > proxy` order. Conflicts within custom rules resolve as `reject > direct > proxy`; distinct matcher types remain separate so their semantics do not change.

## Global IPv6 rule

| Match | Action | Details |
| --- | --- | --- |
| Destination IPv6 `::/0` | `reject` | A single highest-priority rule. It rejects every IPv6 destination connection routed through the sing-box TUN, regardless of domain, port, or protocol. It does not block DNS queries themselves or traffic that bypasses the TUN. An application may resolve AAAA records, but its IPv6 connection should still be rejected by TUN routing. |

## Direct

| Type | Value | Purpose/notes |
| --- | --- | --- |
| `domain` | `xiawenyun.com` | Custom direct domain |
| `domain` | `k-channel.yucomic.com` | Custom direct domain |
| `domain` | `hjqapi.aimeizhi.net` | Custom direct domain |
| `port` | `123` | Equivalent to `DST-PORT,123,DIRECT`; no additional TCP/UDP restriction |
| `ip_cidr` | `223.5.5.5/32` | AliDNS DoH server IP; direct |

## Proxy

| Type | Value | Purpose/notes |
| --- | --- | --- |
| `domain` | `guzzoni.apple.com` | Apple service |
| `domain` | `gspe1-ssl.ls.apple.com` | Apple service |
| `domain` | `apple-relay.mask.apple-dns.net` | Apple Private Relay |
| `domain` | `apple-relay.fastly-edge.com` | Apple Private Relay |
| `domain` | `apple-relay.apple.com` | Apple Private Relay |
| `domain` | `apple-relay.cloudflare.com` | Apple Private Relay |
| `domain` | `apple-relay.akamaized.net` | Apple Private Relay |
| `domain` | `cp4.cloudflare.com` | Cloudflare |
| `domain` | `24bit.net` | Custom proxy domain |
| `domain` | `registry.npmjs.org` | npm Registry; access through the proxy |
| `domain_suffix` | `smoot.apple.com` | Apple service; matches the domain and its subdomains |
| `ip_cidr` | `1.1.1.1/32` | Cloudflare DoH server IP; proxy |

## Priority and merge order

1. Global IPv6 `reject` (the only global IPv6 rule in this file).
2. Custom `reject` rules.
3. Custom `direct` rules not covered by custom reject rules.
4. Custom `proxy` rules not covered by custom reject or direct rules.
5. Upstream reject rules after removing entries covered by any custom rule.
6. Default to `proxy` when no rule matches.

The manually maintained [complete sanitized runtime template](../config/sing-box.runtime.template.json) references the custom reject/direct/proxy priority SRS files before the six aggregate upstream matcher files. Route and DNS upstream action groups both use `reject`, `direct`, `proxy` order. GeoSite proxy-child exceptions covered by deferred direct parents remain in intermediate JSON and are omitted from the final proxy SRS. The validator checks action uniqueness within each custom and upstream layer, custom-before-upstream ordering, and file references. Custom rules are not mixed into upstream SRS files. Empty custom action groups do not produce an SRS file. Keep the global IPv6 rule first in the final `route.rules` list.

## DNS routing

- The AliDNS DoH server at `223.5.5.5/32` is direct. Its HTTPS DNS configuration omits `detour` and uses the default direct dial. The Cloudflare DoH server at `1.1.1.1/32` uses `detour: PROXY`.
- DNS reverse mapping is enabled. Connection routing reuses the same DNS domain sets and order: direct maps to `DIRECT`, proxy and unclassified domains map to `PROXY`, and reject remains rejected. Domain routing runs before IP CIDR classification, so only literal IP connections without an associated domain use route IP rule sets.
- Cloudflare DoH is the default DNS server and always uses the `PROXY` outbound. Unclassified and proxy domains use Cloudflare.
- DNS queries for final reject domains return `REFUSED` directly from the sing-box DNS module without forwarding to an upstream server. The route layer retains the corresponding reject rules.
- Queries matching `dns-custom-direct.srs` or `dns-upstream-direct.srs` use AliDNS DoH and dial directly by default.
- Queries matching `dns-custom-proxy.srs` or `dns-upstream-proxy.srs` use Cloudflare DoH through `PROXY`; Cloudflare is also the default for domains not matched by another rule.
- A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query occurs. Such queries use the default Cloudflare DoH server.
- The TUN uses `dns_mode: native` to point the system interface DNS at `172.19.0.2`. Only queries sent to port 53 at that address enter the sing-box DNS module; traffic to other DNS addresses is not redirected. Application-owned DoH/DoT follows ordinary route rules.
- `route.default_domain_resolver` uses AliDNS to resolve domain-based server addresses in outbound configuration during startup. Those lookups use direct DNS. Proxy business-domain lookups still use Cloudflare DoH through `PROXY` by default. To prevent direct resolution of node addresses, use the node IP locally or design a separate resolver chain that can start without a DNS leak. See [Runtime configuration](../docs/sing-box-runtime.md).
