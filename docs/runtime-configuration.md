# Runtime configuration

## Files and local use

[`config/sing-box.runtime.template.json`](../config/sing-box.runtime.template.json) is the manually maintained, sanitized TUN configuration. [`config/sing-box-outbound-examples.json`](../config/sing-box-outbound-examples.json) contains AnyTLS, Shadowsocks, and VLESS placeholder examples. Neither file is generated from personal subscriptions.

The Actions artifact contains the rendered runtime JSON and non-empty SRS files under `config/`. Preserve that directory structure when extracting it. The build removes references to rule sets that are empty and therefore have no SRS file. For local use, copy the template and replace its placeholder nodes locally. Keep subscriptions, node addresses, credentials, and certificate data out of the repository and build artifacts.

## Zashboard

The template binds the Clash API to `127.0.0.1:9090` and serves a pinned Zashboard `v3.22.0` build at `http://127.0.0.1:9090/ui/`. Zashboard removed sing-box support in `v3.23.0`, so the release URL is intentionally pinned instead of using `latest`. The `external_ui` path is the relative `ui` directory. sing-box downloads `dist-no-fonts.zip` only when that directory is empty, using `PROXY` as the download detour. The template's VLESS example uses `packet_encoding: "xudp"`; it leaves `network` unset because sing-box enables both TCP and UDP by default. The populated `PROXY` selector can be changed at runtime from the dashboard. Reload or restart sing-box after changing these settings; keep the API bound to loopback.

## TUN and DNS

The TUN uses `dns_mode: native` and sets the system-interface DNS address to `172.19.0.2`. The route rules hijack DNS only when a connection targets `172.19.0.2` on port 53. Queries sent to other DNS addresses are not redirected. Application-owned DoH/DoT connections follow ordinary route rules.

When sing-box stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not change the physical adapter's original DNS setting.

The DNS module uses AliDNS DoH (`dns-alidns`) without a proxy detour and Cloudflare DoH (`dns-cloudflare`) through `PROXY`. It evaluates custom domain rule sets before upstream domain rule sets; each layer uses `reject`, `direct`, then `proxy` order. Reject rules return `REFUSED` without forwarding the query. Direct domains use AliDNS. Proxy and unmatched domains use Cloudflare, which is also the DNS final server.

## Route order and domain association

The runtime route list applies these stages in order:

1. Reject destination IPv6 `::/0`.
2. Hijack port 53 traffic addressed to `172.19.0.2` into the DNS module.
3. Sniff traffic, then apply the DNS domain sets for custom reject/direct/proxy and upstream reject/direct/proxy.
4. Route remaining domain traffic to `PROXY`.
5. Apply the custom route sets and then the upstream route sets, each in reject/direct/proxy order.
6. Send traffic with no earlier match to `PROXY`.

DNS reverse mapping is enabled. sing-box can associate resolved IP addresses with their DNS names, so domain routing occurs before route IP CIDR rules. Direct domains remain `DIRECT` after an AliDNS lookup; proxy and unclassified domains remain `PROXY` after a Cloudflare lookup. IP rules therefore classify literal IP connections without an associated domain. The only global IPv6 route rule is the initial `::/0` reject; upstream IPv6 CIDRs are excluded by the build policy.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. Such lookups use the configured DNS rules and fallback described above.

## Outbound server name resolution

`route.default_domain_resolver` is `dns-alidns`. sing-box uses it to resolve domain-based outbound server addresses during startup, so those lookups use direct DNS. This does not change the Cloudflare-through-`PROXY` default for business destination domains. To avoid direct resolution of a node address, use its IP in the local configuration or design a resolver chain that can start without a DNS leak. See sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver).

## AnyTLS example

The template and AnyTLS example leave certificate verification enabled by default. Some AnyTLS subscriptions provide `hpkp`, the SHA-256 fingerprint of the complete server certificate; it is not a browser client fingerprint. If a provider explicitly requires its source `insecure=1` setting, enable `tls.insecure: true` only in a local configuration after accepting that it skips server certificate verification. No certificate fingerprint pin is configured. Do not copy real subscription URLs, node credentials, or fingerprints into this repository.

The VLESS example in `config/sing-box-outbound-examples.json` retains XHTTP fields from a subscription for comparison. The current official sing-box [V2Ray Transport reference](https://sing-box.sagernet.org/configuration/shared/v2ray-transport/) lists HTTP, WebSocket, QUIC, gRPC, and HTTPUpgrade transports, but not XHTTP; this example is therefore not directly runnable with the official sing-box transport set as written.
