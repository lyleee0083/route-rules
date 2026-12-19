# Runtime configuration

## Files and local use

[`config/sing-box.runtime.template.json`](../config/sing-box.runtime.template.json) is the manually maintained, sanitized TUN configuration. [`config/sing-box-outbound-examples.json`](../config/sing-box-outbound-examples.json) contains AnyTLS, Shadowsocks, and VLESS placeholder examples. Neither file is generated from personal subscriptions.

The Actions artifact contains the rendered runtime JSON and non-empty SRS files under `config/`. Preserve that directory structure when extracting it. The build removes references to rule sets that are empty and therefore have no SRS file. For local use, copy the template and replace its placeholder nodes locally. Keep subscriptions, node addresses, credentials, and certificate data out of the repository and build artifacts.

## sing-box Dashboard

The template enables the native sing-box API on `127.0.0.1:9090` and serves the official web dashboard at `http://127.0.0.1:9090/dashboard/`. It uses the top-level `services` array with `type: "api"` and `dashboard: true`; no Clash API service is configured. The dashboard archive is downloaded into the `dashboard` directory in the working directory when that directory is empty. The listener is bound to loopback and has no API secret. Selector groups can be changed through the native API. Restart sing-box after changing this service configuration.

## TUN and DNS

The TUN uses `dns_mode: native` and sets the system-interface DNS address to `172.19.0.2`. The route rules hijack DNS only when a connection targets `172.19.0.2` on port 53. Queries sent to other DNS addresses are not redirected. Application-owned DoH/DoT connections follow ordinary route rules.

When sing-box stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not change the physical adapter's original DNS setting.

The DNS module uses AliDNS DoH (`dns-alidns`) without a proxy detour and Cloudflare DoH (`dns-cloudflare`) through `PROXY`. DNS policy uses global `reject > direct > proxy` priority: custom and upstream reject rules run first, followed by all direct rules, then all proxy rules. Reject rules return `REFUSED` without forwarding the query. Direct domains use AliDNS. Proxy and unmatched domains use Cloudflare, which is also the DNS final server.

## Route order and domain association

The runtime route list applies these stages in order:

1. Reject destination IPv6 `::/0`.
2. Hijack port 53 traffic addressed to `172.19.0.2` into the DNS module.
3. Sniff traffic.
4. Apply every custom and upstream reject rule, including domain, IP, and port matchers.
5. Apply direct rules, including the destination-port 123 direct matcher and all custom and upstream direct matchers.
6. Apply custom and upstream proxy rules, then route any remaining domain traffic to `PROXY`.
7. Send traffic with no earlier match to `PROXY`.

DNS reverse mapping is enabled. sing-box can associate resolved IP addresses with their DNS names. The route action order applies reject before direct before proxy regardless of whether the match came from DNS-derived domains, IP rules, destination ports, custom input, or upstream data. Therefore every non-rejected connection to destination port 123 goes `DIRECT`, including connections associated with a domain. Other direct domains remain `DIRECT`; proxy and unclassified domains use `PROXY`. The only global IPv6 route rule is the initial `::/0` reject; upstream IPv6 CIDRs are excluded by the build policy.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. Port 123 connections still use the configured domain DNS rule and fallback; their connection routing then applies reject priority first and direct priority before proxy.

## Outbound server name resolution

`route.default_domain_resolver` is `dns-alidns`. sing-box uses it to resolve domain-based outbound server addresses during startup, so those lookups use direct DNS. This does not change the Cloudflare-through-`PROXY` default for business destination domains. To avoid direct resolution of a node address, use its IP in the local configuration or design a resolver chain that can start without a DNS leak. See sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver).

## AnyTLS example

The template and AnyTLS example leave certificate verification enabled by default. Some AnyTLS subscriptions provide `hpkp`, the SHA-256 fingerprint of the complete server certificate; it is not a browser client fingerprint. If a provider explicitly requires its source `insecure=1` setting, enable `tls.insecure: true` only in a local configuration after accepting that it skips server certificate verification. No certificate fingerprint pin is configured. Do not copy real subscription URLs, node credentials, or fingerprints into this repository.

The VLESS example in `config/sing-box-outbound-examples.json` retains XHTTP fields from a subscription for comparison. The current official sing-box [V2Ray Transport reference](https://sing-box.sagernet.org/configuration/shared/v2ray-transport/) lists HTTP, WebSocket, QUIC, gRPC, and HTTPUpgrade transports, but not XHTTP; this example is therefore not directly runnable with the official sing-box transport set as written.
