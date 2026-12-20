# Runtime configuration

## Files and local use

[`config/sing-box.runtime.template.json`](../config/sing-box.runtime.template.json) is the manually maintained, sanitized TUN configuration. [`config/sing-box-outbound-examples.json`](../config/sing-box-outbound-examples.json) contains AnyTLS, Shadowsocks, and VLESS placeholder examples. Neither file is generated from personal subscriptions.

The Actions artifact contains the rendered runtime JSON and non-empty SRS files under `config/`. Preserve that directory structure when extracting it. The build removes references to rule sets that are empty and therefore have no SRS file. For local use, copy the template and replace its placeholder nodes locally. Keep subscriptions, node addresses, credentials, and certificate data out of the repository and build artifacts.

The build checks that the rendered template enables logging at `warn` and that every example proxy appears in the `PROXY` selector. Use `debug` temporarily in a local copy to trace routing decisions.

## sing-box Dashboard

The template enables the native sing-box API on `127.0.0.1:9090` and serves the official web dashboard at `http://127.0.0.1:9090/dashboard/`. It uses the top-level `services` array with `type: "api"` and `dashboard: true`; no Clash API service is configured. The dashboard archive is downloaded into the `dashboard` directory in the working directory when that directory is empty. The listener is bound to loopback and has no API secret. Selector groups can be changed through the native API. Restart sing-box after changing this service configuration.

## TUN and DNS

The TUN uses `dns_mode: native` and sets the system-interface DNS address to `172.19.0.2`. The route rules hijack DNS only when a connection targets `172.19.0.2` on port 53. Queries sent to other DNS addresses and application-owned DoH/DoT connections follow ordinary routing rules.

When sing-box stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not change the physical adapter's original DNS setting.

The DNS module uses AliDNS DoH (`dns-alidns`) without a proxy detour and Cloudflare DoH (`dns-cloudflare`) through `PROXY`. DNS policy uses global `reject > direct > proxy` priority: custom and upstream reject rules run first, followed by all direct rules, then all proxy rules. Reject rules return `REFUSED` without forwarding the query. Direct domains use AliDNS. Proxy and unmatched domains use Cloudflare, which is also the DNS final server.

## Route order and domain association

The shared `route.rule_set` array declares both families of SRS files. Only `dns.rules` evaluates `dns-*` sets. Connection rules in `route.rules` evaluate `route-*` sets, which already contain the same domain matchers alongside any IP and port matchers. Both policies evaluate custom before upstream within each action.

The runtime applies the following stages in order.

1. Reject destination IPv6 `::/0`.
2. Hijack port 53 traffic addressed to `172.19.0.2` into the DNS module.
3. Sniff traffic.
4. Apply every custom and upstream reject rule, including domain, IP, and port matchers.
5. Apply direct rules, including the destination-port 123 direct matcher and all custom and upstream direct matchers.
6. Apply custom and upstream proxy rules.
7. Use `route.final` to send all unmatched connections to `PROXY`, whether the destination is a domain or an IP address.

DNS reverse mapping lets sing-box associate resolved IP addresses with domain names. A domain classified for proxy can still match a higher-priority reject or direct rule. For example, the current upstream direct range `3479:19301` includes port 8080. A connection to a proxy domain on that port goes direct unless rejected.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. Port 123 connections still use the configured domain DNS rule and fallback; their connection routing then applies reject priority first and direct priority before proxy.

## Outbound server name resolution

`route.default_domain_resolver` is `dns-alidns`. sing-box uses it to resolve domain-based outbound server addresses during startup, so those lookups use direct DNS. This does not change the Cloudflare-through-`PROXY` default for business destination domains. To avoid direct resolution of a node address, use its IP in the local configuration or design a resolver chain that can start without a DNS leak. See sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver).

## Outbound examples

The build runs `sing-box check` on the [outbound examples](../config/sing-box-outbound-examples.json) as well as the rendered template. The build requires TLS with certificate verification for the public AnyTLS and VLESS examples. The VLESS example uses XUDP packet encoding. Replace placeholder endpoints and credentials in a local copy before use.
