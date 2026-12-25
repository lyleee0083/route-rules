# Runtime configuration

## Files and local use

[`config/sing_box_runtime.template.json`](../config/sing_box_runtime.template.json) is the manually maintained, sanitized TUN configuration. [`config/sing_box_outbound_examples.json`](../config/sing_box_outbound_examples.json) contains AnyTLS, Shadowsocks, and VLESS placeholder examples. Neither file is generated from personal subscriptions.

The Actions artifact contains the rendered runtime JSON and non-empty SRS files under `config/`, plus attribution and license copies under `notices/`. Preserve that directory structure when extracting it. The build removes references to rule sets that are empty and therefore have no SRS file. For local use, copy the rendered configuration and its SRS files together. Replace the placeholder nodes in the local copy. Keep subscriptions, node addresses, credentials, and certificate data out of the repository and build artifacts.

The build checks that the rendered template enables logging at `warn` and that every example proxy appears in the `PROXY` selector. The public configuration checks reject unrecognized fields, including TUN route exclusions or DNS strategies that would change traffic handling before the policy rules run. Keep platform overrides in local copies. Use `debug` temporarily in a local copy to trace routing decisions.

## sing-box Dashboard

The template enables the native sing-box API on `127.0.0.1:9090` and serves the official web dashboard at `http://127.0.0.1:9090/dashboard/`. It uses the top-level `services` array with `type: "api"` and `dashboard: true`; no Clash API service is configured. The dashboard archive is downloaded into the `dashboard` directory in the working directory when that directory is empty. The listener is bound to loopback and has no API secret. Selector groups can be changed through the native API. Restart sing-box after changing this service configuration.

## TUN and DNS

The build requires one TUN inbound with both template addresses, `172.19.0.1/30` and `fdfe:dcba:9876::1/126`. The TUN uses `dns_mode: native` and sets the system-interface DNS address to `172.19.0.2`. The route rules hijack DNS only when a connection targets `172.19.0.2` on port 53. Queries sent to other DNS addresses and application-owned DoH/DoT connections follow ordinary routing rules.

When sing-box stops, its TUN interface closes and the TUN interface DNS setting is withdrawn. The template does not change the physical adapter's original DNS setting.

The DNS module uses AliDNS DoH (`dns-alidns`) without a proxy detour and Cloudflare DoH (`dns-cloudflare`) through `PROXY`. Its first rule answers `AAAA` queries locally with an empty `NOERROR` response (`predefined`), avoiding upstream `AAAA` lookups and IPv6 fallback delays while destination IPv6 traffic is rejected. Remaining DNS queries evaluate custom reject, custom direct and custom proxy before upstream reject, upstream direct and upstream proxy. It stops at the first matching domain rule. Reject rules return `REFUSED` without forwarding the query. Direct domains use AliDNS. Proxy and unmatched domains use Cloudflare, which is also the DNS final server.

## Route order and domain association

Each entry in `route.rule_set` declares one local `<source>_<action>_<kind>.srs` file. Both `dns.rules` and `route.rules` reference the same `*-domain` tags. Only connection rules reference `*-ip` and `*-port`. Tags retain their hyphens. Use declarations, DNS rules, route rules and SRS files from the same build. When upgrading from an artifact with hyphenated filenames, replace the configuration and SRS files together.

The first matching connection policy wins.

1. Hijack port 53 traffic addressed to `172.19.0.2` into the DNS module.
2. Reject destination IPv6 `::/0`.
3. Sniff traffic.
4. Apply custom reject, custom direct (including destination port 123), then custom proxy. Each action uses one rule. Any of its domain, IP or port sets can match.
5. Evaluate upstream domains, then upstream IPs, then upstream ports. Within each family, evaluate reject, direct and proxy in that order.
6. Send remaining connections to `PROXY` via `route.final`.

DNS reverse mapping and sniffing can associate a domain with an IP connection. When the domain is available, an upstream proxy domain such as `github.com` wins over an upstream direct IP even on port 22. Without a matching domain, an upstream proxy IP still wins over an upstream direct port. Custom rules retain priority over both.

`upstream-direct-port` includes the provider's source-port rules and the broad destination ranges from `Custom_Port_Direct`. Those ranges exclude 53, 80, 443, 3478 and 19302. Port 123 is already covered by custom policy. For example, with no earlier match, destination port 8096 goes direct and 443 falls through to `PROXY`. This fallback applies to any service on a covered port, including peer-to-peer traffic. Add an explicit custom proxy domain or IP for a service that needs an exception.

A destination-port rule cannot select a DNS resolver because the destination port is not known when the DNS query is made. For an IPv4 connection, a custom reject beats the custom direct rule for destination port 123. That direct rule overrides every upstream rule, including upstream reject. An upstream DNS reject can still return `REFUSED` and prevent the application from initiating the connection.

## Outbound server name resolution

`route.default_domain_resolver` is `dns-alidns`. sing-box uses it to resolve domain-based outbound server addresses during startup, so those lookups use direct DNS. This does not change the Cloudflare-through-`PROXY` default for business destination domains. To avoid direct resolution of a node address, use its IP in the local configuration or design a resolver chain that can start without a DNS leak. See sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver).

## Outbound examples

The build runs `sing-box check` on the [outbound examples](../config/sing_box_outbound_examples.json) as well as the rendered template. The build requires TLS with certificate verification for the public AnyTLS and VLESS examples. The VLESS example uses XUDP packet encoding. The public template and standalone examples must retain the approved placeholder endpoints, credentials, TLS settings and other outbound options. The selector may reorder the public examples and choose any of them as its default. Replace settings in a local copy before use.
