# Custom routing rules

The authoritative custom policy input is [`custom/rules.json`](../custom/rules.json). This document describes its format and how the build applies it; keep individual matcher values in that JSON file so the policy has one maintained source.

## Input format

Each entry in `rules` has a matcher `type`, a non-empty list of `values`, and an `action`:

```json
{
  "rules": [
    {
      "type": "domain",
      "values": ["example.com"],
      "action": "direct"
    }
  ]
}
```

Supported matcher types are `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `ip_cidr`, `source_port`, `source_port_range`, `port`, and `port_range`. Actions are `reject`, `direct`, and `proxy`. `port` and `port_range` match destination ports; use `source_port` or `source_port_range` to match source ports. Values are normalized, validated, grouped by matcher type and action, and deduplicated during the build. Duplicate JSON keys, unknown fields, invalid types, actions, and values stop generation with an error. Where matchers overlap, the first matching policy group wins. Domain names and suffixes can end with one DNS root dot. For `domain_keyword`, leading and trailing dots are literal characters. For example, `track.` must not become `track` and start matching `tracking.example`.

## Priority and output

The global destination IPv6 `::/0` reject is maintained separately in the runtime template. It runs immediately after DNS hijacking and before sniffing, and is the only global IPv6 route rule. It rejects IPv6 destination connections that pass through the TUN, regardless of domain or port; DNS queries for `AAAA` records are answered locally with an empty `NOERROR` response by the first DNS rule, and traffic that bypasses the TUN is unaffected.

All custom rules precede upstream policy. Connections evaluate `custom-reject > custom-direct > custom-proxy` across all matcher types. For example, a custom reject IP blocks a connection to a custom direct domain. Destination port 123 beats even a custom proxy domain, unless a custom reject matches. A custom proxy can override an upstream reject. Upstream rules then evaluate domains before IPs and IPs before ports, with reject > direct > proxy within each family. DNS uses the domain sets in the same relative order. See [Runtime configuration](runtime_configuration.md) for the full sequence.

Each source needs an explicit `rules` array. Use `[]` for an intentionally empty set. An omitted or null array fails the build. The [shared reader](../internal/rule_set/source.go) accepts both individual matcher values and lists from sing-box. The generator accepts one matcher kind per upstream rule. It stops on compound input because splitting a domain and a port into two standalone rules can broaden a match. Regex clipping requires complete domain labels. For example, `example\.org$` also matches `notexample.org`, so a higher-priority `example.org` suffix alone cannot remove that regex.

The build keeps custom and upstream sets separate. Within each upstream direct or proxy set, a source or destination port already covered by a range in the same direction is emitted only through that range. The custom destination-port 123 rule stays explicit unless a custom reject matches that entire port. The generator preserves the input records and removes covered matchers within each family. Each non-empty family produces one matcher-only SRS per source and action. For example, the [runtime template](../config/sing_box_runtime.template.json) groups `custom-direct-domain`, `custom-direct-ip` and `custom-direct-port` in one route rule. DNS references only `custom-direct-domain`. The build drops individual empty tags and omits an action rule only when no tags remain. The artifact validator checks matcher families, policy order, port 123, uniqueness and every SRS reference.
