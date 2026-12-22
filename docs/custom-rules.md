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

The first matching group wins. Both DNS and connection rules follow `custom-reject > custom-direct > custom-proxy > upstream-reject > upstream-direct > upstream-proxy`. A custom proxy can override an upstream reject or direct match. A custom reject still overrides every custom direct or proxy match. Destination port 123 is custom direct and wins over upstream rejects. The generator preserves the original input records and clips covered matchers in later groups. Runtime order resolves intersections between different matcher kinds. See [Runtime configuration](runtime-configuration.md) for the exact order used for DNS queries and connections.

Each source needs an explicit `rules` array. Use `[]` for an intentionally empty set. An omitted or null array fails the build. The [shared reader](../internal/ruleset/source.go) accepts both individual matcher values and lists from sing-box. The generator accepts one matcher kind per upstream rule. It stops on compound input because splitting a domain and a port into two standalone rules can broaden a match. Regex clipping requires complete domain labels. For example, `example\.org$` also matches `notexample.org`, so a higher-priority `example.org` suffix alone cannot remove that regex.

The build keeps custom and upstream sets separate. Within each upstream direct or proxy set, a source or destination port already covered by a range in the same direction is emitted only through that range. The custom destination-port 123 rule stays explicit unless a custom reject matches that entire port. Each DNS compiler input must exactly match the domain portion of its corresponding route input. It emits non-empty custom route and DNS SRS files; DNS sets include only domain matchers. SRS files contain matchers, while actions are assigned by the [runtime template](../config/sing-box.runtime.template.json). The artifact validator checks source and action order, port 123 direct routing, matcher uniqueness within each action layer, and every SRS reference. If an action has no matchers, its SRS file and runtime reference are omitted.
