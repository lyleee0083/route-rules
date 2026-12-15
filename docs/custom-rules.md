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

Supported matcher types are `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, `ip_cidr`, `source_port`, `source_port_range`, `port`, and `port_range`. Actions are `reject`, `direct`, and `proxy`. Values are normalized, validated, grouped by matcher type and action, and deduplicated during the build. Invalid types, actions, values, and unresolvable cross-action domain intersections stop generation with an error.

## Priority and output

The global destination IPv6 `::/0` reject is maintained separately in the runtime template. It must remain the first route rule and is the only global IPv6 route rule. It rejects IPv6 destination connections that pass through the TUN, regardless of domain or port; it does not block DNS resolution itself or traffic that bypasses the TUN.

Within custom policy, conflicts resolve as `reject > direct > proxy`. Custom rules as a whole precede upstream rules; upstream action groups use the same reject/direct/proxy order. Higher-priority matchers are removed from lower-priority sets where their intersections can be represented safely. See [Runtime configuration](runtime-configuration.md) for how those sets are applied to DNS and connections.

The build keeps custom and upstream sets separate. It emits non-empty custom route and DNS SRS files; DNS sets include only domain matchers. SRS files contain matchers, while actions are assigned by the [runtime template](../config/sing-box.runtime.template.json). The artifact validator checks action uniqueness, custom-before-upstream ordering, and every SRS reference. If a custom action has no matchers, its SRS file and runtime reference are omitted.
