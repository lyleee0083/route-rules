# Custom routing rules

Edit [`custom/rules.json`](../custom/rules.json) to change local policy. See [runtime matching](runtime_configuration.md#route-order-and-domain-association) for conflicts between actions, families and sources.

Run `go test ./cmd/route_rules` to check the shipped custom reject domains, proxy IP ranges, AdGuard multi-layer exceptions, and Apple TV+ and Copilot overrides. The [regression tests](../cmd/route_rules/main_test.go) follow the Mihomo template's ordered `dns.nameserver-policy` for DNS A queries and `rules` for connections supplied with a domain on port 443. For ordinary TUN connections, use IP or port rules to control the outbound. A domain override still controls DNS resolution, but the resulting IP connection carries no domain. For example, an exact direct rule for `tv.apple.com` would override the proxy suffix for that host while leaving its children on the proxy. Separate synthetic examples check label boundaries, so adding a proxy rule for a sibling such as `music.apple.com` does not break those tests.

## Input format

The top-level `rules` array is required. Use `[]` for an intentionally empty input. Each entry has a matcher `type`, a nonempty array of strings in `values` and an `action` of `reject`, `direct` or `proxy`.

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

## Validation and normalization

| Matcher type | Accepted values |
| --- | --- |
| `domain`, `domain_suffix` | Lowercased names with an optional final DNS root dot. Empty labels and the characters `+`, `#`, and `,` are invalid. Compiled to binary `.mrs`. |
| `domain_keyword` | Lowercased substrings without commas. Dots are literal, so `track.` does not match `tracking.example`. Exported to classical `.yaml`. |
| `domain_regex` | Expressions accepted by Go's `regexp` package without whitespace adjacent to commas. Exported to classical `.yaml`. |
| `ip_cidr` | IPv4 prefixes. Host bits are masked. Compiled to binary `.mrs`. |
| `port`, `source_port` | Destination or source port from 1 through 65535. Exported to classical `.yaml`. |
| `port_range`, `source_port_range` | Inclusive destination or source range such as `8000-8099` or `8000:8099`. The start cannot exceed the end. Exported to classical `.yaml` with `-`. |

Domain matchers must fit on one line without control characters or a byte order mark. The generator trims whitespace, normalizes type and action names to lowercase and removes [redundant matchers within each group](architecture.md#coverage-and-clipping). Duplicate JSON keys, unknown fields, missing or null arrays and invalid matchers stop generation. Run `go run ./cmd/route_rules` from the repository root to check an edit. The [runtime checks](architecture.md#runtime-verification) also enforce the required direct policy for destination port 123. A custom direct destination range such as `120:129` covers 123 on its own. A source-port range cannot satisfy this requirement. Custom reject retains priority.
