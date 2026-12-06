# sing-box rule generator: implementation plan

## 1. Goal

Build a repeatable sing-box routing-rule integration on the `sing-box` branch. The initial reject policy uses the upstream's already-generated sing-box rule set, then emits a mergeable route fragment that rejects matches.

The project generates matching data and route-rule references. It does not generate proxy credentials, inbound listeners, DNS server definitions, or a complete personal sing-box configuration.

## 2. Initial scope

The first usable version should:

1. Reference `217heidai/adblockfilters` Rule 13, its full sing-box SRS output, as the default reject source.
2. Load the upstream set remotely in sing-box and set an eight-hour refresh interval, matching the upstream update cadence.
3. Emit a mergeable route fragment with a stable rule-set tag and `reject` action.
4. Document Rule 13' as an optional Lite alternative for smaller, domestic-domain-only coverage.
5. Preserve upstream attribution and license information, and avoid vendoring generated third-party rules by default.

Parsing source adblock syntax, combining multiple unrelated lists, automatic policy classification, country databases, and editing a user's full sing-box config are out of the first milestone.

## 3. Proposed layout

```text
config/
  custom-rules.json         # global IPv6 reject first, then custom domain/port rules
  reject-rules.json         # mergeable route fragment for the upstream SRS list
cmd/
  route-rules/main.go       # Go generator CLI
rules/
  custom-rules.json         # machine-readable custom-rule source
  custom-rules.md           # human-readable personal routing entries
docs/
  plan.md
  custom-settings.md       # user-specific routing and rule preferences
```

The upstream list remains hosted by its maintainer. The repository stores only the small route integration fragment, not a stale copy of the full list.

## 4. Upstream

Use the upstream's Rule 13 full SRS artifact:

```text
https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs
```

The upstream README identifies Rule 13 as sing-box 1.12+ SRS and says generated rule files move to the `dist` branch and update every eight hours. Rule 13' is the Lite SRS alternative; the upstream describes Lite variants as targeting domestic domains with a smaller footprint. Keep these endpoints and compatibility notes in this document so the dependency can be reviewed when upstream changes.

The upstream repository is GPL-3.0. Keep its attribution and license visible; before publishing any copied or transformed rule data, review the upstream license and its included-source terms. The initial integration references the hosted SRS file and does not copy its contents into this repository.

## 5. Output contract

### Remote rule set

The snippet declares a `remote` rule set with `format: binary`, a stable tag, the upstream SRS URL, and `update_interval: 8h`.

### Route snippet

Emit a route rule that references the stable rule-set tag and uses the current `reject` action. Keep the snippet mergeable and do not claim it is a complete sing-box config.

### Merge and deduplication

Before output, combine entries only when both their matcher type and action are identical, and deduplicate matcher values. Keep different matcher types (for example, `domain` and `port`) as separate route rules even when their action is the same. Never combine rules with conflicting actions. Keep the global IPv6 reject rule as one standalone first rule; keep the upstream rule-set reference separate.

### Rule ordering

The single global IPv6 reject rule in `config/custom-rules.json` must be the first entry in the final `route.rules` list. DNS interception for TCP/UDP port 53 follows it, then the other custom domain and port rules, the upstream reject rule-set, and other route rules. It rejects connections whose destination is IPv6 when the route matcher can see the IPv6 destination, regardless of later domain or port rules. Domain requests that have not resolved to an IP at matching time require compatible DNS/routing behavior for the same guarantee. Unmatched traffic uses the user's final proxy policy.

## 6. Go generator and GitHub builds

Use Go 1.23+ for a standard-library-only command line generator. The canonical custom-rule input is `rules/custom-rules.json`; the generated sing-box fragment is `config/custom-rules.json`.

The generator always emits one global `::/0` IPv6 reject rule first and rejects additional custom IPv6 CIDRs. It then emits DNS hijacking for TCP/UDP port 53, followed by the merged custom route rules. It merges values only when matcher type and action are the same, normalizes values before deduplication, and keeps different matcher types as separate route rules.

The generated DNS section routes explicitly direct custom domains through AliDNS DoH over `DIRECT`. The default resolver is Cloudflare DoH over `PROXY`, using an IP literal with the matching TLS server name. `route.default_domain_resolver` uses AliDNS to bootstrap proxy endpoint hostnames and avoid a DNS/proxy loop. DNS requests must be intercepted by the relevant inbound for this policy to prevent system DNS bypass.

GitHub Actions builds Linux, Windows, and macOS binaries for amd64 and arm64, generates the JSON fragment, and uploads both as a 30-day workflow artifact on pushes to `sing-box` or manual dispatch.

## 7. Validation and compatibility

- Keep the upstream URL, SRS format, and eight-hour refresh interval aligned.
- The upstream identifies its sing-box outputs as compatible with sing-box 1.12+; record this minimum in the integration docs.
- Keep route-rule actions aligned with the current sing-box action schema.
- Do not silently fall back to an alternate upstream if this URL is unavailable; a stale or changed feed should be visible to the user.

## 8. Development stages

1. Add the upstream remote SRS reject fragment.
2. Add a Lite profile fragment if the user wants smaller domestic-only coverage.
3. Validate the fragment against the chosen minimum sing-box version.
4. Add optional source mirroring only if availability or offline use requires it.
5. Review upstream licensing and attribution before publishing derived rule data.

## 9. Decisions still needed

- Should the default stay on the full Rule 13 list, with Rule 13' as an optional Lite profile?
- Should we mirror the SRS artifact into our own releases, or keep using the upstream remote URL?
- What additional non-reject policies should this branch generate after the ad-filter integration?

## References

- [sing-box rule-set source format](https://sing-box.sagernet.org/configuration/rule-set/source-format/)
- [sing-box route rules](https://sing-box.sagernet.org/configuration/route/rule/)
- [sing-box route rule actions](https://sing-box.sagernet.org/configuration/route/rule_action/)
- [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)
