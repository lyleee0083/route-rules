# sing-box rule generator: implementation plan

## 1. Goal

Build a repeatable sing-box rule generator on the `sing-box` branch. Each build normalizes and deduplicates upstream and custom matchers, applies custom-over-upstream priority, compiles the non-shadowed upstream reject remainder to SRS, and emits a route/DNS config that uses both custom policies and that SRS.

The project generates matching data and route/DNS fragments. It does not generate proxy credentials, inbound listeners, or a complete personal sing-box configuration.

## 2. Initial scope

The first usable version should:

1. Download `217heidai/adblockfilters` Rule 12, its full sing-box JSON source, as the mergeable upstream input.
2. Merge upstream and custom reject matchers, compile one SRS with the sing-box 1.12.0 compiler, and upload the generated JSON/SRS files as a GitHub Actions artifact every eight hours.
3. Emit a mergeable route/DNS fragment referencing a local SRS file.
4. Keep Rule 12'/13' documented as a future Lite alternative for smaller, domestic-domain-only coverage.
5. Preserve upstream attribution and license information in the source repository; keep generated outputs in workflow artifacts only.

Parsing adblock subscription syntax, combining unrelated external lists, automatic policy classification, country databases, and editing a user's full sing-box config are out of the first milestone.

## 3. Proposed layout

```text
config/
  custom-rules.json         # generated route/DNS config referencing merged SRS
cmd/
  route-rules/main.go       # Go generator CLI
rules/
  custom-rules.json         # machine-readable custom-rule source
  custom-rules.md           # human-readable personal routing entries
docs/
  plan.md
  custom-settings.md       # user-specific routing and rule preferences
```

The upstream source is downloaded during builds, not committed. The workflow's temporary `dist/` directory stages the merged source JSON, compiled SRS, and generated config before upload; it is not a Git branch.

## 4. Upstream

Use the upstream's Rule 12 full sing-box JSON source as merge input:

```text
https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json
```

The upstream README identifies Rule 12 as the full sing-box JSON source and Rule 13 as the sing-box SRS output. This project consumes the JSON representation so values can be normalized, deduplicated, and compared against custom policy. It compiles the remaining upstream reject rules to SRS. The upstream updates every eight hours. Rule 12'/13' are Lite alternatives.

The upstream repository is GPL-3.0. Keep its attribution and license visible alongside generated rule data; before publishing or changing the build, review the upstream license and included-source terms. See `UPSTREAM-NOTICE.md` and `LICENSES/`.

## 5. Output contract

### Local rule set

The snippet declares one `local` rule set with `format: binary`, the stable tag `reject-upstream-residual`, and path `reject-rules.srs`. Place this file beside the full local runtime config; the runtime-config generator resolves the path to an absolute local path.

### Route snippet

Emit a route rule that references the stable rule-set tag and uses the current `reject` action. Keep the snippet mergeable and do not claim it is a complete sing-box config.

### Merge and deduplication

Before output, normalize and deduplicate values by matcher type and action. Custom rules outrank the upstream reject source; within custom rules resolve conflicts as `reject` > `direct` > `proxy`. Remove matcher values fully shadowed by a higher-priority custom rule from the lower-priority output. Different matcher types remain separate so their behavior is preserved.

### Rule ordering

The single global IPv6 reject rule in `config/custom-rules.json` must be the first entry in the final `route.rules` list. It is followed by custom reject, direct, and proxy rules, then the residual upstream reject rule-set. No route rule redirects or hijacks DNS traffic. DNS settings in this fragment apply only to queries explicitly sent to sing-box's DNS module; application DNS and other DNS strategies remain under application or external policy control. The IPv6 rule rejects connections whose destination is IPv6 when the route matcher can see the IPv6 destination. Domain requests that have not resolved to an IP at matching time require compatible DNS/routing behavior for the same guarantee. Unmatched traffic uses the user's final proxy policy.

## 6. Go generator and GitHub builds

Use Go 1.23+ for a standard-library-only command line generator. The canonical custom-rule input is `rules/custom-rules.json`; the generated sing-box fragment is `config/custom-rules.json`.

The generator always emits one global `::/0` IPv6 reject rule first and rejects additional custom IPv6 CIDRs. It then emits custom reject/direct/proxy rules in priority order and one residual upstream reject-rule-set rule. It removes upstream values fully covered by custom rules, writes the deduplicated remainder as source JSON, and compiles that source to SRS.

The generated DNS section routes explicitly direct custom domains through AliDNS DoH over `DIRECT`. The default resolver is Cloudflare DoH over `PROXY`, using an IP literal with the matching TLS server name. `route.default_domain_resolver` uses AliDNS to bootstrap proxy endpoint hostnames and avoid a DNS/proxy loop. The fragment does not redirect or hijack DNS traffic; these settings are used only when a query is explicitly sent to sing-box's DNS module. Applications and other DNS policies may handle their own DNS traffic.

GitHub Actions downloads upstream JSON, merges and deduplicates it with custom rules, compiles the merged SRS with sing-box 1.12.0, and uploads only the generated JSON/SRS files as a 30-day workflow artifact. It runs on push, every eight hours, or manual dispatch; it does not publish a `dist` branch or build CLI binaries.

## 7. Validation and compatibility

- Keep the upstream URL, SRS format, and eight-hour workflow schedule aligned.
- The upstream identifies its sing-box outputs as compatible with sing-box 1.12+; record this minimum in the integration docs.
- Keep route-rule actions aligned with the current sing-box action schema.
- Do not silently fall back to an alternate upstream if this URL is unavailable; a stale or changed feed should be visible to the user.

## 8. Development stages

1. Download the upstream JSON source.
2. Normalize/deduplicate it and remove values fully covered by custom policy.
3. Compile the residual upstream SRS and upload generated JSON/SRS files as an Actions artifact.
4. Keep upstream licensing and attribution in the source repository.

## 9. Decisions still needed

- Should the Lite JSON source be exposed as an optional build profile?
- What additional custom routing policies should this branch generate?

## References

- [sing-box rule-set source format](https://sing-box.sagernet.org/configuration/rule-set/source-format/)
- [sing-box route rules](https://sing-box.sagernet.org/configuration/route/rule/)
- [sing-box route rule actions](https://sing-box.sagernet.org/configuration/route/rule_action/)
- [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)
