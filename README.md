# route-rules · sing-box

Generate proxy routing rules for the sing-box core with a Go command line tool. The source of truth for personal rules is `rules/custom-rules.json`; generated output is `config/custom-rules.json`.

This branch merges and deduplicates custom policy with the full `217heidai/adblockfilters` upstream, then uploads the generated sing-box JSON and reject-rule outputs as GitHub Actions artifacts. Custom rules take precedence over upstream reject; within custom rules, reject > direct > proxy.

See the [implementation plan](docs/plan.md), [custom settings](docs/custom-settings.md), and [custom rules](rules/custom-rules.md).

## Status

`config/custom-rules.json` puts the single global IPv6 reject rule first, followed by custom reject/direct/proxy rules and the deduplicated upstream reject remainder. It does not redirect or hijack DNS traffic. Its AliDNS/Cloudflare DNS settings apply only to queries explicitly sent to sing-box's DNS module; applications may use their own DNS handling or other policies. Direct-domain queries use AliDNS DoH through `DIRECT`; other queries handled by sing-box DNS default to Cloudflare DoH through `PROXY`. GitHub Actions uploads the generated JSON and SRS files as run artifacts every eight hours. There is no generated-output branch. See [upstream notices and artifact info](UPSTREAM-NOTICE.md).

## Local sing-box runtime config

The complete TUN runtime config is generated locally from a private subscription document and is Git-ignored. A local exact-name allowlist can select nodes independently of subscription order. The public repository contains only three sanitized outbound examples. See [sing-box runtime config](docs/sing-box-runtime.md).

## Generate locally

Requires Go 1.23 or newer:

```sh
New-Item -ItemType Directory -Force work, dist
Invoke-WebRequest -Uri https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json -OutFile work/adblocksingbox.json
go run ./cmd/route-rules -upstream work/adblocksingbox.json -output config/custom-rules.json -reject-output dist/reject-rules.json
sing-box rule-set compile --output config/reject-rules.srs dist/reject-rules.json
```

The generator normalizes and deduplicates values across both sources, emits one `::/0` reject rule first, and removes upstream entries fully covered by custom rules. Custom rules win over upstream; within custom rules, reject wins over direct, and direct wins over proxy. Additional IPv6 CIDRs are rejected. Use the sing-box 1.12.0 compiler to keep the upstream remainder SRS compatible with the documented minimum.

## GitHub build artifacts

GitHub Actions runs on pushes to the `sing-box` branch, on an eight-hour schedule, or by manual dispatch. It downloads upstream JSON, merges and deduplicates every rule, compiles one SRS, and uploads only `custom-rules.json`, `reject-rules.json`, and `reject-rules.srs` as the run's **Artifacts**. Artifacts are retained for 30 days; no command-line binaries or `dist` branch are produced.
