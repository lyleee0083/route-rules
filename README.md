# route-rules · sing-box

Generate proxy routing rules for the sing-box core with a Go command line tool. The source of truth for personal rules is `rules/custom-rules.json`; generated output is `config/custom-rules.json`.

This branch merges custom rules with the full `217heidai/adblockfilters` upstream into one deduplicated reject SRS, then publishes it for use by sing-box. It keeps rule data separate from a user's sing-box outbounds and other private configuration.

See the [implementation plan](docs/plan.md), [custom settings](docs/custom-settings.md), and [custom rules](rules/custom-rules.md).

## Status

`config/custom-rules.json` puts the single global IPv6 reject rule first, then DNS interception, one combined custom+upstream reject rule-set, and custom direct/proxy rules. Direct-domain DNS uses AliDNS DoH; other DNS defaults to Cloudflare DoH through `PROXY`. The merged SRS is published to the `dist` branch every eight hours. See [upstream notices and output URL](UPSTREAM-NOTICE.md).

## Generate locally

Requires Go 1.23 or newer:

```sh
New-Item -ItemType Directory -Force work, dist
Invoke-WebRequest -Uri https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json -OutFile work/adblocksingbox.json
go run ./cmd/route-rules -upstream work/adblocksingbox.json -output config/custom-rules.json -reject-output dist/reject-rules.json
sing-box rule-set compile --output dist/reject-rules.srs dist/reject-rules.json
```

The generator merges custom reject entries with the upstream matchers, deduplicates normalized values across both sources, and emits one `::/0` reject rule first. Reject wins over direct, and direct wins over proxy; lower-priority entries fully covered by higher-priority rules are omitted. Additional IPv6 CIDRs are rejected. Use the sing-box 1.12.0 compiler to keep the SRS compatible with the documented minimum.

## GitHub build artifacts

GitHub Actions runs on pushes to the `sing-box` branch, on an eight-hour schedule, or by manual dispatch. It downloads upstream JSON, merges and deduplicates every rule, compiles one SRS, publishes the usable config and ruleset to the `dist` branch, and builds Linux, Windows, and macOS binaries for amd64 and arm64. The run's **Artifacts** are retained for 30 days.
