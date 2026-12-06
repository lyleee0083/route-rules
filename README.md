# route-rules · sing-box

Generate proxy routing rules for the sing-box core with a Go command line tool. The source of truth for personal rules is `rules/custom-rules.json`; generated output is `config/custom-rules.json`.

This branch integrates the `217heidai/adblockfilters` upstream as a sing-box reject rule set. It keeps rule data separate from a user's sing-box outbounds, DNS servers, and other private configuration.

See the [implementation plan](docs/plan.md), [custom settings](docs/custom-settings.md), and [custom rules](rules/custom-rules.md).

## Status

Initial integration. `config/custom-rules.json` puts the single global IPv6 reject rule first, then DNS interception and retained custom domain/port rules. It also routes direct-domain DNS through AliDNS DoH and defaults other DNS to Cloudflare DoH through `PROXY`. `config/reject-rules.json` loads the upstream full SRS list remotely and rejects matches. The upstream also publishes a smaller Lite variant.

## Generate locally

Requires Go 1.23 or newer:

```sh
go run ./cmd/route-rules
```

Use `-input` and `-output` to choose other paths. The generator merges values only when matcher type and action match, deduplicates normalized values, and always emits one `::/0` reject rule first. Custom IPv6 CIDRs are rejected.

## GitHub build artifacts

GitHub Actions runs on pushes to the `sing-box` branch that change the generator or rules, and can also be started from **Actions → Build route-rules → Run workflow**. Each run generates the custom JSON fragment, includes the upstream reject fragment, and builds binaries for Linux, Windows, and macOS on amd64 and arm64. Download them from that run's **Artifacts** section; artifacts are retained for 30 days.
