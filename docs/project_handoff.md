# Current project handoff

- **Updated** — 2026-12-26 UTC on `sing-box`.
- **Baseline** — [Run 184](https://github.com/lyleee0083/route-rules/actions/runs/51940076272) built `0ba04d4310843fa4e1826a5fe0af4037aee27085`. All four jobs passed. The downloaded snapshot matched the checkout. The runtime ZIP passed digest, inventory, matcher and configuration checks.
- **Change** — The [importer](../upstream/records/README.md#generating-records) writes aggregates directly to the records tree. The generator, compiler and validator share the policy inventory. The fixed mapping and accepted baselines are unchanged.
- **Local verification** — On Linux AMD64 with Go 1.27.5, replay with Mihomo `alpha-1014944` reproduced all 15 normalized records. Only the Mihomo version and digest changed in the replay manifest. The [integration test](architecture.md#runtime-verification) matched all 18 compiler inputs and 15 runtime files against the baseline.
- **Next** — For a new checkout, match its revision to the [successful build](../README.md#正式构建与下载) before device testing. TUN operation and recovery on a device remain unverified.
