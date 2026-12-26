# Current project handoff

- **Updated** — 2026-12-26 UTC on `sing-box`.
- **Baseline** — [Run 183](https://github.com/lyleee0083/route-rules/actions/runs/51938047159) built `0ce85cca92c4624569022b28dfeb02673289f96f`. All four jobs passed. The downloaded snapshot matched the checkout. The runtime ZIP passed digest, inventory, matcher and configuration checks.
- **Change** — Consolidate [overlapping responsibilities](rules/layout.md#cleanup) in the documentation, rule processing and workflow. The fixed policy and accepted baselines remain unchanged.
- **Local verification** — On Linux AMD64 with Go 1.27.5, the snapshot replay reproduced all 15 records and their manifest. The [integration test](architecture.md#runtime-verification) matched all 18 compiler inputs and 15 runtime files against the baseline.
- **Next** — For a new checkout, match its revision to the [successful build](../README.md#正式构建与下载) before device testing. TUN operation and recovery on a device remain unverified.
