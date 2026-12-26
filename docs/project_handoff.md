# Current project handoff

- **Updated** — 2026-12-26 UTC on `sing-box`.
- **Baseline** — [Run 185](https://github.com/lyleee0083/route-rules/actions/runs/51972367249) built `c267a9a17d5cc3eebc15c27a052d9a71712e3919`. All four jobs passed. The downloaded snapshot matched the checkout. The runtime ZIP passed digest, inventory, matcher and configuration checks.
- **Change** — [Matcher compaction](architecture.md#coverage-and-clipping) runs on the compiler inputs for each action group. The direct policy for destination port 123 accepts a covering destination range. The fixed mapping, source records and review baselines remain unchanged.
- **Local verification** — On Linux AMD64 with Go 1.27.5, 282 tests passed. An independent comparison against the baseline accounted for 3,598 redundant matchers and confirmed identical IPv4 address coverage. Only the three upstream domain SRS files changed in the [integration test](architecture.md#runtime-verification).
- **Next** — For a new checkout, match its revision to the [successful build](../README.md#正式构建与下载) before device testing. TUN operation and recovery on a device remain unverified.
