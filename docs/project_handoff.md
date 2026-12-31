# Current project handoff

- **Updated** — 2026-12-31 UTC. The reviewed `sing-box` baseline was `06c602ec58f914cdac0b38062491193850f66b66`, built by [run 52921573679](https://github.com/lyleee0083/route-rules/actions/runs/52921573679).
- **Objective** — Reject incomplete filter pairs and stale provider records before publication. The [record contract](../upstream/records/README.md) describes the required headers, supported formats and replay checks.
- **Regression evidence** — The baseline accepted seven incomplete or inconsistent filter pairs and missed substitutions in all four YAML records during provider verification. The focused tests now reject these inputs.
- **Local evidence** — Replayed the pinned MRS conversions, provider records and Geo aggregates on Linux AMD64. The temporary runtime package matched the baseline artifact byte for byte. The fixed mappings and retained snapshots are unchanged.
- **Verification** — Use the [branch workflow](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml?query=branch%3Asing-box) to identify the successful build and post-sync commit for deployment. Local builds are test-only.
- **Next** — Verify TUN operation and recovery on a device with private settings and the verified package.
