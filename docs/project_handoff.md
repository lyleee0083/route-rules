# Current project handoff

- **Updated** — 2027-01-02 UTC.
- **Baseline** — [Successful Mihomo build 53322986772](https://github.com/lyleee0083/route-rules/actions/runs/53322986772) used source commit `e822f391c1c2bf4348ba452ad1be59c2a611b73a`. Its artifact is named `route_rules_e822f391c1c2bf4348ba452ad1be59c2a611b73a_build_53322986772_1`.
- **Scope** — Preserve the [approved differences](runtime_configuration.md#branch-parity-and-approved-differences). The branches share custom policy, upstream snapshots and normalized matcher semantics. Core-specific record encodings and runtime configuration differ.
- **Verification** — Go 1.27.5 vet, tests, snapshot, provider, index, Geo and privacy checks passed for the current Mihomo data. Both branch builds passed. The TUN DNS templates cover TCP and UDP at their respective virtual addresses.
- **Next** — Verify the source commit, successful jobs and artifact digest of the [next build](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml?query=branch%3Amihomo) before deployment. Recheck shared snapshots and matcher semantics after synchronization. Device TUN operation and recovery remain untested.
