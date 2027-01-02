# Current project handoff

- **Updated** — 2027-01-02 UTC.
- **Baseline** — [Successful sing-box build 53322982265](https://github.com/lyleee0083/route-rules/actions/runs/53322982265) used source commit `dbe2b004dceda35e2dfe41849912b1e31ac616dc`. Its artifact is named `route_rules_dbe2b004dceda35e2dfe41849912b1e31ac616dc_build_53322982265_1`.
- **Scope** — Preserve the [approved differences](runtime_configuration.md#branch-parity-and-approved-differences). The branches share custom policy, upstream snapshots and normalized matcher semantics. Core-specific record encodings and runtime configuration differ.
- **Verification** — Go 1.27.5 vet, tests and snapshot checks passed locally. Both branch builds passed. The TUN DNS templates cover TCP and UDP at their respective virtual addresses.
- **Next** — Verify the source commit, successful jobs and artifact digest of the [next build](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml?query=branch%3Asing-box) before deployment. Recheck shared snapshots and matcher semantics after synchronization. Device TUN operation and recovery remain untested.
