# Current project handoff

## Local upstream synchronization

The 2027-01-02 local candidate synchronized Aethersailor and 217heidai to
the revisions in the [data manifest](../upstream/records/manifest.json).
The release and Mihomo Alpha were unchanged. Source verification, module
verification, vet, race tests, snapshot, privacy, index, Geo, provider and
runtime checks passed locally. A new hosted build and published artifact
remain unverified.

- **Updated** — 2027-01-01 UTC.
- **Baseline** — Verified [build 53162077504](https://github.com/lyleee0083/route-rules/actions/runs/53162077504) for `mihomo` commit `37f2601537e9819397388a33fafbb40b5338e36d`. Artifact `18410447753` contains 13 MRS and 5 classical YAML providers, the rendered configuration and three notices. The ZIP digest and all file contents matched the verified build metadata and local integration checks.
- **Scope** — Preserve the [approved differences](runtime_configuration.md#branch-parity-and-approved-differences). Both branches use the same [route order](../internal/policy/order.go) and [priority checks](../tools/output_check/coverage.go), including partial port overlaps. Matcher validation rejects additional null or empty fields and zero ports. Mihomo validates template keys before pruning empty providers.
- **Verification** — Linux AMD64, Go 1.27.5, sing-box `1.15.0-beta.8` and Mihomo `alpha-5b0deda`. Formatting, module checks, vet, tests with and without the race detector, snapshot, provider, privacy, Geo, source and index checks passed. The baseline snapshots yielded 362,409 matching compiler input entries including exception layers and excluding the derived DNS intersection. Each core passed 127 loopback DNS routing cases with simulated upstreams. Blocked A queries returned REFUSED and AAAA queries returned empty NOERROR.
- **Next** — For each [branch build](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml?query=branch%3Amihomo), verify the build source revision, jobs and artifact before deployment. Recheck parity against matching snapshots after upstream synchronization. Device TUN operation and recovery remain untested.
