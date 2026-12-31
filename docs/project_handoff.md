# Current project handoff

- **Updated** — 2026-12-31 UTC. The reviewed remote baseline on `sing-box` was `f98489a1245689600ba505855ad408ca63d84b6e`, built by [run 52918987561](https://github.com/lyleee0083/route-rules/actions/runs/52918987561).
- **Changes since the baseline** — Resolve both text inputs before clipping fallback routes. Retain hosts with underscores, verify compiled exception expressions and restrict publication to reviewed paths. See the [record contract](../upstream/records/README.md#adblock-text-records) and [manifest](../upstream/records/manifest.json) for the current formats and source identities.
- **Local evidence** — The baseline lost direct and proxy fallbacks in regression cases. Replaying the same snapshots with the correction restored two direct and five proxy suffixes. The temporary Linux AMD64 test confirmed that a blocked parent and its exempt child produce different matches.
- **Verification** — Check the [branch workflow](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml?query=branch%3Asing-box) for the exact post-sync revision and artifact before deployment. Local outputs are test-only.
- **Next** — Verify TUN operation and recovery on a device using the verified artifact and a private configuration.
