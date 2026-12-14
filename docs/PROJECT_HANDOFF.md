# Project handoff

- Updated — 2026-12-14 (Asia/Shanghai)
- Merged changes — Audit PR #1 was merged into `sing-box` as `43f6f6441eef1444194a54a7c6c0543dedad5baa`. The first post-merge upstream sync committed refreshed snapshots and records as `d1bea556eb76cb179de96fc937ceaeaab868a1ec`.
- Objective — Maintain and harden upstream processing, build automation, and repository documentation.
- Progress — GeoSite include paths are constrained to relative category paths. Official sing-box and Mihomo release asset digests are verified and recorded in the upstream manifest; the build verifies the recorded sing-box compiler before use. Downloads and jobs have explicit limits. Release metadata requests use the Actions token. Project-authored documentation follows the repository language convention. `AGENTS.md` records the reading order and checks.
- SRS toolchain — SRS output is produced by `sing-box rule-set compile`; this repository emits rule-set format version 2, supported by sing-box 1.10.0 and later. Compiler choice does not define SRS compatibility: official and LLVM-built binaries can load the same files when both support format v2 and the custom build has not changed the SRS reader. Byte-for-byte output is not guaranteed across builds. CI verifies the exact official release asset recorded in the manifest.
- Build verification — Run #82 encountered a GitHub 403 while requesting release metadata without authentication. The workflow now authenticates those requests. Actions run [#83](https://github.com/lyleee0083/route-rules/actions/runs/49326090087) then completed upstream sync, source review gates, SRS compilation, runtime configuration validation, SRS decompilation checks, and Artifact upload successfully.
- Tool releases — The successful refresh recorded sing-box 1.14.9 and Mihomo v1.19.35, the latest stable releases at the time.
- Artifact — Run #83 produced `route-rules-a9327c0a4d8d12c3de618d60c83aa908a0248ee8`, expiring 2027-01-13.
- Local verification — Go 1.23.12: `gofmt -d cmd tools`, `go test ./...`, `go vet ./...`, and `go run ./cmd/snapshot-records -check` passed. Workflow YAML parsed and all 12 shell blocks passed `bash -n`.
- Remaining — The repository still has no license for project-authored code, configuration, or custom rules; no license has been selected.
- Next — Download the latest successful run's Artifact from GitHub Actions. The scheduled workflow continues to synchronize upstream inputs and rebuild the rule sets.
