# Repository guidance

## Project constraints

- Keep the root `README.md` in Simplified Chinese. Write all other project-authored content in English.
- Never commit personal subscription URLs, node addresses, credentials, certificate fingerprints, local configuration, or machine-specific paths.
- Treat upstream files as untrusted input. Use only the documented canonical sources, preserve raw snapshots and normalized records, and review changes to the fixed policy mappings and source index before accepting them.
- Keep generated files and temporary work under the ignored `work/` or `dist/` directories. Do not commit build artifacts.
- Verify downloaded executable release assets against the SHA-256 digest returned for their exact GitHub release before extracting or running them, then record the versions and digests in the data manifest.

## Reading order

Before changing the project, inspect the branch, commit, and complete working tree. Then read:

1. [`README.md`](README.md)
2. [`docs/architecture.md`](docs/architecture.md)
3. [`docs/runtime-configuration.md`](docs/runtime-configuration.md)
4. [`docs/custom-rules.md`](docs/custom-rules.md)
5. [`upstream-notice.md`](upstream-notice.md)
6. [`upstream/README.md`](upstream/README.md) and [`upstream/records/README.md`](upstream/records/README.md)

Also reconcile the [project handoff](docs/project-handoff.md) with the checkout. For changes to automation, read [`.github/workflows/build.yml`](.github/workflows/build.yml).

Put data transformation and import commands under `cmd/`; put review, validation, and artifact-check commands under `tools/`.

## Build and checks

- `go.mod` declares the Go language version. Format Go changes with `gofmt`.
- Run `go vet ./...` and `go test ./...` for Go changes.
- Run `go run ./cmd/snapshot-records -check` when changing upstream snapshots, normalized records, or their manifest.
- The GitHub Actions workflow is the authoritative end-to-end build. It synchronizes source snapshots, validates the fixed mappings, compiles the runtime SRS files, and verifies the Artifact.

Keep fixes with their documentation and regression coverage. Review staged, unstaged, and untracked files before committing.
