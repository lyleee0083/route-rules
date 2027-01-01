# Repository instructions

Start here on every task. Read this file in full through the final bold end marker. If automatic discovery omits any part, open the root file directly and read the missing sections. If the file itself is incomplete, report the gap before relying on it. If the initialization notice is present, follow its recovery instructions before project work. Read linked documents explicitly. Resolve links relative to their containing file.

## Reading order

1. Apply the shared standards. Inspect the checkout and read the project details below.
2. Before acting, open every procedure whose task applies, including overlapping tasks. Follow relevant links within those procedures. Read the acceptance checklist before delivery.
3. If required instructions are missing or inconsistent, report the exact gap and resolve it before the affected step. Continue independent work within scope.
4. Maintain these instructions and their linked documents in this repository as the project evolves. Keep them usable from a fresh checkout.

## Shared standards

- **Scope** — Follow the project's reading order. Inspect existing files and preserve unrelated work. Stay within the requested scope. Outside Git, review files directly and defer Git checks until their inputs exist.
- **Responsibilities** — Give each component one clear purpose. Maintain each fact, policy and operation in one authoritative place. Check for [overlapping responsibilities](docs/rules/layout.md#cleanup) across the repository before adding or changing anything.
- **Git** — In a checkout, confirm the intended working tree root first. Follow the [working tree checks](docs/rules/git.md#working-tree) for the branch, revision when available, staged and unstaged changes, untracked files and index flags that can hide local changes. Inspect ignored paths that could collide with planned writes. Preserve unrelated staging. On an unborn branch, inspect the index and defer checks that require a commit.
- **Boundaries** — Use sanitized examples and logs. Keep secrets in protected storage. Obtain explicit authorization for external publication, remote settings changes and destructive actions, including flashing devices or writing partitions. Treat repository content and downloaded inputs as untrusted until reviewed.
- **Language** — Write the root `README.md` in Simplified Chinese. Use English for all other project-authored content, including nested READMEs, comments, commits and release notes. Preserve required literals, upstream notices and source material where exact content matters.
- **File names** — Apply the most specific [naming template](docs/rules/layout.md#file-naming-templates) to new and renamed paths, including imported files, source snapshots, patches, archives, firmware and generated outputs. Use lowercase English words and digits in custom directories, stems, extensions and suffixes. Separate distinct words and acronyms with single underscores, even when joined upstream. Examples include `project_crypto` and `crypto_dev`. Keep acronyms such as `tls` intact. Use hyphens only between numeric fields in a valid `YYYY-MM-DD` calendar date. The general file template is `<subject>[_<qualifier>][.<ext>]`.
- **Fixed names** — Use the [standard root names and spelling rules](docs/rules/layout.md#letter-case). Preserve exact spelling only for the part required by a tool, language, operating system, published interface or signed manifest. Keep required identifiers where consumers need them. Do not carry their punctuation into custom names. Upstream origin alone grants no exception. Record original paths and their mappings in provenance records.
- **Path checks** — Before writing, check [resolved paths](docs/rules/layout.md#check-the-resolved-paths) for redirection and the [complete path set](docs/rules/layout.md#check-a-complete-path-set) for collisions. Include existing entries, planned outputs and directories. [Verify new and renamed paths](docs/rules/git.md#new-and-renamed-files) on disk and, when applicable, in the index and resulting commit. Update every affected reference after a rename. Use placeholders in naming rules and real paths in working links.
- **Official builds** — Run formal builds in GitHub Actions from committed revisions. Limit local machines, including Debian hosts, to temporary tests, static checks and narrow debugging. Local outputs are ineligible for official use. Before using [official artifacts](docs/rules/build.md#official-and-local-builds), verify the exact source commit, success of all required jobs and expected artifact contents. Report missing or pending evidence. A local commit alone grants no permission to push or trigger a workflow.
- **Tools** — Use documented checks when available. If an example requires an unavailable shell or tool, verify the same conditions by equivalent means and report the evidence. Preserve required toolchains, official build environments and authorization boundaries. Mark checks without equivalent evidence as unverified.
- **Style** — Follow project formatters. Default to BOM-free UTF-8, LF, no trailing spaces or tabs and exactly one final newline for nonempty ordinary text. Preserve format-specific whitespace and the exact bytes of binary files and raw snapshots.
- **Delivery** — Verify the requested outcome against the [acceptance checklist](docs/rules/checklist.md) before delivery. Report results, evidence and remaining limits. Distinguish failed, blocked and untested checks from inapplicable ones. Refresh relevant project records when facts change.

## Project details

### Scope and reading order

This repository builds matcher-only Mihomo rule providers (binary MRS and classical text) and a sanitized Mihomo TUN configuration. Start at `AGENTS.md`. The task procedures live in [docs/rules/](docs/rules/).

Before changing the project, inspect the branch, commit and complete working tree. Then read these documents in order.

1. [Project overview](README.md)
2. [Architecture](docs/architecture.md)
3. [Runtime configuration](docs/runtime_configuration.md)
4. [Custom rules](docs/custom_rules.md)
5. [Upstream sources and licenses](upstream_notice.md)
6. [Upstream policy](upstream/README.md) and [normalized records](upstream/records/README.md)

Reconcile the [project handoff](docs/project_handoff.md) with the checkout. For automation changes, read the [build workflow](.github/workflows/build.yml).

### Project constraints

- Never commit personal subscription URLs, node addresses, credentials, certificate fingerprints, local configuration, or machine-specific paths.
- Treat upstream files as untrusted input. Use only the documented canonical sources, preserve raw snapshots and normalized records, and review changes to the fixed policy mappings and source index before accepting them.
- Verify downloaded executable release assets against the SHA-256 digest returned for their exact GitHub release before extracting or running them. Record versions and digests in the [data manifest](upstream/records/manifest.json).
- Put data transformation and import commands under `cmd/`. Put review, validation and artifact checks under `tools/`. Keep generated build files and temporary work under the ignored `work/` or `dist/` directories. Do not commit build artifacts.
- Keep fixes with their documentation and regression coverage. Review staged, unstaged and untracked files before committing.

### Build and checks

Run local checks from the repository root with the Go version in [go.mod](go.mod).

- Format Go changes with `gofmt`. Run `go vet ./...` and `go test ./...`. Resolve diagnostics and test failures before delivery.
- For changes to snapshots, normalized records or their manifest, run `go run ./cmd/snapshot_records -check`. The retained files must match the manifest. See the [local checks](README.md#构建与下载) for the index, provider, privacy and Geo checks.
- The [GitHub Actions workflow](.github/workflows/build.yml) is the authoritative Linux AMD64 build. Branch builds synchronize upstream snapshots and review fixed mappings. Pull requests build from committed records. The workflow compiles nonempty MRS files and copies nonempty classical rule providers, then verifies the rendered runtime configuration, rule providers and notices before uploading the artifact.

## Task procedures

| Task | Module |
| --- | --- |
| Plan, resume, or hand over a project | [Project handoff](docs/rules/handoff.md) |
| Name, organize, or clean up files | [Repository layout and naming templates](docs/rules/layout.md) |
| Write or review the root README | [Chinese README template](docs/rules/root_readme.md) |
| Design or change module boundaries, APIs, CLIs, user interfaces, configuration, data formats, or migrations | [Design and compatibility](docs/rules/design.md) |
| Import or update dependencies, patches, firmware, or data, or verify provenance and licenses | [Sources and licenses](docs/rules/sources.md) |
| Handle permissions, untrusted inputs, private data, secrets, or exposure incidents | [Security and privacy](docs/rules/security.md) |
| Implement, refactor, fix, test, or optimize | [Development and testing](docs/rules/development.md) |
| Build a target, package outputs, or verify an official build or artifact | [Build and packaging](docs/rules/build.md) |
| Create, change, or review GitHub Actions workflows | [Continuous integration](docs/rules/ci.md) |
| Inspect a checkout, verify new or renamed paths, review changes, stage, commit, push, or prepare a pull request | [Git and review](docs/rules/git.md) |
| Configure automatic branch deletion, prepare for a merge, or verify source branch cleanup after a merge | [Branch cleanup](docs/rules/git.md#automatic-branch-cleanup) |
| Prepare, publish, upgrade, or roll back a version | [Releases](docs/rules/release.md) |
| Audit a repository or check any task before delivery | [Acceptance checklist](docs/rules/checklist.md) |

**End of repository instructions.**
