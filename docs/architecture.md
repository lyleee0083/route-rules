# Architecture

This repository combines maintained policy and reviewed upstream rule data into matcher-only sing-box rule sets. A sanitized runtime template assigns route actions and defines TUN, DNS, and outbound behavior. The project does not publish personal subscriptions, credentials, command-line binaries, or a `dist` branch.

## Responsibilities

| Path | Responsibility |
| --- | --- |
| [`README.md`](../README.md) | Chinese project overview and entry point to the maintained documentation. |
| [`AGENTS.md`](../AGENTS.md) | Project constraints, reading order, and development checks. |
| [`go.mod`](../go.mod) | Go module identity and language version. |
| [`.gitignore`](../.gitignore) and [`.gitattributes`](../.gitattributes) | Generated/local file exclusions and repository text/binary handling. |
| [`custom/rules.json`](../custom/rules.json) | Maintainer-owned rule input and action choices. |
| [`config/sing_box_runtime.template.json`](../config/sing_box_runtime.template.json) | Manually maintained runtime configuration and SRS references. |
| [`config/sing_box_outbound_examples.json`](../config/sing_box_outbound_examples.json) | Sanitized outbound examples for reference. |
| [`docs/`](./) | Architecture, runtime configuration, custom rules, and the current handoff. |
| [`upstream/data/`](../upstream/data/) | Retained source snapshots, including original upstream files. |
| [`upstream/records/`](../upstream/records/) | Normalized, readable records and build inputs derived from snapshots. |
| [`upstream/`](../upstream/) | Fixed policy mappings and accepted semantic baselines. |
| [`internal/`](../internal/) | Shared internal helpers used by project commands. |
| [`cmd/`](../cmd/) | Data import, snapshot conversion, and rule merging commands. |
| [`tools/`](../tools/) | Review and artifact validation commands. |
| [`.github/workflows/build.yml`](../.github/workflows/build.yml) | Snapshot synchronization, review gates, SRS compilation, and artifact checks. |
| [`LICENSE`](../LICENSE) | GPL-2.0 terms for project-authored material. |
| [`licenses/`](../licenses/) and [`upstream_notice.md`](../upstream_notice.md) | Upstream license copies, source attribution, and redistribution notes. |

The exact upstream URLs, revisions, transformations, and license information are maintained in the [upstream notice](../upstream_notice.md). The data and record directory contracts are documented in [`upstream/README.md`](../upstream/README.md) and [`upstream/records/README.md`](../upstream/records/README.md).

Project-authored code, configuration, documentation and custom rules are licensed under GPL-2.0 as described in [`LICENSE`](../LICENSE). This does not change the terms for upstream snapshots, derived records or other third-party material; see the [upstream notice](../upstream_notice.md).

## Data flow

```mermaid
flowchart LR
    Sources[Canonical upstream sources] --> Snapshots[upstream/data]
    Snapshots --> Records[upstream/records]
    Records --> Merge[cmd: normalize, clip, and merge]
    Custom[custom/rules.json] --> Merge
    Mapping[upstream policy maps and baselines] --> Review[tools: semantic review gates]
    Records --> Review
    Review --> Merge
    Merge --> Compile[Official sing-box rule-set compiler]
    Template[Runtime template] --> Render[Remove references to empty sets]
    Compile --> Render
    Render --> Check[tools: validate configuration and artifact]
    Check --> Artifact[GitHub Actions artifact]
```

The sync job downloads the canonical source snapshots and required converter tools. It resolves the Aethersailor and adblock branches to full commits before downloading and records those commits in the manifest. It verifies executable release assets and checksum-bearing downloads against the matching upstream SHA-256 metadata, retains the raw snapshots, and generates normalized records. It checks candidate privacy, source provenance, Geo data, MRS records and the index, then builds and validates the complete runtime artifact before passing snapshots to the separate write-enabled job. Failed reviews leave the branch unchanged and upload the available reports. Pull requests run the build against the candidate's committed records with read-only repository permissions. They do not sync or commit upstream updates. The build verifies the committed record manifest, privacy checks, pinned GitHub blobs, tool release assets and data release digests, and policy baselines. It replays the Loyalsoldier DAT files, adblock SRS and Aethersailor MRS files, then reads upstream matcher data from committed records. The candidate and committed builds use the same `tools/build_runtime.sh` validation path.

The build merges custom input with upstream records using the fixed mappings under `upstream/`. Changes to monitored indexes, Geo category boundaries or proven coverage stop the build for review. A rule-data refresh with unchanged accepted mappings can proceed automatically. The sync/build workflow and detailed source policy are documented in the [upstream notice](../upstream_notice.md).

## Local checks against the committed snapshot

From the repository root, run `go run ./cmd/snapshot_records -check`, `go run ./tools/provider_check`, `go run ./tools/index_check`, and `go run ./tools/geo_data_check` before running `go run ./cmd/route_rules`. These commands use the committed snapshot and normalized records. The generator writes temporary JSON sources to `work/rule_sets/` by default. The build workflow compiles the nonempty sources and validates the rendered runtime package.

## Outputs and boundaries

The generator and validator share the [policy order and matcher families](../internal/policy/order.go). The generator splits each source and action into domain, IPv4 and port sets. It removes covered matchers within a family, where the order is always custom before upstream and reject > direct > proxy within each source. The two China IPv4 lists feed `upstream-direct-ip`. The validator checks that IPv4 sets for different policy groups are disjoint, including when an earlier host falls inside a later subnet. Source and destination port coverage is checked separately.

The [runtime template](runtime_configuration.md) assigns actions and resolves intersections between families. It groups custom sets by action, then checks upstream domains, IPs and ports in order. DNS shares the same domain sets. The build compiles each non-empty set once, removes empty references from both policies, validates the result and uploads the `config/` and `notices/` trees. See [Custom routing rules](custom_rules.md) for the input schema and the destination port 123 policy.

Before upload, `go run ./tools/output_check -artifact-dir dist` checks the entire runtime artifact. The root must contain only `config/` and `notices/`. The validator requires the rendered template and its referenced SRS files under `config/`, along with exact copies of the maintained attribution and license files under `notices/`. The checker uses the verified compiler from the same build (`-sing-box`, default `work/sing_box/sing-box`) to decompile each packaged SRS into a fresh temporary directory under `work/`. It compares the resulting matchers with the compiler inputs and removes the temporary directory on return.

Raw snapshots, normalized records, and build inputs have separate roles and are not interchangeable. Preserve source bytes and record original filenames in the [snapshot provenance table](../upstream/data/README.md). Keep generated build files under the ignored `work/` or `dist/` directories. Do not add personal settings to any of these public inputs.
