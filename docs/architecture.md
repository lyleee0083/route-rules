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
| [`config/sing-box.runtime.template.json`](../config/sing-box.runtime.template.json) | Manually maintained runtime configuration and SRS references. |
| [`config/sing-box-outbound-examples.json`](../config/sing-box-outbound-examples.json) | Sanitized outbound examples for reference. |
| [`docs/`](./) | Architecture, runtime configuration, custom rules, and the current handoff. |
| [`upstream/data/`](../upstream/data/) | Retained source snapshots, including original upstream files. |
| [`upstream/records/`](../upstream/records/) | Normalized, readable records and build inputs derived from snapshots. |
| [`upstream/`](../upstream/) | Fixed policy mappings and accepted semantic baselines. |
| [`internal/`](../internal/) | Shared internal helpers used by project commands. |
| [`cmd/`](../cmd/) | Data import, snapshot conversion, and rule merging commands. |
| [`tools/`](../tools/) | Review and artifact validation commands. |
| [`.github/workflows/build.yml`](../.github/workflows/build.yml) | Snapshot synchronization, review gates, SRS compilation, and artifact checks. |
| [`licenses/`](../licenses/) and [`upstream-notice.md`](../upstream-notice.md) | Upstream license copies, source attribution, and redistribution notes. |

The exact upstream URLs, revisions, transformations, and license information are maintained in the [upstream notice](../upstream-notice.md). The data and record directory contracts are documented in [`upstream/README.md`](../upstream/README.md) and [`upstream/records/README.md`](../upstream/records/README.md).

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

The sync job downloads the canonical source snapshots and required converter tools. It verifies executable release assets and checksum-bearing downloads against the matching upstream SHA-256 metadata, retains the raw snapshots, and generates normalized records. When snapshots or records change, a separate write-enabled job validates and commits those paths. Pull requests run the build against the candidate's committed records with read-only repository permissions; they do not sync or commit upstream updates. The build verifies the committed record manifest and policy baselines, replays both Loyalsoldier DAT files to verify the normalized records and domain/IP aggregates, then reads upstream matcher data from committed records.

The build merges custom input with upstream records using the fixed mappings under `upstream/`. Changes to monitored indexes, Geo category boundaries or proven coverage stop the build for review. A rule-data refresh with unchanged accepted mappings can proceed automatically. The sync/build workflow and detailed source policy are documented in the [upstream notice](../upstream-notice.md).

## Local checks against the committed snapshot

From the repository root, run `go run ./cmd/snapshot-records -check`, `go run ./tools/index-check`, and `go run ./tools/geodata-check` before running `go run ./cmd/route-rules`. These commands use the committed snapshot and normalized records. The generator writes temporary JSON sources to `work/rulesets/` by default. The build workflow compiles the nonempty sources and validates the rendered runtime package.

## Outputs and boundaries

SRS files contain matchers only; route actions remain in the runtime configuration. The generator and validator share the [six policy groups](../internal/policy/order.go). Custom rules precede all upstream rules. Each source uses `reject > direct > proxy`. Destination port 123 belongs to custom direct. The generator removes covered matchers from later groups and leaves intersections between different matcher kinds to first-match evaluation. The two China IPv4 lists are merged into the upstream route direct set. The build compiles each non-empty matcher set with `sing-box rule-set compile`, renders the template without references to empty sets, validates the result, and uploads the `config/` tree as a GitHub Actions artifact. DNS rule sets contain domain matchers. The runtime route order and local configuration behavior are described in [Runtime configuration](runtime-configuration.md); the custom input schema and its priority rules are described in [Custom routing rules](custom-rules.md).

Raw snapshots, normalized records, and build inputs have separate roles and are not interchangeable. Keep source snapshots at their canonical names and keep generated build files under the ignored `work/` or `dist/` directories. Do not add personal settings to any of these public inputs.
