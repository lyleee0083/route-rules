# Architecture

The [repository layout](../README.md#仓库结构) identifies the files. The build separates source review, matcher generation and runtime policy so that data refreshes cannot redefine routing actions.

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
    Merge --> Compile[Mihomo MRS compiler and classical YAML providers]
    Template[Runtime YAML template] --> Render[Prune empty providers and collapse active layers]
    Compile --> Render
    Render --> Check[tools: validate configuration and artifact]
    Check --> Artifact[GitHub Actions artifact]
```

## Component boundaries

- **Import.** [Snapshot names](../upstream/data/README.md) preserve the mapping to original files. The [importer](../cmd/upstream_import/) applies the fixed provider map and derives build inputs alongside source records. The [record contract](../upstream/records/README.md) defines the formats and replay checks.
- **Review.** The [review tools](../upstream/README.md#review) compare the candidate with accepted semantic baselines. The [provider checker](../tools/provider_check/) decodes binary MRS domains independently of Mihomo. It shares the YAML parser with the importer and checks each stored record. The Geo review compares the aggregate against policy.
- **Merge.** [Route generation](../cmd/route_rules/) combines [custom input](custom_rules.md) with reviewed records. The importer and generator use [one matcher collection and codec](../internal/rule_set/) for deduplication, stable ordering, JSON record encoding, Mihomo MRS text input export and Mihomo classical YAML export. [Policy](../internal/policy/order.go) defines the provider topology, DNS policy order and connection rule order used by generation and validation.
- **Render.** [The runtime build](../tools/build_runtime.sh) compiles each nonempty `domain` and `ipcidr` provider to binary `.mrs` via verified `mihomo convert-ruleset` and copies each nonempty `classical` YAML provider `.yaml`. `cmd/route_rules` prunes empty providers from `rule-providers`, `dns.nameserver-policy` and `rules` in one pass, collapsing the multi-layer `upstream-reject-domain` expression to only the active layers. The [runtime template](runtime_configuration.md) assigns actions and resolves matches across families. Rule providers hold matchers only. The [TUN policy](runtime_configuration.md#route-order-and-domain-association) avoids payload inspection and shared-IP ambiguity by keeping DNS decisions separate from IP routing. A service that needs a specific TUN outbound must be distinguishable by IP or port.

## Coverage and clipping

The merger subtracts only proven coverage within a family. [IPv4 subtraction](../internal/rule_set/coverage.go) sorts each group by address and removes nested prefixes. It walks the two lists together, splitting a candidate only when an earlier rule covers part of it. A broad earlier prefix stays active until all covered candidates have passed. Source and destination port coverage are independent. The [output checker](../tools/output_check/coverage.go) rejects any remaining overlap between earlier and later groups in the same direction, including a single shared endpoint. The importer and merger share port subtraction for provider exclusions and priority clipping.

The [filter reader](../internal/ad_block/parse.go) compares each JSONL line with its canonical encoding, including the final LF, and checks ordering within each file. The merger keeps each file's decoded records in a separate slice. Appending another source only adds a slice header, so a small second input cannot trigger a copy of the larger one. To measure allocations on the retained records, run `go test ./cmd/route_rules -run '^$' -bench '^BenchmarkReadAdblockRecords$' -benchmem`.

The [filter resolver](../internal/ad_block/effective.go) collects the strongest directive for each host across all slices before applying the [record priorities](../upstream/records/README.md#adblock-text-records) to descendants. It keeps only suffixes that change the inherited decision, producing up to four strictly nested layers (`L0` block, `L1` exception, `L2` important block, `L3` important exception). Connection routing evaluates `L0 AND NOT (L1 AND NOT (L2 AND NOT L3))` via Mihomo `AND`/`NOT` over per-layer binary `.mrs` providers. For Mihomo's ordered `dns.nameserver-policy`, the resolver also computes exact intersections of exception layers (`L1`, `L3`) with `upstream-direct-domain` (using `regexp/syntax` to skip proven disjoint regexes, retaining partial matches within a single label) so exempt direct domains use AliDNS while all other exempt domains use Cloudflare without matching the broader block layer.

Each leaf rule must contain one nonempty matcher field. The reader and writer reject null or empty matchers, zero ports and multiple matcher fields even if one is empty.

Before compilation, each action group drops exact names and narrower suffixes covered by a broader suffix, removes nested IPv4 prefixes and merges adjacent or overlapping port ranges. An individual port covered by a range in the same direction is redundant. Keywords can cover narrower keywords, names or suffixes. A regex can cover an exact name. A suffix cannot displace a regex unless complete labels are guaranteed. For example, `example\.org$` also matches `notexample.org`.

Commands write generated records, reports and provider inputs through [temporary sibling files](../internal/path_check/output.go). Output directories must have real directory components. Replacing a file leaves other hard links to the previous contents intact.

## Publication checks

The [workflow](../.github/workflows/build.yml) runs the same runtime validation on the candidate and the committed records. A failed candidate review leaves the branch unchanged and uploads available reports. Only the separate publisher can commit snapshots to the branch.

The [download helper](../tools/download_assets.sh) installs the verified Mihomo Alpha executable for both builds. [Provenance validation](../internal/provenance/metadata.go) enforces consistent source revisions, Mihomo Alpha version format and lowercase SHA-256 digests.

The publisher receives the artifact name and ZIP SHA-256, [checks the unopened archive](../tools/upstream_artifact_check/archive.go) against the checkout and extracts into a fresh directory. Only existing snapshot and record paths are eligible. Both directory READMEs must remain byte-identical. The publisher checks the manifest and privacy again, then compares each staged Git blob and mode with the reviewed file.

The publisher compares the commit tree to the reviewed index tree and checks the parent of each new commit. The build checks its actual checkout against the resulting commit ID or the pull request revision. Pull request commands use public GitHub metadata without a token. A rate limit or missing release stops verification.

## Runtime verification

After the [local checks](../README.md#本地检查), run `go run ./cmd/route_rules` to inspect the Mihomo provider inputs in `work/rule_sets/`. The renderer validates the full provider and DNS policy key order before dropping empty providers. The generator prints the provider name, file stem, behavior, format and rule count as tab-separated fields on standard output. Summary counts go to standard error. The build script uses the reported counts to skip empty files. [Mihomo provider expansion](../internal/policy/mihomo.go) uses the shared route order and supplies the complete provider list, including empty groups.

The provider input directory must contain one file per canonical provider in [policy](../internal/policy/mihomo.go) (`.txt` compiler inputs for binary `.mrs` providers and `.yaml` payload files for classical providers). The [output checker](../tools/output_check/) rejects missing or extra entries, stale names, symbolic links, noncanonical matchers, invalid AdGuard layer nesting, exception-direct drift and redundant coverage within a group. Full source records remain available for provenance and independent review. Keep [imported records](../upstream/records/README.md#generating-records) separate from this directory.

For a temporary integration test, run `bash tools/build_runtime.sh` with `MIHOMO_BIN` set to the absolute path of the verified Mihomo Alpha executable. Use separate `BUILD_WORK_DIR` and `ARTIFACT_DIR` paths under `work/` or `dist/`. The defaults are `work/` and `dist/`. The artifact directory must be new or empty, and `BUILD_WORK_DIR/rule_sets` must be absent or empty. Choose a fresh directory for a retry to preserve earlier results. Use Bash, Python 3, jq and the Go toolchain declared in `go.mod`.

The build script verifies that `MIHOMO_BIN -v` matches the recorded Mihomo Alpha version in [manifest.json](../upstream/records/manifest.json), compiles all nonempty `domain` and `ipcidr` providers with `mihomo convert-ruleset`, copies nonempty `classical` YAML providers, renders `mihomo_runtime.template.yaml`, runs `mihomo -t` on both `config/mihomo_outbound_examples.yaml` and the rendered runtime configuration, and invokes `tools/output_check`.

Before upload, `go run ./tools/output_check -artifact-dir dist` checks the entire runtime artifact. The root must contain only `config/` and `notices/`. The validator requires the rendered YAML template and its referenced `.mrs` and `.yaml` files under `config/`, along with exact copies of the maintained attribution and license files under `notices/`. It parses YAML strictly (rejecting duplicate keys, unknown fields and multiple documents), decompiles each packaged `.mrs` into a fresh temporary directory under `work/` with the verified Mihomo executable (`-mihomo`, default `work/mihomo/mihomo`), independently decodes every domain `.mrs` via [mrs_domain](../internal/mrs_domain/decode.go), compares IPv4 address coverage unions for `ipcidr` `.mrs` files, compares classical `.yaml` files byte-for-byte with compiler inputs (verifying strict single-line `payload:` YAML compatibility with Mihomo's line-by-line loader) and removes the temporary directory on return.
