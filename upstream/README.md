# Upstream index and action mapping

`aethersailor-index-manifest.json` records the accepted semantic baseline of the upstream index. `aethersailor-policy-map.json` is the maintainer-owned fixed action mapping and records the global `reject > direct > proxy` action order plus the destination-port 123 direct rule. The mapping is not inferred from upstream target groups; `tools/index-check` validates this priority metadata. The latest downloaded raw source snapshots are retained under [`data/`](data/).

Every build checks the newly downloaded index snapshot against the accepted baseline. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs are written to a review report; the build is held until the baseline or mapping is deliberately updated. Mapped Aethersailor rule payloads are imported into the SRS outputs after this check passes.

`aethersailor-policy-map.json` also records recursive GeoSite category exclusions. When a mapped category includes another separately mapped category, that child category is removed from the parent's contribution regardless of either category's action. The child is then imported through its own direct or proxy mapping. This keeps the category mapping explicit when upstream category definitions contain nested `include:` rules.

Cross-action overlaps use the global `reject > direct > proxy` order. Representable portions of lower-priority matchers are removed during aggregation; runtime action ordering also makes the result deterministic when matcher intersections cannot be subtracted. A direct parent therefore wins over an overlapping proxy child, and any reject matcher wins over both. GeoSite proxy-child intersections with direct parents remain in intermediate audit records; they do not override direct routing. Regex coverage requires a proven suffix at a domain label boundary. Partial overlaps remain subject to runtime priority.

The sync job records the exact `v2fly/domain-list-community` commit used to generate [`data/v2fly/geosite-include-snapshot.json`](data/v2fly/geosite-include-snapshot.json). The build checks that committed snapshot against [`geosite-include-manifest.json`](geosite-include-manifest.json) and the fixed exclusion map. Added or removed recursive relationships, changed include paths or attributes, missing mapped categories, or exclusion-map mismatches upload a review report and hold the build. Accept a changed graph only after reviewing it and deliberately updating the baseline and exclusion map.

The sync job resolves one `Loyalsoldier/v2ray-rules-dat` release tag, downloads both `geosite.dat` and `geoip.dat` from that tag, and verifies their published checksums. It then creates [`data/loyalsoldier/geodata-content-snapshot.json`](data/loyalsoldier/geodata-content-snapshot.json) by decoding the exact downloaded files through the same mapped-category and exclusion policy used by the importer. The snapshot records each artifact's SHA-256 and size, plus the matcher count and SHA-256 for every mapped effective GeoSite and GeoIP category. This catches changes in the final data, including Loyalsoldier's filtering and additions, as well as GeoIP range changes; category-level changes are visible in the snapshot diff.

The snapshot also records observed current commit heads for `v2fly/domain-list-community`, `Loyalsoldier/domain-list-custom`, `Loyalsoldier/v2ray-rules-dat`, and `Loyalsoldier/geoip`. These are provenance breadcrumbs, not a claim that Loyalsoldier used those exact commits for the tagged release: its published release does not include a complete input-revision manifest. Exact build provenance would require the upstream release pipeline to publish that manifest or rebuilding from pinned inputs.

Mapped root names without a source file are recorded in the snapshot and report. Currently `gfw` has no category file in `v2fly/domain-list-community`; a future file addition or removal is detected, but its current include relationships cannot be inspected from that source.

After reviewing a changed snapshot and updating `geosite_exclusions`, accept the new baseline with:

```powershell
go run ./tools/geosite-include-check `
  -snapshot upstream/data/v2fly/geosite-include-snapshot.json `
  -policy upstream/aethersailor-policy-map.json `
  -baseline upstream/geosite-include-manifest.json `
  -init-baseline
```

The workflow retains raw upstream snapshots in `data/`, converts them into readable per-source records in `records/`, and commits both together. The build job verifies `records/manifest.json` against the raw snapshot and record hashes, then builds only from the committed records; it does not parse the raw snapshots again. The folder holds the current raw source version; Git history preserves prior snapshots.

Do not put hand-maintained rules, credentials, subscriptions, or personal node data here. Put project-specific rules under [`../custom/`](../custom/).
