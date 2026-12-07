# Upstream index and action mapping

`aethersailor-index-manifest.json` records the accepted semantic baseline of the upstream index. `aethersailor-policy-map.json` is the maintainer-owned fixed action mapping. The mapping is not inferred from upstream target groups. The latest downloaded raw source snapshots are retained under [`data/`](data/).

Every build checks the newly downloaded index snapshot against the accepted baseline. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs are written to a review report; the build is held until the baseline or mapping is deliberately updated. Mapped Aethersailor rule payloads are imported into the SRS outputs after this check passes.

`aethersailor-policy-map.json` also records recursive GeoSite category exclusions. When a mapped category includes another separately mapped category, that child category is removed from the parent's contribution regardless of either category's action. The child is then imported through its own direct or proxy mapping. This keeps the category mapping explicit when upstream category definitions contain nested `include:` rules.

The sync job generates [`data/v2fly/geosite-include-snapshot.json`](data/v2fly/geosite-include-snapshot.json) from the current `v2fly/domain-list-community` category files and commits it with the other upstream snapshots. The build checks that committed snapshot against [`geosite-include-manifest.json`](geosite-include-manifest.json) and the fixed exclusion map. Added or removed recursive relationships, changed include paths or attributes, missing mapped categories, or exclusion-map mismatches upload a review report and hold the build. Accept a changed graph only after reviewing it and deliberately updating the baseline and exclusion map.

Mapped root names without a source file are recorded in the snapshot and report. Currently `gfw` has no category file in `v2fly/domain-list-community`; a future file addition or removal is detected, but its current include relationships cannot be inspected from that source.

After reviewing a changed snapshot and updating `geosite_exclusions`, accept the new baseline with:

```powershell
go run ./tools/geosite-include-check `
  -snapshot upstream/data/v2fly/geosite-include-snapshot.json `
  -policy upstream/aethersailor-policy-map.json `
  -baseline upstream/geosite-include-manifest.json `
  -init-baseline
```

The workflow commits changed upstream snapshots to `data/`, then copies the committed snapshots into its build workspace and builds from those files. The build checks committed snapshot contents; it does not fetch source category files during the review step. The folder holds the current version of each source; its Git history records prior versions.

Do not put hand-maintained rules, credentials, subscriptions, or personal node data here. Put project-specific rules under [`../custom/`](../custom/).
