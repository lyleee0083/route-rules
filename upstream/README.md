# Upstream index and action mapping

`aethersailor-index-manifest.json` records the accepted semantic baseline of the upstream index. `aethersailor-policy-map.json` is the maintainer-owned fixed action mapping. The mapping is not inferred from upstream target groups. The latest downloaded raw source snapshots are retained under [`data/`](data/).

Every build checks the newly downloaded index snapshot against the accepted baseline. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs are written to a review report; the build is held until the baseline or mapping is deliberately updated. Mapped Aethersailor rule payloads are imported into the SRS outputs after this check passes.

The workflow commits changed upstream snapshots to `data/`, then copies the committed snapshots into its build workspace and builds from those files. The folder holds the current version of each source; its Git history records prior versions.

Do not put hand-maintained rules, credentials, subscriptions, or personal node data here. Put project-specific rules under [`../custom/`](../custom/).
