# Upstream index and action mapping

`aethersailor-index-manifest.json` records the accepted semantic baseline of the upstream index. `aethersailor-policy-map.json` is the maintainer-owned fixed action mapping. The mapping is not inferred from upstream target groups.

Every scheduled build checks the current index against the accepted baseline. Formatting, comments, ordering, and polling-interval changes are ignored. Added, removed, or retargeted categories and source URLs are written to a review report; the build is held until the baseline or mapping is deliberately updated. The monitor does not yet import Aethersailor rule payloads into the SRS outputs.

Do not put hand-maintained rules, credentials, subscriptions, or personal node data here. Put project-specific rules under [`../custom/`](../custom/).
