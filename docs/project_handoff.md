# Current project handoff

- **Updated** — 2026-12-30 UTC after upstream data commit `a6e5e31160d9ae3c521bc0f0582f1cea3d659eeb`.
- **Branch state** — `sing-box` includes the data refresh commit `a6e5e31160d9ae3c521bc0f0582f1cea3d659eeb`. The merged local `fix_geo_review_baseline` branch was deleted. No remote branch with that name existed.
- **Upstream refresh** — [Run 52678219479](https://github.com/lyleee0083/route-rules/actions/runs/52678219479) synchronized and published the latest records. The manifest now records Mihomo `alpha-518a9b5` with SHA-256 `37c0ff75ae454be1f20ba8048082e08cbcd940318845118f30c98579e94a4e1f`, and sing-box `1.15.0-beta.7` with SHA-256 `31cc4599ec26bf4db8b8f71da607dbf7b9ac14de01f1e48086783802f75e6033`. Loyalsoldier release `202612300323` is recorded. The accepted Geo baseline includes the new `domain` matcher in `GEOSITE:hbo`, which remains proxy. The Aethersailor index review found no semantic changes.
- **Official verification** — All four jobs in Run 52678219479 passed. The build job checked out `a6e5e31160d9ae3c521bc0f0582f1cea3d659eeb` and validated the committed records, source releases, Geo review, index, and runtime artifact.
- **Next** — TUN operation and recovery on a device remain unverified.
