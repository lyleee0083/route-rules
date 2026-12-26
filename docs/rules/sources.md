# Sources and licenses

Prefer the owning upstream. Compare suitable dependencies by maintenance, compatibility, size, transitive dependencies, and license.

## Provenance

Record each input's purpose, canonical source, attribution, and license.

Follow the [external input and data templates](layout.md#external-inputs-and-data). Normalize imported file and directory names to repository naming rules except for the exact portions required by a tool, language, operating system, published interface or signed manifest. Preserve signed material intact and verify original paths and bytes against the authenticated manifest. Keep any renamed or transformed copies separate and record them as derived outputs. Record original source paths and mappings to derived files in provenance metadata.

| Input | Additional details |
| --- | --- |
| Source or patch | Immutable revision and local changes |
| Firmware or archive | Exact version, checksum, authorized distribution method, and update steps |
| Generated dataset | Raw snapshot identity, transformation tool version, policy mapping, and output hashes |

Keep reference evidence, build inputs, and local policy distinct. Preserve original notices. Track exact binary or generated inputs when a build, test, or audit requires them and redistribution is permitted. For restricted inputs, document authorized acquisition and verification.

## Update deliberately

Pin the revision. Verify origin, checksum, and any required signature against trusted records. Record the digest algorithm and expected value, the origin of that value and any required signer identity. A checksum computed only from the candidate is a baseline for later comparisons and cannot establish its origin. Record each result separately. Review changes to format, behavior, and terms. Regenerate derived records and verify the manifest.

On source drift, integrity mismatch, or missing required evidence, isolate the candidate. Retain the last verified version where available. Resume adoption and publication once the cause is resolved and checks pass.

[Repository instructions](../../AGENTS.md)
