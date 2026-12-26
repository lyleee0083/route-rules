# Build and packaging

Provide one documented formal build entry point per target. Use GitHub Actions for official builds. State prerequisites, expected outputs, and the verification command in the workflow or linked guide.

Use the [build templates](layout.md#automation-and-builds) for intermediate files and development builds. Apply the [distribution templates](layout.md#releases-and-distribution) to release candidates. Check for overlapping paths across targets, profiles, and concurrent runs before packaging.

## Official and local builds

Run formal builds in GitHub Actions from committed revisions. Use local machines, including Debian hosts, only for temporary tests, static checks, and narrow debugging. Local build outputs are not official artifacts.

A local-only change has no official build. If the intended revision is available to Actions but lacks a configured workflow, report the missing workflow. Evaluate any previously built revision independently. If a required run is missing, queued or blocked, report its status and the next check. Never infer permission to push or dispatch a workflow from a local commit.

For each official run, verify that the workflow checked out the intended source commit, that all required jobs succeeded, and that the artifact contains the expected target and files. If an approved synchronization step creates a revision, trace the triggering commit to the actual build commit. Record the repository, workflow, run ID and attempt, producing job, checked-out commit, target, artifact ID or immutable download reference, and checksums. Distinguish the archive digest from the hashes of its members. Verify downloaded bytes against the recorded values. Use only artifacts produced by successful required jobs. If a target needs a special runner, use a configured cloud runner. Do not substitute a workstation build for the official build.

## Verify the intended source

1. Record the base revision when available, local inputs, target profile, toolchain and dependency versions. Distinguish host tools from target code.
2. Use isolated outputs in the authorized environment for that build or test. Before and after, compare tracked changes, file modes, and content hashes for local inputs, including new or ignored files. Check for added or removed paths. Resolve unexplained differences.
3. Verify releases from a clean checkout of the exact commit with declared inputs. Claim byte-for-byte reproducibility only when independent builds produce matching hashes.

## Inspect the deliverable

Compare the package with its expected contents, target, permissions, dependencies, references, and notices. Apply the [archive and path checks](layout.md#check-a-complete-path-set) before extraction, including link targets and entry types. Compare the extracted tree with the manifest. Include duplicate archive entries in the check. Exercise the main operation in an authorized test environment.

Report compilation, packaging, runtime, and device results separately. Mark unavailable tests as unverified.

[Repository instructions](../../AGENTS.md)
