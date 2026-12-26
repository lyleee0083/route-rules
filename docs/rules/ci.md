# Continuous integration

Run [official builds](build.md#official-and-local-builds) in GitHub Actions. Share maintained validation commands with local tests. Keep workflow triggers, permissions and publication in the workflow.

Use the [workflow, log, and artifact templates](layout.md#automation-and-builds). Keep workflow paths aligned with triggers and badges. Pass the exact artifact label and expected file paths from the producing job to the consuming job. Distinguish parallel jobs, retries, and multiple outputs from one job. Before combining downloads, [check the combined destination paths](layout.md#check-a-complete-path-set) after any directory stripping or renaming.

1. **Trigger** on all relevant inputs, including workflow files, scripts, profiles, and lockfiles. Verify path filters with representative changes.
2. **Isolate** untrusted contributions from privileged jobs. Keep unreviewed code, caches and artifacts out of jobs with secrets or write access. Treat event fields as data, pass them through quoted variables and validate their use. Grant each job the minimum token permissions. Pin external actions to reviewed full commit SHAs.
3. **Schedule** independent checks in parallel with job timeouts. Key caches by platform, target, toolchain, and dependencies. Scope cancellation to the workflow and branch or pull request. Cancel only superseded read-only checks.
4. **Serialize** writes per destination. Recheck the intended revision before updating it. Let active publications finish safely. Reconcile partial output after interruption before retrying.
5. **Connect** jobs by revision and target. For approved sync jobs, verify all staged paths and content against the allowed change, confirm the resulting commit and pass its exact ID downstream. Verify the downstream checkout before building.
6. **Verify** success, failure, and timeout handling. Preserve diagnostics. Publish only verified artifacts from the intended revision after required checks pass.

Follow the source repository's [automatic branch cleanup](git.md#automatic-branch-cleanup) policy. Run post-merge jobs against the exact resulting target revision. Reuse retained artifacts only after verifying their origin, revision, and integrity against that revision. Rebuild when the evidence is insufficient. Keep branch deletion out of CI jobs.

[Repository instructions](../../AGENTS.md)
