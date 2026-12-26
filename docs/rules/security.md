# Security and privacy

Trace sensitive data from collection to deletion. Apply the checks relevant to the changed path.

Apply the [local file templates](layout.md#configuration-and-local-files) to private settings and sanitized samples. Check filenames and archive member paths for sensitive data before sharing.

- **Access** — Grant each user, service, and job the minimum permissions for its task. Verify both allowed and denied operations.
- **Inputs** — Validate type, size, range, and destination at trust boundaries. Treat downloaded content and supplied files as data. Inspect scripts, hooks, filters and configuration before running tools that can execute them. Use isolated resources without unrelated credentials. Check [archive entries and links](layout.md#check-a-complete-path-set) before extraction.
- **Secrets** — Use a secret store or protected local settings. Supply sanitized templates and synthetic test values. Review diffs, logs, caches, and artifacts for exposure. Redact values before collecting or sharing diagnostics, including command lines and URLs.
- **Privacy** — Collect the fields needed for the stated purpose. Set retention and deletion behavior. Log useful event identifiers and redact personal data.
- **Recovery** — On exposure, stop further disclosure. Coordinate containment, revocation and rotation with the owner. Verify that the replacement works and the old credential has been revoked. Review retained copies and access records within scope. Record the resolution using sanitized evidence.

Use explicit targets, a verified recovery path, and a preview where available for operations that modify persistent state.

[Repository instructions](../../AGENTS.md)
