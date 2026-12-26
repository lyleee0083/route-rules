# Development and testing

Apply the [source templates](layout.md#source-code-and-interfaces) and [test templates](layout.md#tests-and-verification) together. Reuse the subject across implementation, tests, and fixtures. Confirm test discovery after a rename.

1. Describe the observable result and the smallest check that proves it. For a fix, reproduce the failure on the original input and rerun the same regression check after the change. Use an isolated copy when needed to preserve local work. If reproduction is unsafe or unavailable, document the limitation and the alternative evidence.
2. Keep each function focused. Flatten nested decisions and consolidate duplicated behavior behind one tested implementation. Reuse existing facilities. Justify added dependencies by their benefit and maintenance cost.
3. Make errors actionable. Identify the affected operation and recovery step. Release resources on every exit. Bound waits and retries. Retry only transient errors on operations that are safe to repeat.
4. Check formatting and static analysis on affected files. Run focused tests, then cover consumers and platforms affected by shared changes. Confirm that the intended cases were discovered and executed. Report skipped cases and empty selections separately. Control time, inputs, and randomness.

## Select tests by risk

| Change | Evidence |
| --- | --- |
| Logic or parsing | Typical, boundary, empty, conflicting, and malformed inputs |
| Refactor | Equivalent behavior before and after the change |
| Shared state or I/O | Concurrent use, interruption, retry, and recovery |
| Performance | Repeated baseline and candidate measurements on the same workload and environment |

For optimizations, report the measured change, variation, and resource costs. Confirm equivalent behavior.

[Repository instructions](../../AGENTS.md)
