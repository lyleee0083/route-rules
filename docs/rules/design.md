# Design and compatibility

Start with a concrete user action, its expected result, and the consumers affected. Reuse the simplest project mechanism that satisfies those requirements.

Use the [source and interface templates](layout.md#source-code-and-interfaces) and [configuration templates](layout.md#configuration-and-local-files). Treat paths consumed by callers, loaders, and migration tools as part of the interface.

| Change | Define | Verify |
| --- | --- | --- |
| Module boundary | One owner for each decision and state change | Dependencies flow through a documented interface |
| API or CLI | Inputs, outputs, error behavior, and stable names | Existing callers and new examples produce expected results |
| Configuration | Defaults, override order, validation, and reload behavior | Fresh and existing installations resolve values correctly |
| Stored data | Schema version, migration steps, and recovery plan | Representative data survives upgrade, interruption, retry and recovery |
| User interface | Primary action, feedback, empty states, and recovery | Keyboard access, visible focus, readable contrast, error recovery and layout at supported sizes |

Preserve existing contracts by default. For an intentional breaking change, document the affected versions, migration path, and a concrete before-and-after example. Test the documented migration against a supported prior version. For irreversible data changes, verify a recovery path before rollout. Record lasting trade-offs in the project's architecture notes.

[Repository instructions](../../AGENTS.md)
