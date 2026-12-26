# Root README

Write the root `README.md` in Simplified Chinese. Translate the headings, table labels, link text and explanatory placeholders in this outline. Preserve actual names, paths, commands and other required literals.

Use the structure below and the [documentation templates](layout.md#documentation-and-project-records). Lead with the repository name, one working build badge when available, and a sentence explaining the user benefit and output.

Keep the sections that apply, in the order shown. Describe the project's central behavior under a suitable heading. Use two-column tables, short lists, relative file links, and language tags for code.

Replace placeholders with verified values. For a GitHub Actions badge, use the full workflow filename including its extension. Replace the branch with the actual branch name and verify that the badge and its link refer to the same workflow. Translate the badge alt text and replace the example command comment. Encode each URL component as needed and preserve separators in repository-relative links. Omit unavailable badges and links. Preview wide and narrow layouts. Check links and test safe commands from the stated directory. Identify official [build and download](build.md#official-and-local-builds) steps separately from local checks. Document prerequisites for steps that need separate authorization. Never run a publishing or deployment command solely to verify a README example.

````markdown
# <repository name>

[![Build](https://github.com/<owner>/<repository>/actions/workflows/<workflow-file>/badge.svg?branch=<branch>)](https://github.com/<owner>/<repository>/actions/workflows/<workflow-file>)

<One sentence on the audience, purpose and deliverable.>

## Features

- <User action and result.>
- <Supported scope and key limits.>

## <Core behavior>

1. <Inputs and prerequisites.>
2. <Processing and constraints.>
3. <Outputs and error handling.>

## Upstream sources

| Source | Purpose |
| --- | --- |
| [<project>](<source-url>) | <Component or data and how it is used> |

## Build and download

<Prerequisites, tool versions and build targets.>

```sh
# Replace with verified checks or an authorized workflow command run from the repository root.
```

<Triggers, download location, artifact name, contents and verification steps.>

## Repository layout

| Path | Responsibility |
| --- | --- |
| `<relative-path>/` | <Purpose> |

## Configuration

<Defaults, required replacements, limitations and verification steps.>

- [Project documentation](<documentation-index-path>)
- [Sources and licenses](<upstream-notice-path>)

## License

<Link the actual project license and describe third-party use and distribution restrictions.>
````

[Repository instructions](../../AGENTS.md)
