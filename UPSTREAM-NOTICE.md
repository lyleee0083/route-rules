# Upstream rule data notice

## Reject source

- Project: [`217heidai/adblockfilters`](https://github.com/217heidai/adblockfilters)
- Build input (full sing-box JSON source / Rule 12): [`https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json`](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json)
- Use: download during GitHub Actions, normalize and deduplicate matchers, remove entries fully shadowed by higher-priority custom policy, then compile the remaining reject matcher set to `config/reject-rules.srs`.
- License: upstream identifies GPL-3.0; a copy is retained at [`LICENSES/217heidai-adblockfilters-LICENSE.txt`](LICENSES/217heidai-adblockfilters-LICENSE.txt).

## China IPv4 direct sources

- IPNetDB list: [`https://ispip.clang.cn/all_cn.txt`](https://ispip.clang.cn/all_cn.txt)
- APNIC list: [`https://ispip.clang.cn/all_cn_apnic.txt`](https://ispip.clang.cn/all_cn_apnic.txt)
- Use: merge and deduplicate the IPv4 CIDR matchers, omit ranges covered by higher-priority reject/custom rules, then compile to `config/direct-cn.srs`.
- Accuracy note: the publisher warns that the data may contain errors and is not suitable for use requiring absolute accuracy; see the [source homepage](https://ispip.clang.cn/).

## Build and outputs

GitHub Actions runs on push to `sing-box`, manual dispatch, and every eight hours. It resolves the current stable sing-box release to compile SRS. Each successful run uploads `config/sing-box.runtime.template.json` and all non-empty matcher-only SRS files as an Artifact retained for 30 days (currently four). All empty rule sets are omitted. The maintained custom policy input remains in `rules/custom-rules.json`; downloaded upstream JSON and generated intermediate JSON are temporary and are not uploaded. No command-line binaries or `dist` branch are published.

The template JSON is a runtime configuration maintained in the repository; it is manually edited and contains no personal subscription data. SRS files contain matchers only; routing actions are defined by the runtime template.
