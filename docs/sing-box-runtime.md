# sing-box 运行配置

仓库只保存 [三种同结构的脱敏出站示例](../config/sing-box-outbound-examples.json)，分别展示 AnyTLS、Shadowsocks 和 VLESS，不包含订阅地址或真实节点。VLESS 示例使用官方 sing-box 支持的基础 TLS 结构，不代表订阅中的 XHTTP 节点。本地完整运行配置由 `tools/build-runtime-config.mjs` 从用户指定的本地订阅文件生成，默认输出为 `config/sing-box.local.json`；该文件已加入 `.gitignore`，不可提交或上传。

```powershell
node tools/build-runtime-config.mjs --input "D:\path\to\private-subscription.md"
```

生成结果包含 TUN 全局入口、白名单中的官方 sing-box 支持节点、`PROXY` 选择器、项目路由/DNS 规则，以及 AliDNS `DIRECT` 和 Cloudflare DoH `PROXY` 设置。路由顺序保留全局 IPv6 `reject` 第一条，在域名自定义策略前加入 `sniff`，随后按项目顺序应用自定义规则和上游 reject SRS。未命中时走 `PROXY`。

如需在订阅更新后固定选中的节点，而不受订阅顺序变化影响，可在本地输入文档中添加 `## sing-box 节点白名单（精确名称）`，每行用 `- 节点完整名称` 列出节点。生成器只输出精确匹配且受官方 sing-box 支持的白名单节点；白名单中有名称缺失或不受支持时会报错，不会静默换成其他节点。白名单保存在本地输入文档，不要提交到公开仓库。输入文档第一行可以是订阅 HTTPS 地址，其余内容作为本地设置文档保留。

DNS 不被重定向或劫持。TUN 使用 `dns_mode: disabled`，仅 sing-box 内部明确发出的 DNS 查询使用本项目的解析器设置；应用自己的 DNS/DoH 由应用或其他策略处理。TUN 的 `dns_mode` 需要 sing-box 1.14.0 或更新版本。

运行完整配置需要 sing-box 核心程序、本地生成的 `sing-box.local.json`，以及与该 JSON 同目录的 `reject-rules.srs`。从 GitHub Actions Artifact 下载最新生成物后，把其中的 `custom-rules.json` 放入本地 `config/custom-rules.json`，把 `reject-rules.srs` 放入 `config/reject-rules.srs`，再运行上面的生成命令。完整本地 JSON 会把规则集路径写成与输出配置同目录的绝对路径。`reject-rules.json` 是规则源 JSON，便于检查或重新编译，不是运行时必需文件。Actions 工件不含 sing-box 核心程序，也不含个人订阅节点。

当前订阅中的 4 个 VLESS 节点使用 XHTTP。官方 sing-box 没有 XHTTP 传输支持，因此生成器会跳过这些节点并在本地汇报数量；其余 AnyTLS 与 Shadowsocks 节点照常加入本地 `PROXY` 选择器。

运行配置包含真实服务器地址、认证口令及证书公钥 pin。只在本机使用 `config/sing-box.local.json`，不要将其复制到公开仓库、issue、日志或构建产物中。
