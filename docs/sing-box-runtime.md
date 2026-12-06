# sing-box 运行配置

仓库提供[脱敏的完整 TUN 运行模板](../config/sing-box.runtime.template.json)和[三种同结构的脱敏出站示例](../config/sing-box-outbound-examples.json)。示例使用 AnyTLS、Shadowsocks 和 VLESS 占位节点，不包含真实订阅、节点名称或凭据。

Actions Artifact 的 `runtime-rules.json` 是运行配置片段；五个 `.srs` 是仅含匹配条件的二进制规则集。下载后将文件放在 `config/` 下，模板已经引用相同文件名。按仓库根目录启动模板时，确保 SRS 文件存在。

本机完整配置由 `tools/build-runtime-config.mjs` 根据本地订阅文件生成，默认写入已忽略提交的 `config/sing-box.local.json`。先把 Artifact 中的 `runtime-rules.json` 与五个 SRS 放入 `config/`，再执行：

```powershell
node tools/build-runtime-config.mjs --input "D:\path\to\private-subscription.md"
```

生成配置包含 TUN、订阅节点、`PROXY` 选择器、运行路由和 DNS。路由顺序为全局 IPv6 reject 第一条、sniff、自定义 reject/direct/proxy、上游 reject、直连中国 IPv4；未命中时走 PROXY。DNS 不被重定向；只有明确发送给 sing-box DNS 模块的查询使用 AliDNS `DIRECT` 或 Cloudflare DoH `PROXY`。

运行需要 sing-box 核心、本机生成的 JSON 配置，以及五个 SRS。公开模板里的服务器地址和认证字段是占位示例，替换成自己的有效节点后才能连接。真实运行配置包含服务器地址、认证口令或证书 pin，只在本机使用，不要提交、发布或贴入公开 issue。
