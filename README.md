# route-rules · sing-box

本分支为 sing-box 生成运行路由配置和二进制规则集。规则匹配数据最终以 `.srs` 提供；路由动作、DNS、TUN 和出站定义放在 JSON 运行配置中。

## 输出

GitHub Actions 每 8 小时、推送到 `sing-box` 分支或手动触发时，下载并合并自定义规则、`217heidai/adblockfilters` reject 上游，以及两个中国 IPv4 直连上游。Artifact 只包含：

- `runtime-rules.json`：sing-box 运行配置片段，引用下方 SRS 并为它们指定 reject/direct/proxy 动作。
- `custom-reject.srs`、`custom-direct.srs`、`custom-proxy.srs`：自定义规则匹配集。
- `reject-rules.srs`：排除自定义优先覆盖项后的上游 reject 匹配集。
- `direct-cn.srs`：合并去重后的中国 IPv4 直连匹配集。

各 SRS 只保存匹配条件，不包含动作；动作由 `runtime-rules.json` 决定。JSON 源规则只在构建时作为输入/临时文件，不随 Artifact 发布。工件保留 30 天；不生成可执行文件，也不发布 `dist` 分支。

## 规则优先级

运行路由第一条为全局 IPv6 `::/0` reject，之后是自定义 reject、direct、proxy、剩余上游 reject、中国 IPv4 direct；未命中时由完整运行配置的 `final: PROXY` 处理。自定义规则整体优先于上游 reject；自定义冲突按 reject > direct > proxy。两份中国 IPv4 上游合并去重；被上游 reject 或自定义规则覆盖的 CIDR 不进入直连 SRS。

DNS 不做重定向或劫持。明确发送到 sing-box DNS 的直连域名查询走 AliDNS DoH/DIRECT，其余走 Cloudflare DoH/PROXY。应用自己的 DNS 行为由应用或其他策略处理。

## 仓库内容

仓库保存脱敏的完整 TUN 运行模板和三种同结构的出站示例，不包含私有订阅、节点名称或凭据。个人运行配置在本机从私有订阅生成，并已忽略提交。见 [运行配置说明](docs/sing-box-runtime.md)。

## 本地生成

需要 Go 1.23+、Node.js，以及最新稳定版 sing-box（用于编译 SRS）。PowerShell 示例：

```powershell
New-Item -ItemType Directory -Force work, work/rulesets, dist
Invoke-WebRequest https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json -OutFile work/adblocksingbox.json
Invoke-WebRequest https://ispip.clang.cn/all_cn.txt -OutFile work/all_cn.txt
Invoke-WebRequest https://ispip.clang.cn/all_cn_apnic.txt -OutFile work/all_cn_apnic.txt
go run ./cmd/route-rules -upstream work/adblocksingbox.json -output dist/runtime-rules.json -reject-output work/rulesets/reject-upstream-residual.json -rules-output-dir work/rulesets
```

GitHub Actions 会把临时 JSON 源编译成五个 SRS，再上传运行 JSON 和 SRS 工件。上游来源与许可说明见 [UPSTREAM-NOTICE.md](UPSTREAM-NOTICE.md)。
