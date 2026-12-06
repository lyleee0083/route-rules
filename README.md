# route-rules · sing-box

本分支维护 sing-box 运行配置模板和规则集。匹配条件以 `.srs` 提供；路由动作、DNS、TUN 与出站定义手动维护在运行配置 JSON 中。

## GitHub Actions 工件

Actions 每 8 小时、推送 `sing-box` 分支或手动触发时，下载并处理上游数据，工件只包含运行模板 JSON 和四个非空 SRS：

- `config/sing-box.runtime.template.json`：脱敏的完整 TUN 运行模板，包含 SRS 引用与路由动作。
- `config/custom-direct.srs`、`config/custom-proxy.srs`：当前非空的自定义规则匹配集；当前没有自定义 reject 条目，因此跳过空 SRS。
- `config/reject-rules.srs`：上游 reject 匹配集。
- `config/direct-cn.srs`：中国 IPv4 直连匹配集。

SRS 只存规则匹配条件，不含动作。所有空规则集都跳过，不输出空 SRS；任何非空规则集都会编译发布。自定义策略源 `rules/custom-rules.json` 供 Actions 合并使用；上游和中间 JSON 不上传。运行模板需手动加入新规则集的引用与路由动作后，该规则集才会实际生效。工件保留 30 天；不生成可执行文件，也不发布 `dist` 分支。

## 规则优先级

全局 IPv6 `::/0` reject 是运行路由第一条；当前随后为自定义 direct、proxy、上游 reject、中国 IPv4 direct。自定义 reject 目前为空；任一规则集为空都不输出对应 SRS。规则集非空时，模板需包含对应引用和路由动作。未命中时由完整配置的 `final: PROXY` 处理。自定义规则整体优先于上游 reject；自定义冲突按 reject > direct > proxy。

两个中国 IPv4 上游合并去重；被 reject 或自定义规则覆盖的 CIDR 不加入直连集。DNS 不重定向或劫持：明确发送到 sing-box DNS 的直连域名查询走 AliDNS DoH/DIRECT，其余走 Cloudflare DoH/PROXY。

## 手动维护运行配置

仓库模板和出站示例均使用脱敏占位节点。按需要手动编辑模板或复制一份本地配置；本机节点地址与认证信息不要提交到公开仓库。SRS 文件由 Actions 构建，规则和运行设置的职责见[运行配置说明](docs/sing-box-runtime.md)。

上游来源、具体 URL 和许可说明见 [UPSTREAM-NOTICE.md](UPSTREAM-NOTICE.md)。
