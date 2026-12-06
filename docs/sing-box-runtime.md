# sing-box 运行配置

仓库提供[脱敏的完整 TUN 运行模板](../config/sing-box.runtime.template.json)和[三种同结构的脱敏出站示例](../config/sing-box-outbound-examples.json)。出站示例使用 AnyTLS、Shadowsocks 和 VLESS 占位节点，不包含真实订阅、节点名称或凭据。

运行模板由仓库维护者手动修改，不从个人订阅生成。Actions Artifact 中同时提供运行模板 JSON 与当前四个非空 SRS；下载后保留 `config/` 目录结构即可使用。所有空规则集都不输出 SRS；新出现的非空规则集会随工件发布，但需手动把引用和动作加入模板后才会生效。规则集路径已设置为 `config/*.srs`。

本地使用时可直接复制模板并手动替换占位节点。真实节点地址、认证口令和证书 pin 只保存在自己的本地配置中，不要提交到公开仓库、issue 或构建工件。

模板使用 TUN 全局入口、`PROXY` 选择器、AliDNS `DIRECT` 和 Cloudflare DoH `PROXY`。当前路由顺序为全局 IPv6 reject 第一条、sniff、自定义 direct/proxy、上游 reject、中国 IPv4 direct；未命中时走 PROXY。DNS 不被重定向；应用自带 DNS/DoH 由应用或其他策略处理。
