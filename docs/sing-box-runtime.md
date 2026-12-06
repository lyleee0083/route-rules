# sing-box 运行配置

仓库提供[脱敏的完整 TUN 运行模板](../config/sing-box.runtime.template.json)和[三种同结构的脱敏出站示例](../config/sing-box-outbound-examples.json)。出站示例使用 AnyTLS、Shadowsocks 和 VLESS 占位节点，不包含真实订阅、节点名称或凭据。

运行模板由仓库维护者手动修改，不从个人订阅生成。Actions Artifact 中同时提供运行模板 JSON 与所有非空 SRS；下载后保留 `config/` 目录结构即可使用。空规则集不输出 SRS，交付版运行配置也会同步移除空集合的引用。

本地使用时可直接复制模板并手动替换占位节点。真实节点地址、认证口令和证书 pin 只保存在自己的本地配置中，不要提交到公开仓库、issue 或构建工件。

模板使用 TUN 全局入口、`PROXY` 选择器、AliDNS `DIRECT` 和 Cloudflare DoH `PROXY`。当前路由顺序为全局 IPv6 `::/0` reject 第一条、sniff、自定义 reject/direct/proxy、上游 reject/direct/proxy；中国 IPv4 CIDR 已并入上游 direct；未命中时走 PROXY。除全局 `::/0` 外不保留 IPv6 CIDR。所有进入 TUN 的目标 IPv6 连接都会由首条规则拒绝；绕过 TUN 的流量不受 sing-box 路由控制。DNS 不被重定向；应用自带 DNS/DoH 由应用或其他策略处理。

最终 DIRECT 和 reject 域名规则集使用 AliDNS DoH；最终 PROXY 和未分类域名使用 Cloudflare DoH。DNS 专用 SRS 仅包含域名匹配项，由构建流程从最终合并后的动作规则生成。reject 域名解析后，目标连接仍会被 reject 路由规则拒绝。

模板的 `route.default_domain_resolver` 设为 `dns-alidns`，用于解析出站节点配置中以域名填写的服务器地址，作为建立出站连接前的启动解析，因此这类节点地址查询会经 AliDNS 直连。它不会改变代理业务目标域名默认交给 Cloudflare DoH 并经 `PROXY` 转发的规则。若要求节点服务器地址查询也不经直连 DNS，应在本地配置中使用节点 IP 地址，或单独设计可启动且无 DNS 泄漏的解析链路。参见 sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver)。
