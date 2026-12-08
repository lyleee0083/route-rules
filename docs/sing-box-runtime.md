# sing-box 运行配置

仓库提供[脱敏的完整 TUN 运行模板](../config/sing-box.runtime.template.json)和[三种同结构的脱敏出站示例](../config/sing-box-outbound-examples.json)。出站示例使用 AnyTLS、Shadowsocks 和 VLESS 占位节点，不包含真实订阅、节点名称或凭据。

运行模板由仓库维护者手动修改，不从个人订阅生成。Actions Artifact 中同时提供运行模板 JSON 与按用途、动作合并后的非空 SRS：`route-reject.srs`、`route-direct.srs`、`route-proxy.srs`、`dns-reject.srs`、`dns-direct.srs` 和 `dns-proxy.srs`；下载后保留 `config/` 目录结构即可使用。空规则集不输出 SRS，交付版运行配置也会同步移除空集合的引用。

本地使用时可直接复制模板并手动替换占位节点。真实节点地址、认证口令和证书 pin 只保存在自己的本地配置中，不要提交到公开仓库、issue 或构建工件。

模板使用 TUN 全局入口、PROXY 选择器、默认直接拨号的 AliDNS 和经 PROXY 转发的 Cloudflare DoH。当前路由顺序为全局 IPv6 ::/0 reject 第一条、仅匹配 TUN DNS 地址 172.19.0.2:53 的 DNS 处理、sniff，然后按 route-reject、route-direct、route-proxy 排序；中国 IPv4 CIDR 已并入 route-direct；未命中时走 PROXY。除全局 ::/0 外不保留 IPv6 CIDR。所有进入 TUN 的目标 IPv6 连接都会由首条规则拒绝；绕过 TUN 的流量不受 sing-box 路由控制。

TUN 使用 `dns_mode: native`，运行时将系统接口 DNS 指向 `172.19.0.2`，该地址收到的 53 端口查询进入 sing-box DNS 模块；发往其他 DNS 地址的连接不被重定向，应用自带 DoH/DoT 按普通连接路由。停止 sing-box 时，TUN 虚拟接口随进程关闭，接口 DNS 配置随之撤销；物理网卡原有 DNS 设置不由此模板改写。

最终 reject 域名在 DNS 层直接返回 `REFUSED`，不向上游 DNS 查询；目标连接仍由 reject 路由规则拒绝。最终 DIRECT 域名使用 AliDNS DoH；最终 PROXY 和未分类域名使用 Cloudflare DoH。`dns-*` SRS 仅包含域名匹配项，由构建流程从最终合并后的动作规则生成。DNS 和 route 动作优先级均为 reject、direct、proxy；与 direct 父类重叠的 GeoSite proxy 子类例外仅保留在中间 JSON 审计文件中，不进入最终 proxy 规则集，以避免同一匹配项跨动作重复。

模板的 `route.default_domain_resolver` 设为 `dns-alidns`，用于解析出站节点配置中以域名填写的服务器地址，作为建立出站连接前的启动解析，因此这类节点地址查询会经 AliDNS 直连。它不会改变代理业务目标域名默认交给 Cloudflare DoH 并经 `PROXY` 转发的规则。若要求节点服务器地址查询也不经直连 DNS，应在本地配置中使用节点 IP 地址，或单独设计可启动且无 DNS 泄漏的解析链路。参见 sing-box [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver)。

## AnyTLS 证书指纹

部分 AnyTLS 订阅会提供 `hpkp`，表示完整服务器证书的 SHA-256 指纹；它不是浏览器客户端指纹。匹配 Jeeyio 订阅 `insecure=1` 的设置后，运行模板及 AnyTLS 示例使用 `tls.insecure: true`，跳过服务端证书校验，不配置服务器证书指纹 pin。该设置会降低 TLS 身份验证保护；真实订阅链接、节点凭据和指纹不得提交。
