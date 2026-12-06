# sing-box 规则生成计划与现状

## 目标

在 `sing-box` 分支维护脱敏运行模板与规则构建流程。模板 JSON 手动修改，说明 TUN、DNS、outbounds、SRS 引用和每个规则集对应的路由动作。规则匹配数据由 SRS 提供。

## 构建输入

- `rules/custom-rules.json`：项目维护的自定义策略源文件，仅供 Actions 构建时分组匹配条件。
- `217heidai/adblockfilters` Rule 12 JSON：<https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json>
- 中国 IPv4 direct：<https://ispip.clang.cn/all_cn.txt> 与 <https://ispip.clang.cn/all_cn_apnic.txt>

## 构建输出

Actions 下载并合并上游，生成非空的仅含匹配条件 SRS，当前自定义 reject 为空，因此跳过其空 SRS；将手动维护的运行模板 JSON 与非空 SRS 一起上传。新增自定义 reject 时再由用户在模板中加入对应路由。临时 JSON 源不上传。工件保留 30 天；不发布 `dist` 分支或可执行程序。构建使用官方最新稳定 sing-box 编译 SRS。

## 路由顺序

全局 IPv6 `::/0` reject 第一条；接着当前配置中的 custom direct、custom proxy、上游 reject、中国 IPv4 direct。未命中时由运行模板的 PROXY final 接管。自定义策略整体高于上游 reject；自定义 reject 当前为空；自定义冲突按 reject > direct > proxy。

DNS 不重定向或劫持。明确发送给 sing-box DNS 模块的直连域名查询走 AliDNS DoH/DIRECT，其余走 Cloudflare DoH/PROXY。

## 本地配置

个人订阅、节点筛选与真实凭据不属于公开仓库。按需要复制运行模板并在本地手动编辑。公开仓库不包含个人订阅生成器。
