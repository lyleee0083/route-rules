# route-rules

为 [sing-box](https://github.com/SagerNet/sing-box) 维护一份脱敏的 TUN 运行配置模板，并把自定义规则与上游规则合并、去重，编译成 sing-box `.srs` 规则集。

本仓库不提供个人订阅、真实节点信息或已编译的本地配置。公开构建产物通过 GitHub Actions Artifact 下载。

## 使用者

### 下载文件

1. 打开 [GitHub Actions](https://github.com/lyleee0083/route-rules/actions)，选择最近一次成功的构建。
2. 在 Artifacts 下载 `route-rules-<commit>` 并解压。
3. 保留 `config/` 目录结构。运行模板会从该目录读取 `.srs` 文件。

Artifact 包含脱敏运行模板和非空 SRS 文件，保留 30 天。空规则集不会生成文件；仓库不发布 `dist` 分支或命令行程序。

### 本地使用前

- 模板使用 TUN 入站并接管设备流量；出站节点仅为脱敏示例。请在本地副本中替换节点地址和认证信息，并按自己的环境检查配置。
- 不要把订阅链接、真实节点、口令、证书 pin 或个人配置提交到公开仓库。
- 路由顺序为：全局 IPv6 `::/0` reject、自定义 reject/direct/proxy、上游 reject/direct/proxy，最后未命中走 `PROXY`。自定义规则优先级为 reject > direct > proxy。
- 不做 DNS 重定向或劫持。明确发给 sing-box DNS 模块的查询使用配置中的 AliDNS DoH/DIRECT 或 Cloudflare DoH/PROXY；应用自带的 DoH/DoT 和其他 DNS 流量由应用或其他策略处理。

详细说明： [运行配置](docs/sing-box-runtime.md) · [自定义规则](docs/custom-rules.md) · [自定义设置](docs/custom-settings.md)

## 开发者

### 目录结构

| 路径 | 内容 |
| --- | --- |
| `config/sing-box.runtime.template.json` | 手动维护的完整运行配置模板，包含路由动作、DNS、TUN 和脱敏出站示例 |
| `config/sing-box-outbound-examples.json` | 脱敏出站节点写法示例 |
| `custom/rules.json` | 人工维护的自定义规则输入 |
| `upstream/` | 上游索引基线与维护者固定的动作映射 |
| `cmd/route-rules/` | Go 规则归并、规范化、优先级处理与去重程序 |
| `cmd/upstream-import/` | Go 解码 Loyalsoldier DAT 并导入映射的 Aethersailor 规则 |
| `docs/` | 自定义规则、设置、运行配置和开发计划说明 |
| `.github/workflows/` | 自动构建与 Artifact 发布流程 |

### 构建与更新

推送到 `sing-box` 分支、手动触发工作流，或每 8 小时的定时任务都会运行构建。工作流下载 217heidai reject SRS、Aethersailor 规则数据、Loyalsoldier GeoSite/GeoIP DAT 与中国 IPv4 列表，按固定动作映射与 `custom/rules.json` 合并、去重和裁剪，再使用 sing-box 最新稳定版编译非空 SRS 并上传 Artifact。Aethersailor 的 MRS 由 Mihomo 转成文本后导入；217heidai 的 SRS 由 sing-box 解码。

工作流同时检查 Aethersailor 索引中的规则来源和目标组。排序、注释和拉取间隔变化不会触发人工审查；规则类别、来源或目标组增删变化会生成变更报告并暂停构建，避免静默改变分流。现有类别始终使用仓库中的固定手动动作映射；新类别没有映射前不会进入输出。已映射类别及索引引用的 MRS/YAML 规则数据都会参与 SRS 合并输出。

修改 `custom/`、`upstream/`、运行配置模板或构建程序会触发工作流。运行模板由维护者手动编辑；新增规则集时，也要在模板中配置对应的 rule-set 和路由动作。当前构建所用原始规则数据由工作流临时下载，不会随 Artifact 一起发布。

本地运行归并程序需要 Go 1.23 或更新版本。规则输入格式、优先级和数据来源见[自定义规则说明](docs/custom-rules.md)、[自定义设置](docs/custom-settings.md)及[上游来源与许可](UPSTREAM-NOTICE.md)。

## 来源与许可

本项目会合并第三方规则数据。使用、再分发或修改构建产物前，请阅读[上游来源与许可说明](UPSTREAM-NOTICE.md)以及各上游项目自己的许可和使用条款。
