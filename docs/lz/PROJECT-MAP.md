# dsh-Go 项目地图与阶段1+2针对性修改方案

> 2026-12-25 大王令：先熟悉项目再改。本文件为施工前熟悉报告；源码与测试为事实源，与本文冲突以源码为准。基线上游 `9a2c6fe`，本地分支 `lz-main`。

## 0. 当前工作树状态（未提交、未推送）

阶段1+2 已先行改了一部分，停工时状态：11 文件修改 + 2 新增，`git diff --stat` 为 +161/-853 行。

- 已改：`app/lib/usage/` 四文件（上报核心停用）、`app/lib/state/market_stats.dart`、`workshop_install_state.dart`（安装计数上报）、`app/lib/state/engine_settings_state.dart`（会话日志一次性默认关）、`app/lib/ui/settings/usage_stats_section.dart`（改说明行）、`settings_screen.dart`（+2 行插入社区分区）、`app/pubspec.yaml` 与 `.github/workflows/build-apk.yml`（升 2.3.4）。
- 新增：`app/lib/state/community_services_state.dart`（开关状态层）、`app/lib/ui/settings/community_services_section.dart`（设置分区）。
- 未改：各社区入口门控（市场/工坊/分享/论坛/社交/远程/更新）尚未动手，是剩余主体。
- 结论：已改部分与下述方案一致，保留不回退；门控按方案补齐后统一复核、提交。

## 1. 顶层目录布局与职责

| 目录 | 规模 | 职责 |
|---|---|---|
| `app/` | 7908 文件 / 446M | Flutter 应用本体。`lib/` Dart 共享层（入口 `main.dart`→`app.dart`→RootGate 三模式外壳：工作/伙伴/酒馆）；`android/` Kotlin 原生宿主（PRoot/direct/tawcroot 跑本机引擎、无障碍/Shizuku/ADB 手机操控、APK 自更新）；`ios/`、`ohos/`、`linux/`、`macos/`、`windows/` 为其他平台宿主，本次不动；`assets/` 图片等大资源占体积大头；`test/` Dart 测试 |
| `runtime/` | 2310 文件 / 37M | 本机 DSH 引擎运行时组装：`build-runtime.sh` 按 `locks/` 钉版下载上游引擎与 Node，`patches/` 为钉版 diff 补丁集（`pins.json` 含 targetSets），`agent-host/`、`bridge/` 为 dsh-go 桥（`/dsh-go/v1/*`），`tawcroot/` 启动器，`media/` 捆绑媒体插件 |
| `packages/` | 1306 文件 / 24M | 纯 Dart 包：`dsh_client`（引擎 RPC/Mux/Transcript）、`dsh_remote`（SSH/Relay/WebRTC/Noise 远程）、`dsh_tavern`（酒馆）、`dartssh2` |
| `sdk/` | 96 文件 | `plugin-kit` 插件开发工具（MIT） |
| `services/` | 202 文件 | 作者云端服务源码：`share-worker`（Cloudflare Worker：托管分享、市场/工坊、鲸屿、统计）、`gateway-relay`（远程中继）。只作审计参照，不部署 |
| `market/` | 152 文件 | 插件市场目录与上架流水线（候选、策略、脚本） |
| `site/` | 36 文件 | 官网与分享页（`home/` 无许可证，不采用） |
| `tooling/` | 513 文件 | 构建/检查脚本：`build-apk.sh`、`setup-toolchain.sh`、文档卫生、APK delta、手机任务基准等 |
| `docs/` | 263 文件 | `architecture.md` 架构地图（§3 功能垂线矩阵是定位入口）、changelog、release、design |
| `examples/` | 94 文件 | 插件示例（MIT） |
| `infra/` | — | 论坛（Discourse）部署配置 |

## 2. 安卓关键链路

### 入口与状态管理
- 入口：`app/lib/main.dart` 预载语言/启动画面/本地路径/启动 agent 后进 `app.dart`；`app.dart:110` 启动即 `ref.read(usageStatsProvider)` 拉起遥测控制器。
- 状态：Riverpod 全手写 `Notifier`/`AsyncNotifier`（无 codegen），跨页状态在 `app/lib/state/`（191 个文件），偏好持久化统一走 SharedPreferences，范式见 `adaptive_layout_state.dart`（加载完成前不保存，防默认值覆盖）。
- 设置页：`ui/settings/settings_screen.dart` 为枢纽，六分组（AI/能力/外观/通用/主机/帮助）+ 搜索 + 概览卡；分区组件在 `settings_widgets.dart`（SettingsSection/SettingsSwitchTile/SettingsTile）；隐私页 `privacy_page.dart` 含托管分享、统计分区、会话日志开关（引擎命名空间 `session-log-deepseek` 的 `enabled` 字段，经 `engine_settings_state.dart` 读写）。

### usage 遥测链路（阶段1对象）
- `app/lib/usage/` 四文件：`usage_stats.dart`（768 行控制器：计数、令牌、日活 v4、发送调度）、`usage_net.dart`（端点 `https://go.chimneys.ai/api/usage/v1` + POST 实现 + 设备信息通道）、`usage_ledger.dart`/`usage_v4_ledger.dart`（本地账本）。
- 调用点遍布：app.dart 启动、chat_state、companion、tavern、share、voice、plugins 等约 20 处计数调用；设置页 `usage_stats_section.dart` 为开关 UI；引导页有 usage 告知行。
- 市场/工坊安装计数在 `state/market_stats.dart`（1312 行，兼市场统计读取展示、投票身份）与 `state/workshop_install_state.dart`，向 `go/dl.chimneys.ai` 上报。
- 特点：默认开；安卓日活 v4 关开关仍报。改法不能逐个删调用点（牵连 20+ 文件与测试），应在核心层停用。

### 社区服务各入口（阶段2对象）
| 服务 | 状态/逻辑文件 | 触发方式 | 后台行为 |
|---|---|---|---|
| 插件市场 | `state/plugins/plugin_market.dart`（官方索引 `go.chimneys.ai/market/index.json`、文件源 `dl/go.chimneys.ai/market/`；另有用户自选社区源 `CommunityMarketSource`）、`state/market_stats.dart`（统计 `dl/go.chimneys.ai/market/stats.json`） | 进插件页/市场页签时拉取；`plugins_screen.dart` 刷新时失效重拉 | 无定时器，进页触发 |
| 创意工坊 | `state/workshop_dependencies.dart`（origin 默认 `go.chimneys.ai`，可 dart-define 覆盖）、`workshop_catalog_state.dart`、`workshop_install_state.dart` | 进工坊页拉目录；安装/投稿时请求 | 无定时器 |
| 分享托管 | `share_hosted/hosted_config.dart`（`go.chimneys.ai`，旧 `go.dshtui.com`）、`ui/share_hosted/` | 用户主动分享/打开托管链接时 | 无 |
| 论坛 | `forum/forum_config.dart`（`forum.chimneys.ai`）、`ui/forum/`、`ui/community/` | 进社区/论坛页时 | 无定时器（以 grep 为准） |
| 伙伴社交/鲸鱼岛 | `companion/social/`（邀请链接 `go.chimneys.ai/f`、盲信箱/海洋脉冲）、`whale_island/whale_island_client.dart`（`go.chimneys.ai/api/island/claim`） | 社交页操作；鲸屿认领用户主动 | **有**：`social_models.dart` Timer.periodic 轮询同步、`companion_social_controller` 启动后台同步、`social_pulse` 刷新——门控必须停定时器 |
| 默认远程服务器 | `state/hosts_state.dart`（`defaultRelayServer=https://dsh.r2049.cn`）、`remote/relay/`、`packages/dsh_remote` | 远程页登录/连接时；已有账号可能自动重连 | 账号已登录时可能自动连，门控须挡自动连接 |
| 作者更新镜像 | `update/update_config.dart`（镜像 `go.chimneys.ai`、下载 `dl.chimneys.ai`、加速器 ghfast/gh-proxy）、`state/update_state.dart`、`ui/update/update_launch_check.dart` | 启动/回前台自动检查更新 + 设置页手动 | **有**：启动自动检查，关镜像时只走 GitHub 源 |

## 3. 阶段1+2针对性修改方案

### 阶段1 遥测真关闭
1. `usage/usage_stats.dart` 等四文件：保留公开 API 签名（调用点 20+、测试多，逐个删牵连大），内部全部无操作，`enabled/collecting` 恒 false；删 `usage_net.dart` 端点与 POST 实现。为什么：零上报且零调用点改动。风险：usage 相关单测预期失效（本机无 dart 无法跑，CI 见分晓）；引导页告知行文案与实际不符需留意。
2. `market_stats.dart`/`workshop_install_state.dart`：只停安装计数上报写请求，保留统计读取（读取归阶段2市场门控）。风险：该文件兼投票身份，勿误伤。
3. `usage_stats_section.dart`：开关改一行说明「统计已真关闭」，不藏功能。
4. 会话日志：`engine_settings_state.dart` 引擎设置加载后一次性默认关（SharedPreferences 标记 `lz_session_log_defaulted_off`，经正常 set 路径写 `enabled=false`，写失败不置标记下次重试），之后隐私页可手动打开。为什么不用 runtime 补丁：上游 schema 默认值不在本仓，补丁钉版维护成本高；一次性写入可逆。风险：首次连接前若引擎已上传过历史日志无法追回。

### 阶段2 社区开关
5. 新增 `state/community_services_state.dart`：总开关+7 分开关，SharedPreferences 8 键默认全 false，`allows()=master&&分开关`；附 `CommunityServicesGate.allows()` 直读偏好供无 Riverpod 上下文代码用。照 adaptive_layout 范式防加载覆盖。
6. 设置 UI：新增 `ui/settings/community_services_section.dart`，插入设置枢纽通用分区后；总关时分开关可见但禁用；每项 subtitle 写域名与发送数据；文案硬编码中文（l10n 生成器本机跑不了，待迁 arb，英文界面显示中文为已知取舍）。
7. 入口门控（剩余主体，逐个）：市场官方目录/统计、工坊 origin 请求、分享托管上传/拉取、论坛请求、社交同步定时器与鲸屿请求、默认远程服务器自动连接与登录入口、更新镜像源。原则：只门控作者域名；用户自选社区市场源、自填远程服务器、用户主动点开的外链保留（是用户自己的选择，关开关不应误伤）。关时状态层不发请求返回空/错误态，UI 入口提示去设置打开。
8. 更新收窄：删 ghfast/gh-proxy 加速器；GitHub 源常开；作者镜像随分开关；清单/资产 URL 限 https+主机白名单（github.com、objects/release-assets.githubusercontent.com、镜像开时 go/dl.chimneys.ai）。
9. 升版：pubspec 2.3.4+1，工作流默认 version_name 2.3.4 / release_tag v2.3.4-lz。

## 4. 与原清单的差异与新发现
- 清单说「调用点逐个摘除」，实查调用点 20+ 且测试耦合，改为核心层无操作：效果等同零上报，改动面小一个量级。属实现方式差异，不改变批准目标。
- 清单未提用户自选社区源/自填服务器：方案保留不门控，避免关开关误伤用户自选服务；若大王要求全关一刀切，需另裁决。
- 社交有定时轮询、更新有启动自动检查、远程已登录可能自动重连：三处后台行为是门控重点，清单「后台预加载全停」已覆盖，无新裁决需要。
- market_stats 兼投票/点赞身份存储，停上报时须保留本地身份逻辑。
- l10n：新文案硬编码中文与全仓 arb 流程不一致，为本机无生成器的临时取舍，已在文件头注明。

结论：方案与原批准清单一致，无范围扩大、无删功能、无行为变更超出清单，可继续实施；剩余为第 7、8 项门控与统一复核提交。
