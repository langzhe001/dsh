# 上游缩影索引（UPSTREAM-SNAPSHOT）

> 用途：以修改前原版为基准的缩影。以后原版更新时，拿原版最新版与其上一版做 diff，明确它改了哪里，再理解性、针对性地把需要的改动应用到本项目，不需要的忽略。不是拿本项目与原版对比。

- 上游仓库：ccch1mneyyy/dsh-Go
- 上游基准提交：`9a2c6fe1f1323c2e1cf013cd44e453a0ef8190f2`（v2.3.3，2026-12-25 审查克隆）
- 本仓对应基线：`e05ded5`（含阶段1+2遥测/社区开关与修复，通用 Harness 化 A-D 施工前）
- 基线文件总数：12955（git ls-tree e05ded5）

## 更新核对流程

1. 拉上游新版，与上游上一版（首次即 9a2c6fe）做 diff，按目录归类。
2. 对照本索引职责与调用关系，判定每处改动与本项目核心（工作聊天/引擎/渠道/agent蜂巢ACP/插件/远程/搜索/图像视频）是否相关。
3. 相关：理解性移植到本项目对应文件（本项目已删目录的改动直接忽略）；不相关：记录忽略理由。
4. 移植后更新本索引基准提交与文件计数。

## 顶层目录职责与文件数

- `app/` 7908 文件：Flutter应用本体（lib Dart共享层+android Kotlin宿主+其他平台宿主+assets+test）
- `runtime/` 2310 文件：本机引擎运行时组装（build-runtime/locks钉版/patches补丁/agent-host/bridge/tawcroot/media）
- `packages/` 1306 文件：纯Dart包（dsh_client引擎RPC、dsh_remote远程、dsh_tavern酒馆、dartssh2）
- `tooling/` 513 文件：构建/检查脚本（build-apk.sh等）
- `docs/` 264 文件：架构/changelog/release/design文档
- `services/` 202 文件：作者云端服务（share-worker/gateway-relay，不部署）
- `market/` 152 文件：插件市场目录与上架流水线
- `sdk/` 96 文件：plugin-kit插件开发工具(MIT)
- `examples/` 94 文件：插件示例(MIT)
- `site/` 36 文件：官网与分享页
- `.github/` 27 文件：工作流（上游17个+自建build-apk.yml）
- `(文件)/` 18 文件：
- `infra/` 18 文件：论坛Discourse部署配置
- `.agents/` 11 文件：上游agent配置

## app/lib 子目录职责与文件数

- `app/lib/ui` 1017：全部界面（chat/settings/plugins/remote/forum/community/update等）
- `app/lib/l10n` 699：多语言arb与生成代码
- `app/lib/state` 203：Riverpod状态层（渠道/主机/插件/市场/蜂巢hive_state/更新/账号）
- `app/lib/companion` 93：伙伴小屋+社交+语音通话伙伴面（阶段B删）
- `app/lib/tavern` 52：酒馆角色卡故事（阶段B删）
- `app/lib/desktop` 34：桌面专属UI（阶段D删）
- `app/lib/phone` 31：手机操控Dart面（阶段C排除）
- `app/lib/remote` 22：远程relay/SSH UI与后端
- `app/lib/plugins` 21：插件宿主/原生能力
- `app/lib/pets` 20：桌宠（阶段B删）
- `app/lib/share_code` 19：分享码导入导出
- `app/lib/runtime` 17：引擎运行时Dart桥
- `app/lib/diagnostics` 14：诊断桥
- `app/lib/speech` 14：语音识别/合成/通话核心（保留）
- `app/lib/ui_config` 13：UI配置
- `app/lib/voice` 12：SenseVoice/流式字幕模型下载与识别（保留）
- `app/lib/update` 11：自更新配置/发布解析
- `app/lib/forum` 10：论坛客户端（阶段B删）
- `app/lib/links` 10：深链处理
- `app/lib/themes` 10：主题
- `app/lib/workshop` 9：创意工坊
- `app/lib/launch` 8：启动导入
- `app/lib/wallpaper` 7：壁纸
- `app/lib/dev` 6：开发探针
- `app/lib/notify` 6：通知
- `app/lib/share_hosted` 5：分享托管客户端
- `app/lib/media` 4：图像视频
- `app/lib/usage` 4：遥测（已真关闭，API保留）
- `app/lib/whale_island` 4：鲸屿认领（阶段B删）
- `app/lib/clipboard` 3：剪贴板
- `app/lib/performance` 3：性能策略
- `app/lib/(文件)` 2：
- `app/lib/feel` 2：触感反馈
- `app/lib/root` 2：RootGate三模式外壳
- `app/lib/secrets` 1：密钥存储

## 关键调用关系（原版）

- 入口：app/lib/main.dart 预载→app.dart→root/ RootGate 三模式（工作/伙伴/酒馆），模式切换 ui/modes/mode_switch.dart，精简模式 state/slim_mode_state.dart 控制五件套显隐。
- 状态：Riverpod手写Notifier，state/ 为跨页状态中枢，SharedPreferences持久化；UI(ui/)只读状态调方法。
- 引擎：state/connection_state.dart 连本机引擎（runtime/组装的rootfs内DSH，agent-host/bridge /dsh-go/v1/*）；packages/dsh_client 为RPC/Mux/Transcript协议层。
- 渠道/模型：state/providers相关+ui渠道页，官方DeepSeek Key槽(settings_state/connection_state推送引擎)、自定义渠道baseURL+key、OpenAI/Claude订阅；account_api/account_state为DeepSeek账号面，登录自动设默认（阶段A断）。
- Agent/蜂巢/ACP：state/agent_backend_state.dart 等注册后端（内置Claude/Codex/ACP预设+自定义ACP命令），state/hive_state.dart 蜂巢群协作，成员各用各后端。
- 插件：state/plugins/plugin_market.dart 拉官方市场索引，plugins/宿主执行，sdk/plugin-kit为开发工具；市场数据运行时走作者域名索引（market/目录为上架流水线）。
- 远程：state/hosts_state.dart 主机列表+默认relay服务器，remote/relay+packages/dsh_remote（SSH/Relay/WebRTC/Noise）。
- 更新：update/update_config.dart 源配置→state/update_state.dart 检查→ui/update 提示，安卓原生安装。
- 社区开关（本仓新增）：state/community_services_state.dart 门控市场/工坊/分享/论坛/社交鲸屿/默认远程/更新镜像，ui/settings/community_services_section.dart。
- 语音：speech/+voice/ 本地SenseVoice/流式字幕（哈希钉死下载）与云端源，通话兜底链含DeepSeek（阶段A断）。
- 手机操控：phone/(Dart)+app/android/.../phone/(Kotlin无障碍/Shizuku/ADB/MLKit OCR)，诊断桥diagnostics/挂MCP工具面（阶段C排除）。
- 打包：.github/workflows/build-apk.yml（自建）→runtime/build-runtime.sh组装→tooling/build-apk.sh --no-companion --no-star出签名APK。

## 本项目已删/将删区域（上游改动默认忽略）

- 阶段B：tavern、companion、pets、whale_island、forum/community、packages/dsh_tavern。
- 阶段C：phone操控（编译期排除，源码留仓）。
- 阶段D：app/ios、app/ohos、app/linux、app/macos、app/windows、desktop UI、site、services、infra 及非安卓工作流（market视运行时依赖定）。

## 完整文件清单

基线全量清单用命令复现：`git ls-tree -r --name-only e05ded5`（12955文件）；上游原版清单在上游仓 `git ls-tree -r --name-only 9a2c6fe`。逐文件清单不内嵌本文，避免与git重复且易过期；核对时以git diff为准、本索引定职责归属。
