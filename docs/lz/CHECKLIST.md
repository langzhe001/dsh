# dsh-Go 安卓改正施工清单

- 基线：ccch1mneyyy/dsh-Go HEAD `9a2c6fe`，只做安卓，桌面 Linux/Windows/macOS 不碰
- 大王裁决（2026-12-25）：社区与作者域名服务保留，设置里总开关+分开关、默认全关；遥测不进开关、真关闭
- 规范：方案点头后开工；移植不魔改上游逻辑，改正只做关闭/去除/收窄；发版升小版本号；UI 改动真浏览器/真机实测

## 阶段 0：建仓与基线（先证明能出包，再改功能）

1. 大王亲手在 GitHub 建私有仓（连接器无建仓权限），仓名待定；助手推入完整源码（稀疏检出不够，须全量克隆，约 535MB 工作树，图片金图可裁剪但须先确认构建不依赖）。
2. 项目内放现行规范全文 + 本审查报告摘录。
3. 自建安卓打包工作流 `.github/workflows/build-apk.yml`：ubuntu-24.04 托管机，Java 17 / Flutter 3.47.7 / Gradle 9.3.1 全钉版（照 ci.yml），`runtime/build-runtime.sh arm64-v8a` 组装 runtime，`tooling/build-apk.sh --no-companion --no-star` 出包，`DSH_MAVEN_MIRRORS=0` 关镜像优先。
4. 签名用大王通用签名文件，四项 Secrets 由大王亲手设（与 PixEz/游戏盒同路）；包名是否改、应用名是否改，阶段 0 定（私用可不改，再发布须改名换图）。
5. 基线包先出一个未改版 APK，真机装上确认核心可用（本地 agent、模型 API、终端），作为改正对照。首轮构建预留迭代。

## 阶段 1：遥测与日志真关闭（零功能影响）

6. 删匿名统计上报：`app/lib/usage/` 四文件（usage_stats/usage_net/usage_ledger/usage_v4_ledger）调用点逐个摘除（app.dart、chat_state、market_stats、plugin_install_queue 等），设置页统计分区改为说明已移除；日活 v4 一并没。
7. 市场/工坊安装计数（market_stats、workshop_install_state）摘除，开社区开关也不上报。
8. 会话日志上传 DeepSeek 强制默认关：查上游 schema 默认值，补丁改 `runtime/patches/` 新增一条钉版 diff 或启动时写死 enabled=false；装包后在隐私页实测确认关闭且无上传。

## 阶段 2：社区与作者服务开关（保留功能）

9. 新增开关状态层（SharedPreferences，默认全关）：总开关 + 分开关（插件市场、创意工坊、分享托管、论坛、伙伴社交/鲸鱼岛、默认远程服务器、作者更新镜像）。
10. 设置新增「社区与作者服务」分区，总开关关时分开关禁用但可见；每项写明连哪个域名、发什么数据。
11. 各入口接开关，关时零请求、点入只提示去设置打开：
    - 市场 `state/plugins/plugin_market.dart`、工坊 `state/workshop_dependencies.dart`、分享 `share_hosted/hosted_config.dart`、论坛 `forum/forum_config.dart`、社交 `companion/social/`、鲸鱼岛 `whale_island/whale_island_client.dart`、远程默认服务器 `state/hosts_state.dart` + `packages/dsh_remote` server_api、更新镜像 `update/update_config.dart`。
12. 开关关时后台预加载/同步全停；工坊投稿发 GitHub 令牌前明示且仅投稿时发。
13. 更新源收窄：GitHub 源常开，作者镜像随分开关，公共加速器（ghfast/gh-proxy）直接删，清单限 https+域名白名单。

## 阶段 3：专有 SDK 与入口收窄

14. 剔除 ML Kit：删 `build.gradle.kts:257` text-recognition 依赖与 `phone/a11y/MlKitSession.kt`，手机操控改截图+模型视觉；扫码配对改手动输码（或开源扫码，另审）。真机验手机操控可用性与速度。
15. 深链过滤：`links/LinksPlugin.kt` 照搬 SharePlugin，拒绝其他 app 喂入的 file/content URI 指向私有目录。
16. 插件安装全权确认：装前弹确认写明插件可读文件/环境变量/联网/起进程，禁止 AI 自动安装；市场开着也不免确认。
17. 配对新增设备本机确认：远程账号新增 client、局域网配对成功前本机弹确认并明示全权。

## 阶段 4：构建供应链收窄

18. Gradle 依赖校验元数据生成并入库；JitPack libadb 二选一：钉哈希 vendoring 或砍自 ADB（砍则手机操控少一条免无障碍路径，须大王定）。
19. 工具链脚本下载补哈希校验（setup-toolchain.sh 两处）。
20. 工作流 Actions 全钉 SHA（沿用上游已钉版本），权限最小化，只发安卓 Release。

## 阶段 5：验收

21. 单元/静态测试跑通（flutter analyze、相关 dart test、安卓 JVM 测试），报测试数。
22. 真机验收：冷启动核心功能、开关全关时抓包/日志确认零作者域名请求、逐项打开开关功能恢复、遥测零上报、会话日志关闭、更新走 GitHub、手机操控可用。
23. 升小版本号出正式包，Release 附 SHA256SUMS。

## 大王亲手事项

- 建私有仓并告知仓名；设四项签名 Secrets；定包名/应用名改不改；libadb 砍不砍；真机验收。
