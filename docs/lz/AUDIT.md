# dsh-Go 安全审查报告

- 对象：ccch1mneyyy/dsh-Go，HEAD `9a2c6fe1f1323c2e1cf013cd44e453a0ef8190f2`（2026-12-25 03:09 +08）
- 方式：只读静态审查，四路分工（原生层与 Flutter / runtime·packages·sdk·services / 供应链与发布 / 文档与治理），未安装、未运行仓库代码
- 覆盖：稀疏检出 11,249 文件；全仓 12,948 文件，图片/音频/ONNX 模型/TTF 等大二进制与 `app/assets`、`site/home/dist` 未检出未审；Release APK 二进制未下载比对；作者线上服务实际行为未验；上游 DSH 本体（node_modules）未逐行审

## 结论

**轻微威胁为主，改正后可选择性采用；无严重恶意项，不整项抛弃。** 未发现后门、挖矿、偷传凭据、硬编码真实密钥、指令夹带、供应链投毒。工程纪律明显高于同类项目（Actions 全钉 SHA、runtime 组装全链路钉哈希、锁文件带 integrity、高权限默认关+原生确认、凭据走 secure storage、本地端口全回环+令牌、SSH 指纹钉死）。

**例外：桌面端自动更新按严重缺陷处理，禁用。** 更新清单 `update.json` 无签名、多源版本号高者胜互不交叉核对、官方源全挂时回落公共加速器（ghfast.top/gh-proxy.com）供清单，下载只对清单自报 SHA-256；Windows 只查 PE 的 MZ 头、硬编码签名匹配、静默安装，不验 Authenticode；macOS 无开发者证书时跳过团队校验。更新源/加速器被攻陷即可静默推送任意代码。Android 被系统同签名覆盖校验兜住，伪造 APK 装不上。

## 轻微项（改正/规避后采用）

1. **遥测默认开且关不干净**：匿名统计默认开启发往作者 `go.chimneys.ai/api/usage/v1`（90 天轮换安装 ID、机型/ROM、每日功能计数、token 量，无内容无账号无 key）；Android 关开关后日活仍上报。市场/工坊安装另有匿名计数。改正：关开关 + 封 `go.chimneys.ai` 统计端点，或改代码真关闭。
2. **ML Kit 专有 SDK**：手机操控默认启用 Google ML Kit 文字识别，SDK 自行收集机型/版本/耗时，不受统计开关控制；扫码配对也会初始化。改正：关本机文字识别、不用扫码配对，或构建时剔除。
3. **上游会话日志上传默认未知**：DSH 本体 `session-log-deepseek` 会把会话日志上传 DeepSeek，App 隐私页有开关，但默认值在上游 schema、本仓查不到。首次启动先去「设置 › 隐私与分享」确认关闭再用。
4. **插件全权执行**：插件宿主代码在引擎内跑全权 Node，无签名无沙箱；市场自动合并无人工预审、风险特征不阻断上架，社区目录默认第三方域名。装插件 = 给全权，逐个自审，不装来路不明的。
5. **配对/远程即机主全权**：局域网配对或远程账号新增 client 即整机 agent 控制权，无 scope 分级；默认远程服务器作者域名 `dsh.r2049.cn`，密码登录把账号密码发给所选服务器。只配对自己的设备，远程账号慎用。
6. **作者私人域名承载远程可变内容**：更新镜像、市场索引、工坊、分享托管、论坛都在 `chimneys.ai` 下；工坊会把零 scope GitHub 令牌发给作者 Worker（有披露确认）。知情使用。
7. **安卓深链 confused-deputy（中低）**：`LinksPlugin` 对其他 app 喂入的 file/content URI 不做来源过滤，以本 app 身份读文件进导入流程（上限 4MB，攻击者拿不回内容）。等上游修或改代码照搬 SharePlugin 过滤。
8. **权限面宽但 opt-in**：无障碍、全盘存储、后台定位、悬浮窗、安装应用、Shizuku 等均默认关/逐项授权；授予全文件访问后 guest 环境可见整个 /sdcard，agent 提示注入可读全部共享文件——按需给、别全给。targetSdk 28 为 PRoot 刻意降级。
9. **构建期轻微项**：Gradle 阿里云镜像优先+JitPack、无校验元数据，正式发布构建走镜像；工具链脚本两处下载不验哈希；自托管发布机与 CI 共用、companion pack 驻留无哈希钉死；npm 发布用长效 token。影响的是官方包可信度，首装从 GitHub Release 下并核 SHA256SUMS。
10. **services 默认开放面**（自建才相关）：gateway-relay 默认无鉴权开放中继、share 匿名上传永久档、工坊自动批准、市场目录无签名、IP 无盐哈希。照默认部署不可直接上线。
11. **协议切口**：主体 AGPL-3.0 可用，sdk/examples 为 MIT；品牌/吉祥物素材、site/home（无许可证）、ML Kit、Live2D 为非开源部分，采纳/改版须剔除换名。

## 干净面（实查）

无挖矿特征、无硬编码真实密钥（86 处模式命中全为测试夹具/占位）、无指令夹带（AGENTS/.agents 反而明定仓库文本为被审数据）、无证书校验绕过、明文仅回环、凭据 secure storage/Keychain/HUKS、SSH TOFU 钉指纹、WebView 收紧、无 DexClassLoader/eval 远程代码（酒馆预设脚本为用户自导入执行，导入须谨慎）、patches 无破甲/注入补丁且多为加固、vendor bundle 哈希与 manifest 实测一致、增量更新三重哈希校验。

## 采用建议（安卓）

可装官方 GitHub Release APK 并核对 SHA256SUMS；首次启动关匿名统计、确认会话日志上传关闭；权限按需给（无障碍/全盘/后台定位/Shizuku 不用不开）；不装未审插件、不导入来路不明的酒馆预设；远程账号与配对只给自己的设备；桌面版不用自动更新，手动从 GitHub 下载核哈希。
