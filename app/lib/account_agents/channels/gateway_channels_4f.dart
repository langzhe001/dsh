// 期4f 注册表条目:Hermes / DS Bot / Today / Orca(计划 §5 4f、
// §9 D4)。D4 默认只做 Hermes(本地探测),其余逐个评估后置;
// Hermes/DS Bot 依赖 MCP 期(期5);Today(OAuth API)/Orca
// (本地 CLI 并入 CLI 批评估)不依赖 MCP 期,逐渠道标注。
//
// 诚实 partial / fail-closed:本文件只有描述符与设计数据,
// 无协议实现、无登录流、无额度抓取、无实际探测、无网络、
// 无监听。AccountChannel 枚举尚无此四渠道,故不伪造
// ProviderCapabilityDescriptor(channel 必填);能力字段复用
// registry 枚举类型(审批/额度/代理),登录形态 registry
// 三值(webview/custom/manualBrowse)皆不贴合网关型,如实
// 用 GatewayLoginKind.noneYet,不冒充已定版登录方式。
// 四渠道默认全关、不可选、不可发送;ensureUsable 一律抛错,
// 不静默降级、不自动换渠道掩盖未就绪。新增渠道只加文件+
// 注册一行:本文件即该行的数据源,接线时再扩 AccountChannel
// 与 gate(热文件本切片不改)。
import '../registry/account_registry.dart';

/// 期4f 四渠道标识。字符串 id 与计划 §5 具名对应,
/// 不与 AccountChannel 混用(枚举未扩,不得冒充已注册)。
enum GatewayChannelId {
  hermes('hermes', 'Hermes'),
  dsBot('ds-bot', 'DS Bot'),
  today('today', 'Today'),
  orca('orca', 'Orca');

  const GatewayChannelId(this.id, this.displayName);
  final String id;
  final String displayName;
}

/// 就绪度:无 ready 值——本批没有任何渠道已接通。
/// designOnlyPartial=仅设计数据(Hermes 本地探测);
/// deferred=后置待评估(D4 默认不做)。
enum GatewayChannelReadiness { designOnlyPartial, deferred }

/// 传输形态(设计分类,非已实现协议)。
enum GatewayTransportKind {
  /// 本地 loopback 探测(Hermes,D4 默认唯一推进项)。
  localProbe,

  /// 本地 MCP/Channel 或 Noise relay(DS Bot,依赖 MCP 期评估)。
  /// fidelity C:此前误标 remoteGateway,与报告原型不符。
  localMcpOrNoiseRelay,

  /// 远程 OAuth API(Today,不依赖 MCP 期)。
  remoteApi,

  /// 本地 CLI(Orca,并入 CLI 批评估,不在 4f 单独立项)。
  localCli,
}

/// 登录形态:registry LoginCapability 无网关型取值,
/// 本批如实 noneYet——登录/token 形态未定版,不得预声明。
enum GatewayLoginKind {
  noneYet,

  /// OAuth API 登录(Today 原型具名;未接线,仅如实记录形态)。
  oauthApi,
}

/// 出站清单条目(计划 §5 每渠道交付物:目的地/触发/数据/
/// 默认/关闭法)。implemented 恒 false:条目是设计声明,
/// 不是已发生的出站;默认关,关开关零出站。
class GatewayOutboundEntry {
  const GatewayOutboundEntry({
    required this.destination,
    required this.trigger,
    required this.data,
    required this.disableHow,
  });

  final String destination;
  final String trigger;
  final String data;
  final String disableHow;

  /// 设计期恒关:无开关面、无出站实现。
  bool get defaultOn => false;

  /// 出站未实现,条目仅供清单评审。
  bool get implemented => false;
}

/// 期4f 渠道描述符:镜像 ProviderCapabilityDescriptor 字段
/// 语义(审批/额度/代理复用 registry 枚举,experimental/
/// supportsOnAccepted 同名同义),channel 换 GatewayChannelId。
class GatewayChannelDescriptor {
  const GatewayChannelDescriptor({
    required this.channel,
    required this.readiness,
    required this.transport,
    required this.outbound,
    required this.deferredReason,
    required this.nextStep,
    this.originalShape = '',
    this.requiresMcpPhase = false,
    this.approval = ApprovalCapability.none,
    this.quota = QuotaCapability.unknown,
    this.login = GatewayLoginKind.noneYet,
    this.proxy = ProxyCapability.unsupported,
  });

  final GatewayChannelId channel;
  final GatewayChannelReadiness readiness;
  final GatewayTransportKind transport;
  final GatewayOutboundEntry outbound;

  /// 未就绪/后置原因,如实明示,不掩盖。
  final String deferredReason;

  /// 下一步定版动作(评估/依赖),非已排期承诺。
  final String nextStep;

  /// BotArk 原型形态(报告具名)与 DSH 取舍:记录已知事实,
  /// 不等于已实现;approval/login 等能力位仍按未接线如实声明。
  final String originalShape;

  /// 是否依赖 MCP 期(期5):Hermes/DS Bot 是,Today/Orca 否。
  final bool requiresMcpPhase;

  /// 审批面未接线(期5 MCP 工具调用进审批收件箱时再声明)。
  final ApprovalCapability approval;

  /// 额度查不到按未知参与,不臆造(计划 §6.4)。
  final QuotaCapability quota;

  final GatewayLoginKind login;

  /// 网关/本地形态不走账号代理绑定。
  final ProxyCapability proxy;

  /// 实验性恒 true,接通并验收前不摘。
  bool get experimental => true;

  /// onAccepted 受理点未接线,带受理保证的派发一律拒绝,
  /// 不降级为无受理保证的普通发送(同期4a 规则)。
  bool get supportsOnAccepted => false;

  /// 默认关:无开关面即零请求、零轮询、零监听(不变量1)。
  bool get defaultEnabled => false;

  /// 执行器未建成,成员不可选(同 RegistryMember fail-closed)。
  bool get executorReady => false;

  /// 当前不可用:readiness 无 ready 值,恒 false。
  bool get usableNow => false;

}

/// Hermes 本地探测设计数据(D4 默认只做 Hermes 本地探测)。
/// 仅设计:不探测、不联网、不监听;端点/端口/握手协议未
/// 核定,不臆造默认值,须用户显式配置且逐项验收后定版。
abstract final class HermesLocalProbeDesign {
  /// 只允许 loopback,远程/LAN 目标一律拒绝(防网关暴露面
  /// 扩大;计划 §6.2 明确不做公网暴露)。
  static const loopbackOnly = true;
  static const allowRemote = false;
  static const allowLan = false;

  /// 探测仅用户手动触发,不做常驻/周期轮询(不变量1、
  /// 计划 §4 探测纪律)。
  static const userInitiatedOnly = true;
  static const periodicPolling = false;

  /// 目标地址须用户显式配置,无内置默认端点/端口。
  static const requiresExplicitUserConfig = true;
  static const hasDefaultEndpoint = false;

  /// token 形态未定版;定版时按 §6.2/§6.3:哈希或 vault
  /// 存储,明文不落盘。本切片不存任何凭据。
  static const credentialStorageDecided = false;

  /// 探测未实现:调用即抛错,零网络。
  static const probeImplemented = false;

  static Never probe() =>
      throw StateError('HERMES_PROBE_NOT_IMPLEMENTED:designOnlyPartial');

  /// 纯字符串校验(无 DNS、无网络):拟配置目标是否落在
  /// loopback 白名单。只认 localhost / 127.0.0.0/8 字面量 /
  /// ::1;其余主机名一律拒(DNS 可解析到任意地址,含
  /// rebinding),0.0.0.0/:: 通配拒,内嵌凭据拒。
  /// 形如 host、host:port、[::1]、[::1]:port。
  static HermesProbeTargetVerdict validateTarget(String raw) {
    final input = raw.trim();
    if (input.isEmpty) return const HermesProbeTargetVerdict.reject('empty');
    if (input.contains('@') || input.contains('/') || input.contains(' ')) {
      return const HermesProbeTargetVerdict.reject('credentialsOrPath');
    }
    String host;
    String? portText;
    if (input.startsWith('[')) {
      final close = input.indexOf(']');
      if (close < 0) return const HermesProbeTargetVerdict.reject('malformed');
      host = input.substring(1, close);
      final rest = input.substring(close + 1);
      if (rest.isNotEmpty) {
        if (!rest.startsWith(':')) {
          return const HermesProbeTargetVerdict.reject('malformed');
        }
        portText = rest.substring(1);
      }
    } else {
      final parts = input.split(':');
      if (parts.length > 2) {
        // 裸 IPv6(未加括号)不接受,避免与端口歧义。
        return const HermesProbeTargetVerdict.reject('malformed');
      }
      host = parts.first;
      if (parts.length == 2) portText = parts[1];
    }
    if (portText != null) {
      // 规范十进制:拒 +80/080 等解析器差异形态(int.tryParse 会放行)。
      final port = RegExp(r'^[1-9]\d*$').hasMatch(portText)
          ? int.tryParse(portText)
          : null;
      if (port == null || port > 65535) {
        return const HermesProbeTargetVerdict.reject('badPort');
      }
    }
    final lower = host.toLowerCase();
    if (lower == 'localhost' || lower == '::1') {
      return const HermesProbeTargetVerdict.accept();
    }
    final octets = lower.split('.');
    if (octets.length == 4) {
      // 规范十进制八位组:拒 127.000.0.1/0177.0.0.1 等前导零形态
      // (inet_aton 按八进制解,与 Dart 十进制解析结论不一致)。
      final nums = [
        for (final o in octets)
          RegExp(r'^(0|[1-9]\d*)$').hasMatch(o) ? int.tryParse(o) : null,
      ];
      if (nums.every((n) => n != null && n >= 0 && n <= 255)) {
        // 仅 127/8 loopback;0.0.0.0 通配与私网/公网全拒。
        return nums.first == 127
            ? const HermesProbeTargetVerdict.accept()
            : const HermesProbeTargetVerdict.reject('notLoopback');
      }
    }
    return const HermesProbeTargetVerdict.reject('notLoopback');
  }
}

/// Hermes 探测目标校验结论:accept 或带原因码的 reject。
class HermesProbeTargetVerdict {
  const HermesProbeTargetVerdict.accept() : accepted = true, reason = null;
  const HermesProbeTargetVerdict.reject(this.reason) : accepted = false;
  final bool accepted;
  final String? reason;
}

/// 期4f 注册表条目:四渠道全量,顺序同计划 §5。
/// Hermes designOnlyPartial(D4 默认推进本地探测设计),
/// DS Bot / Today deferred(远程网关,待 MCP 期逐个评估),
/// Orca deferred(本地 CLI,并入 CLI 批评估)。
const gatewayChannelDescriptors4f = <GatewayChannelId, GatewayChannelDescriptor>{
  GatewayChannelId.hermes: GatewayChannelDescriptor(
    channel: GatewayChannelId.hermes,
    readiness: GatewayChannelReadiness.designOnlyPartial,
    transport: GatewayTransportKind.localProbe,
    outbound: GatewayOutboundEntry(
      destination: '用户显式配置的 loopback 地址(端点/端口未定版,无默认值)',
      trigger: '用户手动触发(设计;未实现,当前零出站)',
      data: '本地探测握手(协议未定版;不含账号凭据)',
      disableHow: '默认关且无开关面;不配置目标即永不探测',
    ),
    deferredReason: '仅本地探测设计数据;协议/端点/token 形态未核定,依赖 MCP 期',
    nextStep: '期5 MCP 本地面定版后核定 Hermes 本地接口,再逐项验收接线',
    originalShape: 'BotArk:本地自动探测 ~/.hermes 或远程 API Server,'
        'SSE 流式+审批;DSH D4 只取本地探测设计,远程/SSE/审批'
        '未采用未接线(故 approval=none 为未接线声明,非原型无审批)',
    requiresMcpPhase: true,
  ),
  GatewayChannelId.dsBot: GatewayChannelDescriptor(
    channel: GatewayChannelId.dsBot,
    readiness: GatewayChannelReadiness.deferred,
    transport: GatewayTransportKind.localMcpOrNoiseRelay,
    outbound: GatewayOutboundEntry(
      destination: '未定版(本地 MCP/Channel 或 Noise relay,后置评估)',
      trigger: '无(未实现,零出站)',
      data: '无',
      disableHow: '默认关且无开关面;后置期间不配置、不连接',
    ),
    deferredReason: 'D4 默认不做;本地 MCP/Channel 或 Noise relay 型依赖 MCP 期,协议未评估',
    nextStep: 'MCP 期后逐个评估是否立项,不预承诺',
    originalShape: 'BotArk:本地 MCP/Channel 或 Noise relay 连 DSH 团队',
    requiresMcpPhase: true,
  ),
  GatewayChannelId.today: GatewayChannelDescriptor(
    channel: GatewayChannelId.today,
    readiness: GatewayChannelReadiness.deferred,
    transport: GatewayTransportKind.remoteApi,
    login: GatewayLoginKind.oauthApi,
    outbound: GatewayOutboundEntry(
      destination: '未定版(Today OAuth API,后置评估;origin 报告未载)',
      trigger: '无(未实现,零出站)',
      data: '无',
      disableHow: '默认关且无开关面;后置期间不配置、不连接',
    ),
    deferredReason: 'D4 默认不做;OAuth API 型,协议/origin 未评估;不依赖 MCP 期',
    nextStep: '逐个评估是否立项,不预承诺',
    originalShape: 'BotArk:OAuth API(登录形态具名,故 login=oauthApi 非 noneYet)',
  ),
  GatewayChannelId.orca: GatewayChannelDescriptor(
    channel: GatewayChannelId.orca,
    readiness: GatewayChannelReadiness.deferred,
    transport: GatewayTransportKind.localCli,
    outbound: GatewayOutboundEntry(
      destination: '本地 CLI 进程(设计分类;未实现,零出站)',
      trigger: '无(未实现)',
      data: '无',
      disableHow: '默认关且无开关面;不在 4f 单独启用',
    ),
    deferredReason: '本地 CLI 形态,按计划 §5 并入 CLI 批评估,不在 4f 立项',
    nextStep: '随 4e CLI(rootfs)批一并评估,不预承诺',
    originalShape: 'BotArk:本地 orca CLI 子进程;DSH 并入 4e CLI 批,'
        '其自身登录/凭据形态未核定,不得套 api/cli 凭据不进引擎结论',
  ),
};

/// 期4f 注册表只读面:查描述符、列默认启用集(恒空)、
/// 使用前 fail-closed 守卫。无注册/注销写面,接线期再扩。
abstract final class GatewayChannelRegistry4f {
  static GatewayChannelDescriptor descriptorFor(GatewayChannelId channel) =>
      gatewayChannelDescriptors4f[channel]!;

  static List<GatewayChannelDescriptor> get all =>
      [for (final id in GatewayChannelId.values) descriptorFor(id)];

  /// 默认启用集恒空:四渠道默认全关。
  static List<GatewayChannelId> get enabledByDefault =>
      [for (final d in all) if (d.defaultEnabled) d.channel];

  /// 使用守卫:本批无一可用,一律抛错明示 readiness,
  /// 不降级、不换渠道掩盖(失效明示,不变量4 同理)。
  static Never ensureUsable(GatewayChannelId channel) {
    final d = descriptorFor(channel);
    throw StateError(
      'GATEWAY_CHANNEL_NOT_READY:${channel.id}:${d.readiness.name}',
    );
  }
}
