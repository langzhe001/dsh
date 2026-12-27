// 期4c(计划 §5 4c):Grok(Cursor Connect-RPC)→ Gemini 双渠道
// → Antigravity(gRPC-Web)渠道描述符 + 出站清单条目(stub)。
// 协议均未实现:能力如实声明(protocolImplemented=false、
// proxy=bindableNotWired、quota=unknown、approval=none、
// supportsOnAccepted=false、默认关),发送一律 fail-closed
// 抛 CHANNEL_NOT_WIRED,绝不假成功/静默降级/自动换号掩盖。
// 真实现逐渠道落地时才升级对应能力位,不得提前声明。
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart';

/// 4c 四渠道。geminiWeb/geminiApi 为双渠道独立条目,不合并:
/// 前者网页手动浏览,后者官方 API key,登录/额度/出站全不同。
enum BotArkChannel4c { grok, geminiWeb, geminiApi, antigravity }

/// 出站清单条目(计划 §5 每渠道交付物:目的地/触发/数据/
/// 默认/关闭法)。纯数据:stub 期无任何条目真正出站,
/// defaultEnabled 恒 false,条目仅供清单展示与真实现对照。
class OutboundListEntry4c {
  const OutboundListEntry4c({
    required this.destination,
    required this.trigger,
    required this.data,
    required this.howToDisable,
  });
  final String destination;
  final String trigger;
  final String data;
  final String howToDisable;

  /// 默认关恒 false:不设构造参数,防清单条目被构造成默认开
  /// (fidelity C:此前 public 参数可传 true 与注释矛盾)。
  bool get defaultEnabled => false;
}

/// 4c 渠道描述符:复用 registry 能力枚举
/// (Approval/Quota/Login/ProxyCapability),不另造平行类型。
class BotArkChannelDescriptor4c {
  const BotArkChannelDescriptor4c({
    required this.id,
    required this.label,
    required this.accountChannel,
    required this.protocol,
    required this.login,
    required this.quota,
    required this.approval,
    required this.proxy,
    required this.outbound,
    this.credentialKind,
  });

  /// 稳定 id:'grok' / 'gemini-web' / 'gemini-api' / 'antigravity'。
  final String id;
  final String label;

  /// 现有 AccountChannel 映射;gemini-api/antigravity 尚无枚举位
  /// (加枚举属另一切片),如实 null,不借用 gemini/grok 冒充。
  final AccountChannel? accountChannel;

  /// 目标协议名(未实现):如 'Cursor Connect-RPC'。
  final String protocol;

  /// 登录能力;gemini-api 为 API key,现有 LoginCapability 无此
  /// 形态,如实 null + credentialKind='apiKey',不套 webviewProfile。
  final LoginCapability? login;
  final String? credentialKind;
  final QuotaCapability quota;
  final ApprovalCapability approval;
  final ProxyCapability proxy;
  final List<OutboundListEntry4c> outbound;

  /// 协议未实现(stub):发送/连接/额度抓取全 fail-closed。
  bool get protocolImplemented => false;

  /// 默认关:须用户在设置显式 opt-in(且真实现落地)才可用。
  bool get defaultEnabled => false;
  bool get experimental => true;

  /// onAccepted 受理回调未接线:带 onAccepted 派发一律拒绝。
  bool get supportsOnAccepted => false;

  /// 仅手动浏览、永不自动化选用(gemini-web)。
  bool get manualOnly => login == LoginCapability.manualBrowse;

  /// 转 registry 描述符;无 AccountChannel 位的渠道回 null,
  /// 不伪造 channel 塞进 defaultCapabilityDescriptors。
  ProviderCapabilityDescriptor? toProviderCapability() {
    final ch = accountChannel;
    if (ch == null) return null;
    return ProviderCapabilityDescriptor(
      channel: ch,
      approval: approval,
      quota: quota,
      // login 为 null 时不调用本方法(gemini-api 无 channel 位);
      // 防御:回退 manualBrowse 最保守,绝不升级为可自动化。
      login: login ?? LoginCapability.manualBrowse,
      proxy: proxy,
      experimental: experimental,
      supportsOnAccepted: supportsOnAccepted,
    );
  }
}

const _disable = '设置中关闭账号通道总开关或本渠道开关(默认关);关后零出站';

/// 4c 四渠道描述符表(顺序即计划 §5 4c 顺序)。
const botArkChannelDescriptors4c = <BotArkChannel4c, BotArkChannelDescriptor4c>{
  BotArkChannel4c.grok: BotArkChannelDescriptor4c(
    id: 'grok',
    label: 'Grok',
    accountChannel: AccountChannel.grok,
    protocol: 'Cursor Connect-RPC',
    login: LoginCapability.webviewProfile,
    quota: QuotaCapability.unknown,
    approval: ApprovalCapability.none,
    proxy: ProxyCapability.bindableNotWired,
    outbound: [
      OutboundListEntry4c(
        // BotArk 报告具名 origin;此前写「真实现时定版」掩盖已知事实。
        destination: 'https://api2.cursor.sh(Cursor Connect-RPC,BotArk Grok Bot)',
        trigger: '用户显式派发发送(协议实现后;当前 stub 零出站)',
        data: '提示词与会话上下文;BotArk 为 1 账号→多 bot 自动同步,'
            '该同步未实现;凭据仅经 vault 解密后注入请求头',
        howToDisable: _disable,
      ),
      OutboundListEntry4c(
        // 身份纠正:BotArk Grok Bot 是 Cursor 账号,不是 x.com Grok
        // 网页账号;现有 AccountChannel.grok 的 x.com DOM 账号与
        // Cursor bot 凭据不互通,接线时须迁移/分开建号,不得默默复用。
        destination: 'Cursor 账号登录页(WebView 隔离 profile;非 x.com Grok)',
        trigger: '用户手动发起登录(协议实现后)',
        data: '登录凭据由用户在 WebView 内输入,不经应用明文落盘',
        howToDisable: _disable,
      ),
    ],
  ),
  BotArkChannel4c.geminiWeb: BotArkChannelDescriptor4c(
    id: 'gemini-web',
    label: 'Gemini(网页)',
    accountChannel: AccountChannel.gemini,
    // 原型(BotArk/MAAM)为 Bard 私有协议自动化(StreamGenerate+
    // cookie);DSH D-4 有意硬化为仅手动浏览,协议名如实标注未采用。
    protocol: 'Gemini 网页(Bard 私有协议未采用;仅手动浏览,不自动化)',
    login: LoginCapability.manualBrowse,
    quota: QuotaCapability.unknown,
    approval: ApprovalCapability.none,
    proxy: ProxyCapability.unsupported,
    outbound: [
      OutboundListEntry4c(
        destination: 'https://gemini.google.com/app(WebView 手动浏览)',
        trigger: '用户手动打开浏览;无自动化发送/轮询/cookie 轮换',
        data: '用户在网页内自行输入的内容;不做 cURL/cookie 粘贴导入,'
            '不解密其他浏览器 cookie(原型有,DSH 有意不取)',
        howToDisable: _disable,
      ),
    ],
  ),
  BotArkChannel4c.geminiApi: BotArkChannelDescriptor4c(
    id: 'gemini-api',
    label: 'Gemini(API)',
    accountChannel: null,
    protocol: 'Gemini 官方 API(REST)',
    login: null,
    credentialKind: 'apiKey',
    quota: QuotaCapability.unknown,
    approval: ApprovalCapability.none,
    proxy: ProxyCapability.bindableNotWired,
    outbound: [
      OutboundListEntry4c(
        // 报告只载「官方 API」,未载 origin:如实标注待核,不臆造主机名。
        destination: 'Gemini 官方 API 端点(origin 报告未载,真实现时核定)',
        trigger: '用户显式派发发送(协议实现后;当前 stub 零出站)',
        data: '提示词与会话上下文;API key 仅经 vault 解密后注入请求头;'
            'BotArk 本地 SQLite 会话未实现',
        howToDisable: _disable,
      ),
    ],
  ),
  BotArkChannel4c.antigravity: BotArkChannelDescriptor4c(
    id: 'antigravity',
    label: 'Antigravity',
    accountChannel: null,
    protocol: 'Antigravity gRPC-Web',
    login: LoginCapability.webviewProfile,
    quota: QuotaCapability.unknown,
    approval: ApprovalCapability.none,
    proxy: ProxyCapability.bindableNotWired,
    outbound: [
      OutboundListEntry4c(
        destination: 'https://aicode.clients6.google.com(Antigravity gRPC-Web)',
        trigger: '用户显式派发发送(协议实现后;当前 stub 零出站)',
        data: '提示词与会话上下文;凭据仅经 vault 解密后注入请求头',
        howToDisable: _disable,
      ),
      OutboundListEntry4c(
        destination: 'Google 隔离登录页(WebView 隔离 profile,Antigravity)',
        trigger: '用户手动发起登录',
        data: '登录凭据由用户在 WebView 内输入,不经应用明文落盘',
        howToDisable: _disable,
      ),
    ],
  ),
};

/// 4c stub provider:面齐但全 fail-closed。
/// 有 AccountChannel 位的先查门(默认关→AccountGateClosedException,
/// 零出站);门开或无 channel 位一律抛 CHANNEL_NOT_WIRED,
/// 不返回假回复、不假装额度、不触发 onAccepted。
class BotArkStubProvider4c {
  const BotArkStubProvider4c(this.channel);
  final BotArkChannel4c channel;

  BotArkChannelDescriptor4c get descriptor =>
      botArkChannelDescriptors4c[channel]!;

  Never _notWired() =>
      throw StateError('CHANNEL_NOT_WIRED:${descriptor.id}');

  void _requireGate() {
    final ch = descriptor.accountChannel;
    if (ch != null) {
      AccountChannelGate.requireAt(GateInterceptionPoint.request, ch);
    }
  }

  Future<Never> connect() async {
    _requireGate();
    if (descriptor.manualOnly) {
      throw StateError('PROVIDER_MANUAL_ONLY:${descriptor.id}');
    }
    _notWired();
  }

  Future<String> send(String accountId, String prompt) async {
    _requireGate();
    if (descriptor.manualOnly) {
      throw StateError('PROVIDER_MANUAL_ONLY:${descriptor.id}');
    }
    _notWired();
  }

  /// 带 onAccepted 派发:未接线 fail-closed,回调永不触发,
  /// 不降级为普通 send 冒充幂等派发。
  Future<String> sendWithAccepted(
    String accountId,
    String prompt, {
    required Future<void> Function() onAccepted,
  }) async {
    _requireGate();
    throw StateError('PROVIDER_ON_ACCEPTED_UNSUPPORTED:${descriptor.id}');
  }

  /// 额度抓取未实现:如实抛错,调用方按「未知」参与排序,
  /// 不臆造百分比。
  Future<Never> fetchQuotaPercent(String accountId) async {
    _requireGate();
    if (descriptor.manualOnly) {
      throw StateError('PROVIDER_MANUAL_ONLY:${descriptor.id}');
    }
    _notWired();
  }
}
