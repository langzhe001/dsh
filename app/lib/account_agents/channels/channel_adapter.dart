// 渠道适配器骨架(期3/4):每渠道基本流程完美保留——
// 隔离 profile 内登录 -> per-profile cookie -> 私有协议发送 ->
// 协议失败退回 WebView DOM。协议细节逐渠道对照原项目实现,
// 未联调渠道默认关、标实验性(D-10/D-16),不得冒充接通。
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';

enum ChannelFlowStep { loginInProfile, captureCookie, protocolSend, domFallback, done }

enum ChannelErrorKind { auth, rateLimited, captcha, riskControl, protocolChanged, network, unknown }

class ChannelDescriptor {
  const ChannelDescriptor({
    required this.channel,
    required this.loginUrl,
    required this.cookieDomain,
    required this.riskLevel,
    this.experimental = true,
  });
  final AccountChannel channel;
  final String loginUrl;
  final String cookieDomain;

  /// 封号风险等级:启用页明示。
  final String riskLevel;
  final bool experimental;
}

/// 渠道目录:登录入口与 cookie 域对齐原项目各 protocol_* 实现。
const channelDescriptors = <AccountChannel, ChannelDescriptor>{
  AccountChannel.muse: ChannelDescriptor(
    channel: AccountChannel.muse,
    loginUrl: 'https://www.meta.ai/',
    cookieDomain: 'meta.ai',
    riskLevel: '高(逆向 Noise 协议)',
  ),
  AccountChannel.hark: ChannelDescriptor(
    channel: AccountChannel.hark,
    loginUrl: 'https://hark.com/',
    cookieDomain: 'hark.com',
    riskLevel: '中(OAuth)',
  ),
  AccountChannel.cue: ChannelDescriptor(
    channel: AccountChannel.cue,
    loginUrl: 'https://manus.im/',
    cookieDomain: 'manus.im',
    riskLevel: '高(token 协议)',
  ),
  AccountChannel.xiaodou: ChannelDescriptor(
    channel: AccountChannel.xiaodou,
    loginUrl: 'https://www.doubao.com/',
    cookieDomain: 'doubao.com',
    riskLevel: '高(冒充客户端)',
  ),
  AccountChannel.dot: ChannelDescriptor(
    channel: AccountChannel.dot,
    loginUrl: 'https://chatgpt.com/',
    cookieDomain: 'chatgpt.com',
    riskLevel: '高(D-3 默认降级 custom)',
  ),
  AccountChannel.gemini: ChannelDescriptor(
    channel: AccountChannel.gemini,
    loginUrl: 'https://gemini.google.com/',
    cookieDomain: 'google.com',
    riskLevel: '高(仅手动浏览 D-4)',
  ),
};

abstract final class ChannelFlow {
  /// 基本流程顺序,任一步门关即停。
  static List<ChannelFlowStep> steps(AccountChannel channel) {
    AccountChannelGate.require(channel);
    // gemini/dot 默认不走协议:手动浏览/custom 回退。
    if (channel == AccountChannel.gemini || channel == AccountChannel.dot) {
      return const [ChannelFlowStep.loginInProfile, ChannelFlowStep.domFallback, ChannelFlowStep.done];
    }
    return const [
      ChannelFlowStep.loginInProfile,
      ChannelFlowStep.captureCookie,
      ChannelFlowStep.protocolSend,
      ChannelFlowStep.domFallback,
      ChannelFlowStep.done,
    ];
  }

  /// 错误分类:429/验证码/风控 -> 停号冷却;401/403 -> 需重新登录。
  static ChannelErrorKind classify(int? statusCode, String bodyHint) {
    final hint = bodyHint.toLowerCase();
    if (statusCode == 429) return ChannelErrorKind.rateLimited;
    if (hint.contains('captcha') || hint.contains('verify you are human')) return ChannelErrorKind.captcha;
    if (hint.contains('risk') || hint.contains('suspended') || hint.contains('banned')) {
      return ChannelErrorKind.riskControl;
    }
    if (statusCode == 401 || statusCode == 403) return ChannelErrorKind.auth;
    if (statusCode != null && statusCode >= 500) return ChannelErrorKind.network;
    return ChannelErrorKind.unknown;
  }

  static bool shouldCooldown(ChannelErrorKind kind) =>
      kind == ChannelErrorKind.rateLimited || kind == ChannelErrorKind.captcha || kind == ChannelErrorKind.riskControl;

  /// 账号可否进入流程:门开+已确认风险+已启用。
  static bool canStart(AccountRecord account) =>
      AccountChannelGate.allows(account.channel) && account.enabled && account.riskAcknowledgedMs > 0;
}
