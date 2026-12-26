// 渠道适配器骨架(期3/4):每渠道基本流程完美保留——
// 隔离 profile 内登录 -> per-profile cookie 进 vault -> 私有协议发送。
// 提交三态(TurnOutcome):只有确认未提交才许 DOM 回退;已提交/未知
// 一律不重发(重复提交既刷风控又可能双扣额度)。
// 协议细节逐渠道对照原项目实现,未联调渠道默认关、标实验性
// (D-10/D-16),不得冒充接通。
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';

enum ChannelFlowStep { loginInProfile, captureCookie, protocolSend, domFallback, manualBrowse, done }

enum ChannelErrorKind { auth, rateLimited, captcha, riskControl, protocolChanged, network, unknown }

/// 一轮发送的提交状态。unknown=可能已提交(超时/断连),按已提交对待。
enum TurnOutcome { submitted, notSubmitted, unknown }

enum ChannelStartBlock {
  gateClosed,
  channelMismatch,
  manualOnly,
  disabled,
  unacknowledged,
  unauthenticated,
  cooling,
  busy,
  exhausted,
}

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
  /// 账号进入自动化流程前的全项检查:门/渠道匹配/启用/风险确认/
  /// 认证/冷却/忙碌/额度。返回 null 才可启动。
  static ChannelStartBlock? startBlock(AccountRecord account, int nowMs) {
    if (!AccountChannelGate.allows(account.channel)) return ChannelStartBlock.gateClosed;
    if (account.channel == AccountChannel.gemini) return ChannelStartBlock.manualOnly;
    return switch (AntiBanPolicy.health(account, nowMs)) {
      AccountHealth.disabled => ChannelStartBlock.disabled,
      AccountHealth.unacknowledged => ChannelStartBlock.unacknowledged,
      AccountHealth.cooling => ChannelStartBlock.cooling,
      AccountHealth.unauthenticated => ChannelStartBlock.unauthenticated,
      AccountHealth.busy => ChannelStartBlock.busy,
      AccountHealth.exhausted => ChannelStartBlock.exhausted,
      AccountHealth.ok || AccountHealth.warnQuota => null,
    };
  }

  static bool canStart(AccountRecord account, int nowMs) => startBlock(account, nowMs) == null;

  /// 基本流程顺序(不含条件回退):任一步门关即停。
  /// gemini/dot 默认不走协议:手动浏览/custom 回退。
  static List<ChannelFlowStep> steps(AccountChannel channel) {
    AccountChannelGate.require(channel);
    if (channel == AccountChannel.gemini || channel == AccountChannel.dot) {
      return const [ChannelFlowStep.loginInProfile, ChannelFlowStep.manualBrowse, ChannelFlowStep.done];
    }
    return const [
      ChannelFlowStep.loginInProfile,
      ChannelFlowStep.captureCookie,
      ChannelFlowStep.protocolSend,
      ChannelFlowStep.done,
    ];
  }

  /// 带账号参数的流程:渠道不匹配/不可启动直接抛,不降级凑合。
  static List<ChannelFlowStep> stepsForAccount(AccountChannel channel, AccountRecord account, int nowMs) {
    if (account.channel != channel) {
      throw StateError('CHANNEL_ACCOUNT_MISMATCH');
    }
    final block = startBlock(account, nowMs);
    if (block != null) throw StateError('CHANNEL_START_BLOCKED:${block.name}');
    return steps(channel);
  }

  /// DOM 回退许可:仅确认未提交。已提交/未知禁止无条件回退重发。
  static bool fallbackAllowed(TurnOutcome outcome) => outcome == TurnOutcome.notSubmitted;

  static ChannelFlowStep? fallbackStep(TurnOutcome outcome) =>
      fallbackAllowed(outcome) ? ChannelFlowStep.domFallback : null;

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
}
