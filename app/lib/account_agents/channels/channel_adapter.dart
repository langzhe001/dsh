// 渠道适配器骨架(期3/4):每渠道基本流程完美保留——
// 隔离 profile 内登录 -> per-profile cookie 进 vault -> 私有协议发送。
// 提交三态(TurnOutcome):只有确认未提交才许 DOM 回退;已提交/未知
// 一律不重发(重复提交既刷风控又可能双扣额度)。
// 协议细节逐渠道对照原项目实现,未联调渠道默认关、标实验性
// (D-10/D-16),不得冒充接通。
import 'dart:convert';

import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';

enum ChannelFlowStep { loginInProfile, captureCookie, protocolSend, domFallback, manualBrowse, done }

enum ChannelErrorKind { auth, rateLimited, captcha, riskControl, banned, protocolChanged, network, unknown, quotaExhausted }

/// 一轮发送的提交状态。unknown=可能已提交(超时/断连),按已提交对待。
enum TurnOutcome { submitted, notSubmitted, unknown }

enum ChannelStartBlock {
  gateClosed,
  customSiteMissing,
  channelMismatch,
  manualOnly,
  disabled,
  unacknowledged,
  unauthenticated,
  needsAuth,
  cooling,
  busy,
  exhausted,
  quotaUnknown,
  quarantined,
}

class ChannelDescriptor {
  const ChannelDescriptor({
    required this.channel,
    required this.loginUrl,
    required this.cookieDomain,
    this.cookieDomains = const [],
    this.authHosts = const [],
    required this.riskLevel,
    this.experimental = true,
  });
  final AccountChannel channel;
  final String loginUrl;
  final String cookieDomain;

  /// cookie 域白名单单源:原生绑定时由 Dart 下发,原生不再硬编码第二份。
  final List<String> cookieDomains;

  /// 认证导航域白名单:与 cookie 域分开。登录跳转/IdP 只许这些主机
  /// (含子域),cookie 捕获仍只认 cookieDomains 精确主机。
  final List<String> authHosts;

  /// 封号风险等级:启用页明示。
  final String riskLevel;
  final bool experimental;
}

/// 渠道目录:登录入口与 cookie 域对齐原项目各 protocol_* 实现。
const channelDescriptors = <AccountChannel, ChannelDescriptor>{
  AccountChannel.muse: ChannelDescriptor(
    channel: AccountChannel.muse,
    loginUrl: 'https://muse.ai/',
    cookieDomain: 'muse.ai',
    cookieDomains: ['muse.ai'],
    authHosts: ['muse.ai', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '高(逆向 Noise 协议)',
  ),
  AccountChannel.hark: ChannelDescriptor(
    channel: AccountChannel.hark,
    loginUrl: 'https://app.hark.com/',
    cookieDomain: 'app.hark.com',
    cookieDomains: ['app.hark.com'],
    authHosts: ['app.hark.com', 'hark.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '中(OAuth)',
  ),
  AccountChannel.cue: ChannelDescriptor(
    channel: AccountChannel.cue,
    loginUrl: 'https://cue.im/',
    cookieDomain: 'cue.im',
    cookieDomains: ['cue.im'],
    authHosts: ['cue.im', 'manus.im', 'api.manus.im', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '高(token 协议)',
  ),
  AccountChannel.xiaodou: ChannelDescriptor(
    channel: AccountChannel.xiaodou,
    loginUrl: 'https://www.doubao.com/',
    cookieDomain: 'www.doubao.com',
    cookieDomains: ['www.doubao.com'],
    authHosts: ['www.doubao.com', 'doubao.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '高(冒充客户端)',
  ),
  AccountChannel.dot: ChannelDescriptor(
    channel: AccountChannel.dot,
    loginUrl: 'https://chatgpt.com/dots',
    cookieDomain: 'chatgpt.com',
    cookieDomains: ['chatgpt.com'],
    authHosts: ['chatgpt.com', 'auth.openai.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '高(D-3 默认降级 custom)',
  ),
  AccountChannel.instinct: ChannelDescriptor(
    channel: AccountChannel.instinct,
    loginUrl: 'https://app.instinct.com/',
    cookieDomain: 'app.instinct.com',
    cookieDomains: ['app.instinct.com'],
    authHosts: ['app.instinct.com', 'instinct.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '中(原为桩,按 custom DOM)',
  ),
  AccountChannel.grok: ChannelDescriptor(
    channel: AccountChannel.grok,
    loginUrl: 'https://x.com/i/chat',
    cookieDomain: 'x.com',
    cookieDomains: ['x.com'],
    authHosts: ['x.com', 'twitter.com', 'grok.com', 'x.ai', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '中(原为桩,按 custom DOM)',
  ),
  AccountChannel.custom: ChannelDescriptor(
    channel: AccountChannel.custom,
    loginUrl: '',
    cookieDomain: '',
    cookieDomains: [],
    riskLevel: '中(用户声明站点)',
  ),
  AccountChannel.gemini: ChannelDescriptor(
    channel: AccountChannel.gemini,
    loginUrl: 'https://gemini.google.com/app',
    cookieDomain: 'gemini.google.com',
    cookieDomains: ['gemini.google.com'],
    authHosts: ['gemini.google.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'],
    riskLevel: '高(仅手动浏览 D-4)',
  ),
};

/// custom 站点记录解析:origin 须已记录且合法,否则无描述符(排除)。
ChannelDescriptor? descriptorForAccount(AccountRecord account) {
  if (account.channel != AccountChannel.custom) return channelDescriptors[account.channel];
  if (!AccountStore.validCustomOrigin(account.customSiteOrigin)) return null;
  final host = Uri.parse(account.customSiteOrigin!).host;
  return ChannelDescriptor(
    channel: AccountChannel.custom,
    loginUrl: account.customSiteOrigin!,
    cookieDomain: host,
    cookieDomains: [host],
    authHosts: [host],
    riskLevel: '中(用户声明站点)',
  );
}

/// 渠道层类型化发送异常:带提交三态与错误分类,调用方据此
/// 落盘停号/判回退,不再靠 StateError 裸串猜三态。
class ChannelSendException implements Exception {
  ChannelSendException(this.message, {required this.outcome, this.kind = ChannelErrorKind.unknown});
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  @override
  String toString() => 'ChannelSendException($outcome,$kind): $message';
}

abstract final class ChannelFlow {
  /// 发送精确 cookie 门:sendOnce/桥层直调也须 verified+精确标记,
  /// 自证/needsAuth/未认证不得绕 sendWithAntiBan 发送。
  /// 抛类型化渠道异常(kind=auth,未提交),不再抛裸 StateError。
  static void requireVerifiedSend(AccountRecord a) {
    if (!a.authenticated || a.needsAuth ||
        a.authSource != AuthSource.verified || !a.authCookieExact) {
      throw ChannelSendException('SEND_VERIFIED_COOKIE_REQUIRED',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.auth);
    }
  }

  /// sendOnce 直调共享守卫(muse/hark/cue/小豆共用,防绕
  /// sendWithAntiBan 选号):needsAuth/未认证、未启用、未确认
  /// 风险、冷却中、额度未知/过期/来源不符、额度 >=100 一律
  /// 未提交拒发;muse 额度 >=85 加严拒发保号。返回 null 才可发;
  /// 调用方以本渠道异常类型(notSubmitted)抛出返回的 kind/文案。
  static ({ChannelErrorKind kind, String message})? sendOnceGuardBlock(
      AccountRecord a, int nowMs) {
    if (a.needsAuth || !a.authenticated) {
      return (kind: ChannelErrorKind.auth, message: '账号登录已失效(NeedsAuth),须人工重新登录,未提交拒发');
    }
    if (!a.enabled) {
      return (kind: ChannelErrorKind.unknown, message: '账号未启用,未提交拒发');
    }
    if (a.riskAcknowledgedMs <= 0) {
      return (kind: ChannelErrorKind.unknown, message: '账号未确认封号风险,未提交拒发');
    }
    if (a.cooldownUntilMs > nowMs) {
      return (kind: ChannelErrorKind.rateLimited, message: '账号冷却中,未提交拒发');
    }
    if (a.quotaUsedPercent == null ||
        a.quotaStale(nowMs) ||
        !AntiBanPolicy.validQuotaSource(a)) {
      return (kind: ChannelErrorKind.unknown, message: '额度未知/过期/来源不符,未提交拒发(先确认额度)');
    }
    if (a.quotaUsedPercent! >= AntiBanPolicy.quotaStopPercent) {
      return (kind: ChannelErrorKind.quotaExhausted, message: '额度已耗尽(>=100%),未提交拒发');
    }
    if (a.channel == AccountChannel.muse &&
        a.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
      return (kind: ChannelErrorKind.quotaExhausted, message: 'Muse 额度已用 >=85%,加严拒发保号');
    }
    return null;
  }

  /// 账号进入自动化流程前的全项检查:门/渠道匹配/启用/风险确认/
  /// 认证/冷却/忙碌/额度。返回 null 才可启动。
  static ChannelStartBlock? startBlock(AccountRecord account, int nowMs) {
    if (!AccountChannelGate.allows(account.channel)) return ChannelStartBlock.gateClosed;
    if (account.channel == AccountChannel.gemini) return ChannelStartBlock.manualOnly;
    if (account.channel == AccountChannel.custom &&
        (descriptorForAccount(account) == null || !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      return ChannelStartBlock.customSiteMissing;
    }
    return switch (AntiBanPolicy.health(account, nowMs)) {
      AccountHealth.disabled => ChannelStartBlock.disabled,
      AccountHealth.unacknowledged => ChannelStartBlock.unacknowledged,
      AccountHealth.cooling => ChannelStartBlock.cooling,
      AccountHealth.unauthenticated => ChannelStartBlock.unauthenticated,
      AccountHealth.needsAuth => ChannelStartBlock.needsAuth,
      AccountHealth.busy => ChannelStartBlock.busy,
      AccountHealth.exhausted => ChannelStartBlock.exhausted,
      AccountHealth.quotaUnknown => ChannelStartBlock.quotaUnknown,
      AccountHealth.quarantined => ChannelStartBlock.quarantined,
      AccountHealth.ok || AccountHealth.warnQuota => null,
    };
  }

  static bool canStart(AccountRecord account, int nowMs) => startBlock(account, nowMs) == null;

  /// 基本流程顺序(不含条件回退):任一步门关即停。
  /// gemini/dot 默认不走协议:手动浏览/custom 回退。
  static List<ChannelFlowStep> steps(AccountChannel channel, {AccountRecord? account}) {
    AccountChannelGate.require(channel);
    // 带账号时渠道必须匹配:异渠道账号不得借本渠道开门态
    // 承诺流程步(custom 原有此查,扩到全渠道)。
    if (account != null && account.channel != channel) {
      throw StateError('CHANNEL_ACCOUNT_MISMATCH');
    }
    if (channel == AccountChannel.custom) {
      // custom 逐 origin:无账号/站点未 opt-in 不得承诺流程步。
      if (account == null || account.channel != channel) throw StateError('CUSTOM_ACCOUNT_REQUIRED');
      AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
      if (descriptorForAccount(account) == null) throw StateError('CUSTOM_SITE_MISSING');
    }
    // 与 fallbackAllowed 一致:含 domFallback 步的渠道才许回退
    // (muse 为条件步,仅 CVM+未提交时实际执行)。
    return switch (channel) {
      AccountChannel.gemini ||
      AccountChannel.dot => const [ChannelFlowStep.loginInProfile, ChannelFlowStep.manualBrowse, ChannelFlowStep.done],
      AccountChannel.instinct || AccountChannel.grok || AccountChannel.custom => const [
        ChannelFlowStep.loginInProfile,
        ChannelFlowStep.captureCookie,
        ChannelFlowStep.domFallback,
        ChannelFlowStep.done,
      ],
      AccountChannel.hark || AccountChannel.muse => const [
        ChannelFlowStep.loginInProfile,
        ChannelFlowStep.captureCookie,
        ChannelFlowStep.protocolSend,
        ChannelFlowStep.domFallback,
        ChannelFlowStep.done,
      ],
      AccountChannel.cue || AccountChannel.xiaodou => const [
        ChannelFlowStep.loginInProfile,
        ChannelFlowStep.captureCookie,
        ChannelFlowStep.protocolSend,
        ChannelFlowStep.done,
      ],
    };
  }

  /// 带账号参数的流程:渠道不匹配/不可启动直接抛,不降级凑合。
  static List<ChannelFlowStep> stepsForAccount(AccountChannel channel, AccountRecord account, int nowMs) {
    if (account.channel != channel) {
      throw StateError('CHANNEL_ACCOUNT_MISMATCH');
    }
    final block = startBlock(account, nowMs);
    if (block != null) throw StateError('CHANNEL_START_BLOCKED:${block.name}');
    return steps(channel, account: account);
  }

  /// 分渠道 DOM 回退(原 group_execution):cue/小豆/dot/gemini
  /// 永不回退;hark/custom/instinct/grok 仅确认未提交可回退;
  /// muse 仅 Fallback 原因含 CVM 且未提交可回退。已提交/未知一律禁。
  static bool _fallbackAllowed(AccountChannel channel, TurnOutcome outcome, {String reason = ''}) {
    if (outcome != TurnOutcome.notSubmitted) return false;
    return switch (channel) {
      AccountChannel.hark || AccountChannel.custom || AccountChannel.instinct || AccountChannel.grok => true,
      // CVM 精确词界:XCVM/cvm/含糊文案不算,须独立大写 CVM 词元。
      AccountChannel.muse => RegExp(r'(^|[^A-Za-z0-9])CVM([^A-Za-z0-9]|$)').hasMatch(reason),
      AccountChannel.cue || AccountChannel.xiaodou || AccountChannel.dot || AccountChannel.gemini => false,
    };
  }

  /// fallbackStep 带门+健康全查:门关/渠道错配/needsAuth/冷却/耗尽/
  /// 未认证/未确认/禁用一律无回退步;busy 为本轮占号不拦。
  static ChannelFlowStep? fallbackStep(
    AccountChannel channel,
    TurnOutcome outcome, {
    required AccountRecord account,
    required int nowMs,
    String reason = '',
  }) {
    if (account.channel != channel || !AccountChannelGate.allows(channel)) return null;
    final block = startBlock(account, nowMs);
    if (block != null && block != ChannelStartBlock.busy && block != ChannelStartBlock.quotaUnknown) return null;
    return _fallbackAllowed(channel, outcome, reason: reason) ? ChannelFlowStep.domFallback : null;
  }

  // 精确否定表(Dart/Kotlin 同表):只有精确已解决形态
  // (captcha_solved/quota_done/human_verified/not_required 等)
  // 才良性;solved/passed/verified/done 后缀本身不豁免——
  // captcha_not_solved/quota_not_done/unsolved/failed 等
  // 否定之否定必须停号。已解决键假值(captcha_solved:false)
  // 同样停号,裸 done/success 假值是正常状态不误杀。
  static const _typeErrTokens = {'error','fail','failed','failure','unsolved','unverified','unpassed','incomplete','unfinished','unmet','unresolved','unconfirmed','uncompleted','failing','rate','captcha','banned','quota','unauth','risk','suspend','suspended','forbidden','expired','limit','disabled','auth','waf','blocked','challenge','permission','denied','verification','verify','human','firewall','cloudflare','invalid','exceeded','exhausted','insufficient','overloaded','throttle','throttled','spam','abuse','fraud','locked','revoked','unauthorized','unauthenticated','authentication','maintenance','unavailable','timeout','malformed'};
  static const _resolvedTokens = {'solved','passed','verified','done','completed','complete','success','successful','successfully','finished','met','resolved'};
  static const _subjectHints = {
    'captcha': 'captcha', 'verification': 'captcha', 'verify': 'captcha',
    'human': 'captcha', 'challenge': 'security check',
    'quota': 'quota exceeded', 'auth': 'login required',
    'login': 'login required', 'session': 'login required',
    'token': 'login required', 'waf': 'security check',
    'firewall': 'security check', 'security': 'security check',
    'risk': 'risk control', 'rate': 'rate limit',
  };
  /// 混淆折叠(与 Kotlin foldConfusables 同表):全角 ASCII、
  /// 零宽/格式字符、同形字(西里尔/希腊)、带音标拉丁字母、
  /// HTML 实体、字面 \uXXXX/\xXX 转义、'+' 一律归一到普通
  /// ASCII 形态——ｃａｐｔｃｈａ/cap[ZW]tcha/cаptcha/
  /// &#99;aptcha/\u0063aptcha 不得绕过停号词表。中文不动。
  static String foldConfusables(String s) => _foldText(s);
  static const _homoglyphs = {
    0x0430: 'a', 0x0435: 'e', 0x043E: 'o', 0x0440: 'p', 0x0441: 'c',
    0x0445: 'x', 0x0443: 'y', 0x0456: 'i', 0x0458: 'j', 0x0455: 's',
    0x04BB: 'h', 0x0501: 'd', 0x0410: 'A', 0x0412: 'B', 0x0415: 'E',
    0x041A: 'K', 0x041C: 'M', 0x041D: 'H', 0x041E: 'O', 0x0420: 'P',
    0x0421: 'C', 0x0422: 'T', 0x0425: 'X', 0x0406: 'I', 0x0408: 'J',
    0x0405: 'S', 0x03B1: 'a', 0x03BF: 'o', 0x03C1: 'p', 0x03B5: 'e',
    0x03C4: 't', 0x03C5: 'u', 0x03C7: 'x', 0x03B9: 'i', 0x03BA: 'k',
    0x03BD: 'v', 0x0391: 'A', 0x0392: 'B', 0x0395: 'E', 0x0397: 'H',
    0x0399: 'I', 0x039A: 'K', 0x039C: 'M', 0x039D: 'N', 0x039F: 'O',
    0x03A1: 'P', 0x03A4: 'T', 0x03A7: 'X', 0x0396: 'Z', 0x00E0: 'a',
    0x00E1: 'a', 0x00E2: 'a', 0x00E3: 'a', 0x00E4: 'a', 0x00E5: 'a',
    0x00E8: 'e', 0x00E9: 'e', 0x00EA: 'e', 0x00EB: 'e', 0x00EC: 'i',
    0x00ED: 'i', 0x00EE: 'i', 0x00EF: 'i', 0x00F2: 'o', 0x00F3: 'o',
    0x00F4: 'o', 0x00F5: 'o', 0x00F6: 'o', 0x00F8: 'o', 0x00F9: 'u',
    0x00FA: 'u', 0x00FB: 'u', 0x00FC: 'u', 0x00FD: 'y', 0x00FF: 'y',
    0x00F1: 'n', 0x00E7: 'c', 0x0111: 'd', 0x0142: 'l', 0x0131: 'i',
    0x017F: 's', 0x00DF: 'ss', 0x00E6: 'ae', 0x0153: 'oe',
    0x00C0: 'A', 0x00C1: 'A', 0x00C4: 'A', 0x00C8: 'E', 0x00C9: 'E',
    0x00CC: 'I', 0x00CD: 'I', 0x00D2: 'O', 0x00D3: 'O', 0x00D6: 'O',
    0x00D9: 'U', 0x00DA: 'U', 0x00DC: 'U', 0x00D1: 'N', 0x00C7: 'C',
  };
  static String _foldText(String s) {
    // 快路:纯 ASCII 且无实体/转义/'+' 时折叠恒等,分类递归
    // 指数嵌套不逐节点全量扫描。
    var plain = true;
    for (final c in s.codeUnits) {
      if (c >= 128 || c == 0x2B || c == 0x26 || c == 0x5C) { plain = false; break; }
    }
    if (plain) return s;
    var t = s;
    // HTML 实体(双重实体两轮)与字面转义先解,解出全角/同形
    // 再由下方逐字折叠收尾。
    for (var round = 0; round < 2 && t.contains('&'); round++) {
      final next = t
          .replaceAllMapped(RegExp(r'&#(\d{1,7});'), (m) {
            final n = int.tryParse(m[1]!);
            return n != null && n > 0 && n < 0x110000
                ? String.fromCharCode(n)
                : m[0]!;
          })
          .replaceAllMapped(RegExp(r'&#[xX]([0-9a-fA-F]{1,6});'), (m) {
            final n = int.tryParse(m[1]!, radix: 16);
            return n != null && n > 0 && n < 0x110000
                ? String.fromCharCode(n)
                : m[0]!;
          })
          .replaceAll('&quot;', '"')
          .replaceAll('&apos;', "'")
          .replaceAll('&lt;', '<')
          .replaceAll('&gt;', '>')
          .replaceAll('&nbsp;', ' ')
          .replaceAll('&amp;', '&');
      if (next == t) break;
      t = next;
    }
    if (t.contains(r'\')) {
      t = t
          .replaceAllMapped(RegExp(r'\\u([0-9a-fA-F]{4})'), (m) =>
              String.fromCharCode(int.parse(m[1]!, radix: 16)))
          .replaceAllMapped(RegExp(r'\\x([0-9a-fA-F]{2})'), (m) =>
              String.fromCharCode(int.parse(m[1]!, radix: 16)));
    }
    final out = StringBuffer();
    for (final r in t.runes) {
      if ((r >= 0x200B && r <= 0x200F) ||
          (r >= 0x202A && r <= 0x202E) ||
          (r >= 0x2060 && r <= 0x2064) ||
          r == 0xFEFF || r == 0x00AD || r == 0x180E || r == 0x061C) {
        continue; // 零宽/格式字符删除
      }
      if (r >= 0xFF01 && r <= 0xFF5E) {
        out.writeCharCode(r - 0xFEE0); // 全角 ASCII
      } else if (r == 0x3000) {
        out.write(' ');
      } else if (r == 0x2B) {
        out.write(' '); // '+' 表单编码空格(rate+limit)
      } else {
        out.write(_homoglyphs[r] ?? String.fromCharCode(r));
      }
    }
    return out.toString();
  }

  /// percent 多轮解码(多重编码 %25252563aptcha 同判,B2):
  /// 每轮严格变短才继续,深度帽 16;超帽仍可解码由调用方
  /// fail-closed 判协议,不放行第 17 层藏停号词。
  static String _percentDecodeLoose(String s) {
    if (!s.contains('%')) return s;
    var t = s;
    if (t.length > 65536) {
      t = '${t.substring(0, 32768)} ${t.substring(t.length - 32768)}';
    }
    for (var i = 0; i < 16; i++) {
      final d = _percentDecode(t);
      if (d == null || d.length >= t.length) break;
      t = d;
    }
    return t;
  }

  /// 16 轮后仍可严格变短解码=嵌套超帽(B2)。
  static bool _percentOverDepth(String decoded) {
    final d = _percentDecode(decoded);
    return d != null && d.length < decoded.length;
  }

  /// 弱 WAF/标点折叠(B1,与 Kotlin foldPunct 同表):
  /// [^a-z0-9]+ 归一单空格(中文保留)——just.a.moment/
  /// security: check/request: blocked/cf.ray 与空格形同判。
  static String _foldPunct(String t) {
    // 快路:已是小写单空格形态时折叠恒等,免两遍正则。
    var prevSpace = true;
    var plain = t.isNotEmpty;
    for (final c in t.codeUnits) {
      if (c == 0x20) {
        if (prevSpace) { plain = false; break; }
        prevSpace = true;
      } else if ((c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39)) {
        prevSpace = false;
      } else {
        plain = false;
        break;
      }
    }
    if (plain && !prevSpace) return t;
    return t
        .replaceAll(RegExp(r'[^a-z0-9\u4e00-\u9fff]+'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
  }

  /// camelCase 拆词:captchaSolvedFailed/needVerifyFailed/
  /// quotaNotDone 与下划线形态同判,不靠子串碰运气;缩略词
  /// 边界(CFChallenge)同样拆。长串先截头尾再拆,分类 CPU
  /// 有界(裸 WAF 巨串不全量正则)。拆前先混淆折叠。
  static String _camelSplit(String s) {
    var t = s;
    if (t.length > 32768) {
      t = '${t.substring(0, 16384)} ${t.substring(t.length - 16384)}';
    }
    // 快路:无大写/混淆字符时拆词恒等。
    var plain = true;
    for (final c in t.codeUnits) {
      if ((c >= 0x41 && c <= 0x5A) || c >= 128 ||
          c == 0x2B || c == 0x26 || c == 0x5C) {
        plain = false;
        break;
      }
    }
    if (plain) return t;
    return _foldText(t)
        .replaceAllMapped(
            RegExp(r'([a-z0-9])([A-Z])'), (m) => '${m[1]} ${m[2]}')
        .replaceAllMapped(
            RegExp(r'([A-Z]+)([A-Z][a-z])'), (m) => '${m[1]} ${m[2]}');
  }
  static List<String> _normTokens(String t) =>
      t.split(' ').where((e) => e.isNotEmpty).toList();
  static String? _subjectHintOf(List<String> toks) {
    for (final t in toks) {
      final h = _subjectHints[t];
      if (h != null) return h;
    }
    return null;
  }
  /// not/no/never 之后存在已解决词:单遍扫描(首个否定词后
  /// 任一已解决词即成立),长 hint 多否定词不二次方拷贝。
  static bool _negBeforeResolved(List<String> toks) {
    var seenNeg = false;
    for (final t in toks) {
      if (seenNeg && _resolvedTokens.contains(t)) return true;
      if (t == 'not' || t == 'no' || t == 'never') seenNeg = true;
    }
    return false;
  }

  /// 否定之否定提示:主体+not/no/never+已解决词,或
  /// unsolved/unverified/failed 等否定形态;无则 null。
  static String? _negatedResolvedHint(String normalized) {
    final toks = _normTokens(normalized);
    final subject = _subjectHintOf(toks);
    const hardNeg = {'unsolved','unverified','unpassed','incomplete','unfinished','failed','failure','failing','unmet','unresolved','unconfirmed','uncompleted'};
    if (subject == null) {
      // 无主/外否定窄复合与 Kotlin 同表:taskFailed/not solved/
      // never verified 停协议,不因无主体放行;failed_count 等
      // 指标名(否定词不在尾/无已解决词)不误停。
      if (toks.isNotEmpty && toks.length <= 3 && hardNeg.contains(toks.last)) {
        return 'protocol';
      }
      if (toks.length <= 4 && _negBeforeResolved(toks)) {
        return 'protocol';
      }
      return null;
    }
    if (toks.any(hardNeg.contains)) return subject;
    // not_required 是真良性(无需验证),不在此停。
    return _negBeforeResolved(toks) ? subject : null;
  }
  /// 精确已解决键的主体提示:形态恰为
  /// [主体词...](is|has|been)?已解决词(at|time|timestamp|date)?
  /// 或 [主体词...]not required;裸已解决词回 ''(良性无主体),
  /// 非精确形态回 null(走原停号词判定,不靠后缀豁免)。
  static String? _exactResolvedSubjectHint(String normalized) {
    var toks = _normTokens(normalized);
    // 元数据窄复合(captcha_solved_at/quota_done_count/
    // captcha_not_required_at)与 Kotlin 同表:值是时刻/计数
    // 非布尔标志,真假/null 皆良性回 '' 不按假值停。
    var metaSuffix = false;
    if (toks.isNotEmpty &&
        const {'at','time','timestamp','date','count','total'}
            .contains(toks.last)) {
      metaSuffix = true;
      toks = toks.sublist(0, toks.length - 1);
    }
    if (toks.length >= 2 && toks[toks.length - 2] == 'not' &&
        toks.last == 'required') {
      final head = toks.sublist(0, toks.length - 2);
      if (head.every(_subjectHints.containsKey)) {
        return metaSuffix ? '' : (_subjectHintOf(head) ?? '');
      }
      return null;
    }
    if (toks.isEmpty || !_resolvedTokens.contains(toks.last)) return null;
    var head = toks.sublist(0, toks.length - 1);
    while (head.isNotEmpty &&
        const {'is','has','been'}.contains(head.last)) {
      head = head.sublist(0, head.length - 1);
    }
    // 窄复合头可含已解决词(captchaSolvedSuccessfully/
    // captchaResolved),主体须在场或裸已解决,与 Kotlin 同表。
    if (!head.every((t) =>
        _subjectHints.containsKey(t) || _resolvedTokens.contains(t))) {
      return null;
    }
    return metaSuffix ? '' : (_subjectHintOf(head) ?? '');
  }

  /// 弱 WAF 全文分块扫描:中长 body 弱 WAF 嵌中段/跨头尾窗
  /// 界形(requestBlocked/request_blocked/cf-ray)不靠头尾
  /// 截断放行;分块重叠 256 字防短语跨界,CPU 线性有界。
  static bool _weakWafScan(String body) {
    const phrases = [
      'just a moment', 'just moment', 'attention required',
      'challenge platform', 'cf ray', 'ray id', 'request blocked',
      'blocked by', 'security check', 'web application firewall',
      'waf blocked',
    ];
    const chunk = 16384;
    for (var start = 0; start < body.length; start += chunk) {
      final end = start + chunk + 256 > body.length
          ? body.length
          : start + chunk + 256;
      // percent 编码弱 WAF(just%20a%20moment/request%20blocked)
      // 先多轮解码再扫,不因编码漏检。
      final chunkText = body.substring(start, end);
      final low = _foldPunct(_camelSplit(chunkText.contains('%')
              ? _percentDecodeLoose(chunkText)
              : chunkText)
          .toLowerCase());
      if (phrases.any(low.contains) ||
          RegExp(r'(^|[^a-z])waf([^a-z]|$)').hasMatch(low) ||
          (low.contains('cloudflare') &&
              (low.contains('challenge') || low.contains('blocked') ||
                  low.contains('ray id') || low.contains('cf ray') ||
                  low.contains('denied')))) {
        return true;
      }
      if (end >= body.length) break;
    }
    return false;
  }

  /// 否定封号/风控形态豁免:unbanned/not banned/risk-free
  /// (折叠后 risk free)/no risk 等先剥除再判 banned/risk,
  /// 同串其余停号词(captcha 等)不受影响仍停。输入须为
  /// 小写空格分隔的折叠形态。
  static String _stripNegatedBanRisk(String t) => t.replaceAll(
      RegExp(r'\b(unbanned|not banned|never banned|no longer banned|risk free|no risk|without risk|not at risk)\b'),
      ' ');

  // B8 预算作用域:classify 顶层入口统一重置预算/缓存,
  // 耗尽不跨调用污染后续 benign;结构分类/递归内层不重置
  // (预算仍封顶指数重入)。classifyResponse 自带预算域。
  static int _classifyDepth = 0;
  static bool _budgetScoped = false;
  static ChannelErrorKind classify(int? statusCode, String bodyHint) {
    final top = _classifyDepth == 0 &&
        _structuredDepth == 0 &&
        !_budgetScoped;
    if (top) {
      _structuredBudget = 8192 + 16 * bodyHint.length;
      _resetClassifierCaches();
    }
    _classifyDepth++;
    try {
      return _classifyInner(statusCode, bodyHint);
    } finally {
      _classifyDepth--;
    }
  }

  /// 错误分类:429/验证码/风控 -> 停号冷却;401/403 -> 需重新登录。
  static ChannelErrorKind _classifyInner(int? statusCode, String bodyHint) {
    // percent 多轮解码先行:%63aptcha/%2563aptcha/rate%20limit
    // 与明文同判;已解决编码形态(%63aptcha_solved)解码后走
    // 精确已解决良性,不误停。整串 base64/hex 令牌同判内层。
    final decodedHint = _percentDecodeLoose(bodyHint);
    // B2:percent 嵌套超 16 层仍可解码 fail-closed 协议停,
    // 不因帽外藏 captcha/429 放行(良性深编码同样停,人工核)。
    if (_percentOverDepth(decodedHint.trim())) {
      return ChannelErrorKind.protocolChanged;
    }
    final tokenHint = _decodedTokenHint(decodedHint.trim());
    if (tokenHint != null) {
      return tokenHint.isEmpty
          ? (statusCode == 401 || statusCode == 403
              ? ChannelErrorKind.auth
              : statusCode == 429
                  ? ChannelErrorKind.rateLimited
                  : ChannelErrorKind.unknown)
          : classify(statusCode, tokenHint);
    }
    // 下划线/连字符/camelCase 形态归一:account_disabled/
    // captchaSolvedFailed/needVerifyFailed 与空格形态同判。
    final hint = ' ${_foldPunct(_camelSplit(decodedHint).toLowerCase())} ';
    // 精确已解决整串良性(captcha_solved/quota_done/
    // captcha_not_required),不因含 captcha 子串误停;复合含
    // failed/unsolved 的否定形态走下方否定表停号。
    if (_negatedResolvedHint(hint.trim()) == null &&
        _exactResolvedSubjectHint(hint.trim()) != null) {
      return ChannelErrorKind.unknown;
    }
    // 优先级:封号 > 验证码 > 429 > 风控 > auth。403 带验证码/
    // 风控文案不得抢先判 auth 清认证后重试撞风控。
    // banned/risk 只认词界 token(brisk/risky 子串不算),且否定
    // 形态(unbanned/not banned/risk-free/no risk)豁免不误停。
    final effHint = _stripNegatedBanRisk(hint);
    if (effHint.contains(' banned ') || hint.contains('account disabled') || hint.contains('deactivated') || hint.contains('封禁') || hint.contains('账号已禁用') || hint.contains('账户已停用')) {
      return ChannelErrorKind.banned;
    }
    // 否定之否定按主体定类:quotaSolvedFailed/authNotVerified/
    // needVerifyFailed 不漏;无主 unsolved/failed 整串协议停。
    final negSubject = _negatedResolvedHint(hint);
    if (negSubject != null) return classify(null, negSubject);
    if (const {'unsolved', 'unverified', 'unpassed', 'incomplete',
            'unfinished', 'unmet', 'failed', 'failure',
            'unresolved', 'unconfirmed', 'uncompleted'}
        .contains(hint.trim())) {
      return ChannelErrorKind.protocolChanged;
    }
    if (hint.contains('captcha') || hint.contains('verification failed') || hint.contains('human not verified') || hint.contains('verification not done') || hint.contains('challenge unsolved') || hint.contains('challenge not solved') || hint.contains('verify you are human') || hint.contains('need verify') || hint.contains('needs verify') || hint.contains('verification required') || hint.contains('human verification') || hint.contains('验证码') || hint.contains('人机验证') || hint.contains('滑块验证')) {
      return ChannelErrorKind.captcha;
    }
    if (statusCode == 429 ||
        hint.contains('rate limit') ||
        hint.contains('too many requests') ||
        hint.contains('限流') ||
        hint.contains('请求过于频繁') || hint.contains('操作频繁') || hint.contains('稍后再试')) {
      return ChannelErrorKind.rateLimited;
    }
    // WAF 一分类器:词界判定,子串误杀(wafers/随机串含 waf)不算;
    // 挑战页特征(cf-ray/challenge-platform/attention required)同判风控。
    if (hint.contains('just a moment') || hint.contains('just moment') || hint.contains('attention required') || hint.contains('ray id') ||
        const {'waf','blocked','challenge','firewall','cloudflare','cf ray'}.contains(hint.trim()) ||
        hint.contains('challenge platform') || hint.contains('cf ray') ||
        hint.contains('web application firewall') || hint.contains('request blocked') ||
        hint.contains('blocked by') || hint.contains('security check') ||
        RegExp(r'(^|[^a-z])waf([^a-z]|$)').hasMatch(hint) ||
        _weakWafScan(bodyHint) ||
        (hint.contains('cloudflare') && (hint.contains('challenge') || hint.contains('blocked') || hint.contains('ray id') || hint.contains('cf ray') || hint.contains('denied'))) ||
        effHint.contains(' risk ') || hint.contains('suspended') || hint.contains('风控') || hint.contains('风险控制') || hint.contains('安全验证') || hint.contains('异常访问')) {
      return ChannelErrorKind.riskControl;
    }
    if (hint.trim() == 'quota' || hint.contains('quota not done') || hint.contains('quota failed') || hint.contains('quota incomplete') || hint.contains('quota not met') || hint.contains('quota exceeded') || hint.contains('insufficient quota') || hint.contains('quota exhausted') ||
        hint.contains('额度不足') || hint.contains('用量已达上限') || hint.contains('额度已用尽')) {
      return ChannelErrorKind.quotaExhausted;
    }
    if (hint.contains('unauthorized') || hint.contains('unauthenticated') || hint.contains('permission denied') || hint.contains('session expired') || hint.contains('forbidden') ||
        hint.contains('needs auth') || hint.contains('needs login') || hint.contains('login required') || hint.contains('auth not verified') || hint.contains('login not verified') ||
        hint.contains('login wall') || hint.contains('sign in required') || hint.contains('not authenticated') ||
        hint.contains('authentication required') || hint.contains('access denied') || hint.contains('token expired') ||
        hint.contains('session invalid') || hint.contains('invalid session') || hint.contains('invalid token') ||
        RegExp(r'(^|[^a-z])(denied|expired)([^a-z]|$)').hasMatch(hint) ||
        hint.contains('登录失效') || hint.contains('登录已过期') || hint.contains('未登录') || hint.contains('身份验证失败') || hint.contains('请先登录') || hint.contains('需要登录')) {
      return ChannelErrorKind.auth;
    }
    if (statusCode == 401 || statusCode == 403) return ChannelErrorKind.auth;
    if (statusCode != null && statusCode >= 300 && statusCode < 400) return ChannelErrorKind.auth;
    if (hint.contains('protocol') ||
        hint.contains('unsupported version') ||
        hint.contains('upgrade required') ||
        statusCode == 426) {
      return ChannelErrorKind.protocolChanged;
    }
    if (statusCode != null && statusCode >= 500) return ChannelErrorKind.network;
    return ChannelErrorKind.unknown;
  }

  /// 统一结构停号分类(200 body):只认结构字段 error/code/
  /// error_code/status/type/success,不扫正文/message(防正常回复
  /// 谈验证码误停)。成功码 0/200 白名单;字符串数字码安全解析
  /// 不强转崩;未知结构错误一律 protocolChanged 停号,不落
  /// network/unknown 被 persistStop 放行。
  static int? _numCode(Object? v) {
    // percent/全角数字码(%34%32%39/４２９)与明文数字同判。
    final d = v is num
        ? v.toDouble()
        : (v is String
            ? double.tryParse(
                _foldText(_percentDecodeLoose(v.trim())).trim())
            : null);
    if (d == null || !d.isFinite || d != d.roundToDouble()) return null;
    return d.toInt();
  }
  // 结构分类总工作量预算:预算随 body 字节数线性放大
  // (与 Kotlin 同表 8192+16*字节,字符串按长度扣费),success/ok 双分支嵌套指数重入、深列表递归
  // 都靠预算+深度双帽封顶,耗尽 fail-closed 判协议错误,不挂死
  // 累加器;正常大 body 线性扫描不假停。最外层重置预算。
  static int _structuredBudget = 8192;
  static bool _spendBudget([int cost = 1]) =>
      (_structuredBudget -= cost < 1 ? 1 : cost) >= 0;
  // B2 长度扣费(与 Kotlin spendText 同表):被检字符串按
  // 长度扣预算,深层标量/重编码逐层全串拷贝靠预算封顶,
  // 不靠节点数放行二次方成本。预算基数同步 16*字节。
  static bool _spendText(String t) => _spendBudget(1 + t.length);
  // 重编码/标量提示一次性缓存:同一字符串在 add/未知键/msgOnly
  // 三遍扫描只解析一次,逐项静默成本不随遍数放大;每回仍扣
  // 预算,缓存随顶层分类重置,条目封顶防巨表。
  static final _reencodedCache = <String, String?>{};
  static final _scalarHintCache = <String, String?>{};
  static void _resetClassifierCaches() {
    _reencodedCache.clear();
    _scalarHintCache.clear();
  }

  /// 百分号解码:有效 %XX 解码、畸形 % 原样保留继续
  /// (%63aptcha%zz 不整串放弃);无有效编码回 null。
  /// 解码后严格变短,递归层数有界。
  static String? _percentDecode(String tr) {
    if (!tr.contains('%') || tr.length > 65536) return null;
    // ASCII 快路:单遍 codeUnits+手写 hex,不逐字 utf8.encode/
    // sublist/tryParse(深 percent 标量 16 轮全串扫描)。
    var ascii = true;
    for (final c in tr.codeUnits) {
      if (c >= 128) { ascii = false; break; }
    }
    if (ascii) {
      int hexVal(int c) => c >= 0x30 && c <= 0x39
          ? c - 0x30
          : c >= 0x61 && c <= 0x66
              ? c - 0x57
              : c >= 0x41 && c <= 0x46
                  ? c - 0x37
                  : -1;
      final units = tr.codeUnits;
      final bytes = <int>[];
      var decodedAny = false;
      var i = 0;
      while (i < units.length) {
        if (units[i] == 0x25 && i + 2 < units.length) {
          final hi = hexVal(units[i + 1]);
          final lo = hexVal(units[i + 2]);
          if (hi >= 0 && lo >= 0) {
            bytes.add(hi * 16 + lo);
            decodedAny = true;
            i += 3;
            continue;
          }
        }
        bytes.add(units[i]);
        i++;
      }
      if (!decodedAny) return null;
      return utf8.decode(bytes, allowMalformed: true);
    }
    final bytes = <int>[];
    var decodedAny = false;
    final runes = tr.runes.toList();
    var i = 0;
    while (i < runes.length) {
      if (runes[i] == 0x25 && i + 2 < runes.length) {
        final hex = int.tryParse(
            String.fromCharCodes(runes.sublist(i + 1, i + 3)),
            radix: 16);
        if (hex != null) {
          bytes.add(hex);
          decodedAny = true;
          i += 3;
          continue;
        }
      }
      // 非 ASCII 按 UTF-8 编码入字节流,解码后还原。
      bytes.addAll(utf8.encode(String.fromCharCode(runes[i])));
      i++;
    }
    if (!decodedAny) return null;
    return utf8.decode(bytes, allowMalformed: true);
  }

  static String _kindHint(ChannelErrorKind? k) => switch (k) {
        null => '',
        ChannelErrorKind.captcha => 'captcha',
        ChannelErrorKind.rateLimited => 'rate limit',
        ChannelErrorKind.banned => 'banned',
        ChannelErrorKind.riskControl => 'risk control',
        ChannelErrorKind.quotaExhausted => 'quota exceeded',
        ChannelErrorKind.auth => 'login required',
        _ => 'protocol',
      };

  /// 重编码标量:字符串内嵌 JSON 对象/数组/引号标量按内层
  /// 结构同判(与 Kotlin reencodedHint 同表);单引 JSON 先
  /// 换引重试,畸形 JSON 形({...:...}/[...] 含冒号/引号)
  /// 解析失败 fail-closed 协议停并扫停号词定类,长畸形不
  /// 被 80 字短串帽放行。回 ''=已解析良性,null=非重编码。
  /// base64/base64url/hex 重编码令牌内层提示:解码须严格
  /// UTF-8 可打印且内层是 JSON 形/令牌形/良性词才认——
  /// status:'Y2FwdGNoYQ=='(captcha)/data:base64(JSON) 按内层
  /// 定类,status:'b2s='(ok)/'ZG9uZQ=='(done) 良性不误停;
  /// 普通英文词(done/running/streaming)解码非可打印/非令牌
  /// 一律回 null 走原判,不冒充重编码。回 ''=良性,null=非令牌。
  static String? _decodedTokenHint(String tr) {
    // '%' 不在 hex/base64 字符集内,含之必非令牌,免锚定正则全扫。
    if (tr.length < 4 || tr.length > 65536 || tr.contains('%')) {
      return null;
    }
    String? decoded;
    final isHex = tr.length >= 8 &&
        tr.length.isEven &&
        RegExp(r'^[0-9a-fA-F]+$').hasMatch(tr) &&
        RegExp(r'[a-fA-F]').hasMatch(tr);
    if (isHex) {
      try {
        final bytes = <int>[
          for (var i = 0; i < tr.length; i += 2)
            int.parse(tr.substring(i, i + 2), radix: 16),
        ];
        decoded = utf8.decode(bytes);
      } catch (_) {
        return null;
      }
    } else if ((tr.contains('=') || tr.length >= 8) &&
        tr.length % 4 != 1 &&
        RegExp(r'^[A-Za-z0-9+/=_-]+$').hasMatch(tr)) {
      try {
        var norm = tr.replaceAll('-', '+').replaceAll('_', '/');
        while (norm.length % 4 != 0) {
          norm += '=';
        }
        decoded = utf8.decode(base64Decode(norm));
      } catch (_) {
        return null;
      }
    } else {
      return null;
    }
    final inner = decoded.trim();
    if (inner.isEmpty || inner == tr) return null;
    // 可打印门:控制字符/替换符即普通词误解码,弃。
    if (inner.runes.any((r) =>
        (r < 0x20 && r != 0x09 && r != 0x0A && r != 0x0D) ||
        r == 0xFFFD)) {
      return null;
    }
    final jsonShape = inner.startsWith('{') || inner.startsWith('[');
    if (!jsonShape &&
        !RegExp(r'^[A-Za-z0-9_.\- :/]+$').hasMatch(inner) &&
        !RegExp(r'^[\u4e00-\u9fff]+$').hasMatch(inner)) {
      return null;
    }
    if (jsonShape) {
      final re = _reencodedHint(inner);
      return re; // '' 良性 / 停号 hint / null 畸形走原判
    }
    final scalar = _unknownScalarHint(inner);
    if (scalar != null) return scalar;
    final t = _normBenign(inner);
    if (_benign.contains(t) ||
        (_negatedResolvedHint(t) == null &&
            _exactResolvedSubjectHint(t) != null)) {
      return '';
    }
    final kind = classify(null, inner);
    if (kind != ChannelErrorKind.unknown &&
        kind != ChannelErrorKind.network &&
        kind != ChannelErrorKind.protocolChanged) {
      return _kindHint(kind);
    }
    return null;
  }

  // B4 前缀重编码:标量含 {…}/[…] 段(err={"quota":true}/
  // x{quota:true}/{quota})提取首个平衡括号段判定,不因
  // 前缀放行;段良性/无停号词回 null 走原标量判(正文示例
  // {example} 不误停),段含停号词畸形 fail-closed 定类
  // (quota 与 Kotlin 畸形回退同表)。
  static String? _braceSegmentHint(String tr) {
    final start = tr.indexOf(RegExp(r'[{\[]'));
    if (start < 0) return null;
    final open = tr[start];
    final close = open == '{' ? '}' : ']';
    var depth = 0;
    var inStr = false;
    var esc = false;
    var end = -1;
    for (var i = start; i < tr.length; i++) {
      final c = tr[i];
      if (inStr) {
        if (esc) {
          esc = false;
        } else if (c == r'\') {
          esc = true;
        } else if (c == '"') {
          inStr = false;
        }
        continue;
      }
      if (c == '"') {
        inStr = true;
      } else if (c == open) {
        depth++;
      } else if (c == close) {
        depth--;
        if (depth == 0) {
          end = i;
          break;
        }
      }
    }
    final segment =
        end >= 0 ? tr.substring(start, end + 1) : tr.substring(start);
    final inner = _reencodedHint(segment);
    if (inner != null && inner.isNotEmpty) return inner;
    if (inner != null && inner.isEmpty) return null; // 段良性
    // 段畸形:含停号词才 fail-closed,无词示例不误停。
    final t = _foldPunct(_normBenign(segment));
    const stopWords = {
      'quota', 'captcha', 'auth', 'login', 'risk', 'waf', 'blocked',
      'challenge', 'firewall', 'banned', 'security', 'unauthorized',
      'forbidden', 'expired', 'denied', '429', '401', '403',
    };
    final toks = _stripNegatedBanRisk(t).split(' ').toSet();
    if (toks.intersection(stopWords).isEmpty &&
        !segment.contains('验证码') &&
        !segment.contains('风控') &&
        !segment.contains('限流') &&
        !segment.contains('封禁') &&
        !segment.contains('未登录')) {
      return null;
    }
    if (toks.contains('quota')) return 'quota exceeded';
    final kind = classify(null, segment);
    return kind == ChannelErrorKind.unknown ||
            kind == ChannelErrorKind.network
        ? 'protocol'
        : _kindHint(kind);
  }

  static String? _reencodedHint(Object? v) {
    if (v is! String) return null;
    final tr = v.trim();
    final jsonShape = tr.startsWith('{') || tr.startsWith('[');
    if (!jsonShape && !tr.startsWith('"')) {
      // base64/hex 重编码标量按内层判,不被外层形态放行/误停。
      if (!_spendText(v)) return 'protocol budget';
      if (_reencodedCache.containsKey(v)) return _reencodedCache[v];
      // B4:前缀括号段先判,良性段回 null 继续 token/原判。
      final brace = _braceSegmentHint(tr);
      final token = brace ?? _decodedTokenHint(tr);
      if (_reencodedCache.length < 2048 && v.length <= 262144) {
        _reencodedCache[v] = token;
      }
      return token;
    }
    if (!_spendText(v)) return 'protocol budget';
    if (_reencodedCache.containsKey(v)) return _reencodedCache[v];
    String? result;
    Object? decoded;
    var parsed = false;
    try {
      decoded = jsonDecode(tr);
      parsed = true;
    } catch (_) {
      if (jsonShape && tr.contains("'")) {
        try {
          decoded = jsonDecode(tr.replaceAll("'", '"'));
          parsed = true;
        } catch (_) {}
      }
    }
    if (!parsed) {
      if (tr.startsWith('"')) {
        result = null; // 普通引号文本非重编码,走原标量判
      } else if (tr.contains(':') || tr.contains('"') ||
          tr.contains("'") || tr.contains(',') ||
          // B4:{quota} 无冒号畸形含停号词同样 fail-closed,
          // 与 Kotlin 畸形回退 quota 同表;{example} 无词放行。
          RegExp(r'(^| )(quota|captcha|429|401|403|auth|login|risk|waf|blocked|challenge|firewall|banned|security|unauthorized|forbidden)( |$)')
              .hasMatch(' ${_stripNegatedBanRisk(_foldPunct(_normBenign(tr)))} ') ||
          tr.contains('验证码') || tr.contains('风控') ||
          tr.contains('限流') || tr.contains('封禁')) {
        final scan = tr.length > 8192
            ? '${tr.substring(0, 4096)} ${tr.substring(tr.length - 4096)}'
            : tr;
        final t = _normBenign(scan);
        // 畸形回退与 Kotlin 同表:数字码 token 定类,其余
        // classify 定类,无停号词亦协议停不放行。
        if (_foldPunct(t).split(' ').contains('quota')) {
          result = 'quota exceeded';
        } else if (RegExp(r'(^|[^0-9])429([^0-9]|$)').hasMatch(t)) {
          result = 'rate limit';
        } else {
          final kind = classify(null, scan);
          result = kind == ChannelErrorKind.unknown &&
                  RegExp(r'(^|[^0-9])(401|403)([^0-9]|$)').hasMatch(t)
              ? 'login required'
              : kind == ChannelErrorKind.unknown ||
                      kind == ChannelErrorKind.network
                  ? 'protocol'
                  : _kindHint(kind);
        }
      } else {
        result = null;
      }
    } else if (decoded is Map) {
      result = _kindHint(structuredErrorKind(
          decoded.cast<String, dynamic>(), resetBudget: false));
    } else if (decoded is List) {
      result = _reencodedListHint(decoded, 0);
    } else if (decoded is String) {
      final n = _numCode(decoded.trim());
      result = n != null && !_benignValue(decoded)
          ? _kindHint(_kindFrom(const [], n))
          : (_reencodedHint(decoded) ?? _unknownScalarHint(decoded) ?? '');
    } else if (decoded is bool) {
      result = decoded ? '' : 'protocol';
    } else if (decoded is num) {
      result = _benignValue(decoded)
          ? ''
          : _kindHint(_kindFrom(const [], _numCode(decoded)));
    } else {
      result = '';
    }
    if (_reencodedCache.length < 2048 && v.length <= 262144) {
      _reencodedCache[v] = result;
    }
    return result;
  }

  static String _reencodedListHint(List<dynamic> v, int depth) {
    if (depth > 12 || v.length > 512) return 'protocol breadth';
    var hint = '';
    for (final e in v) {
      if (!_spendBudget()) return 'protocol budget';
      final h = e is Map
          ? _kindHint(structuredErrorKind(e.cast<String, dynamic>(),
              resetBudget: false))
          : e is List
              ? _reencodedListHint(e, depth + 1)
              : (_reencodedHint(e) ?? _unknownScalarHint(e) ?? '');
      if (h.isNotEmpty &&
          (hint.isEmpty ||
              mergeKind(classify(null, h), classify(null, hint)) ==
                  classify(null, h))) {
        hint = h;
      }
    }
    return hint;
  }

  /// 未知键短串标量停号提示(与 Kotlin unknownScalarHint
  /// 同表):重编码/percent 先解码同判不被长度帽放行,
  /// 长正文不扫;精确已解决良性,无主否定协议停。
  static String? _unknownScalarHint(Object? v) {
    if (v is! String) return null;
    if (!_spendText(v)) return 'protocol budget';
    if (_scalarHintCache.containsKey(v)) return _scalarHintCache[v];
    String? result;
    final re = _reencodedHint(v);
    if (re != null) {
      result = re.isEmpty ? null : re;
    } else if (v.contains('%')) {
      // B2 percent 迭代解码(不递归):严格变短至多 16 层,
      // 超帽仍可解码协议停;4000 层标量有界不栈溢/二次方。
      var cur = v.trim();
      var overDepth = false;
      for (var i = 0; i < 16; i++) {
        final d = _percentDecode(cur);
        if (d == null || d.length >= cur.length) break;
        cur = d;
        if (i == 15 && _percentOverDepth(cur)) overDepth = true;
      }
      if (overDepth) {
        result = 'protocol';
      } else if (cur != v.trim()) {
        // 解码后按明文标量判(不再 percent 递归)。
        result = _unknownScalarHintPlain(cur);
      } else if (v.length > 80) {
        result = null;
      } else {
        result = _unknownScalarHintPlain(v);
      }
    } else if (v.length > 80) {
      result = null; // 长正文不扫,CPU 有界
    } else {
      result = _unknownScalarHintPlain(v);
    }
    if (_scalarHintCache.length < 2048 && v.length <= 262144) {
      _scalarHintCache[v] = result;
    }
    return result;
  }

  /// 明文短串标量判定(_unknownScalarHint 的 percent 迭代后
  /// 与无 percent 路径共用,B1 标点折叠 security: check 同判)。
  static String? _unknownScalarHintPlain(String v) {
    if (v.length > 80) return null; // 长正文不扫(解码后同帽)
    String? result;
    {
        final t = _foldPunct(_normBenign(v));
        if (t.isEmpty) {
          result = null;
        } else {
          final negHint = _negatedResolvedHint(t);
          if (negHint != null) {
            result = negHint;
          } else if (_exactResolvedSubjectHint(t) != null) {
            result = null;
          } else if (const {
            'cloudflare', 'cf ray', 'ray id', 'just moment',
            'just a moment', 'attention required', 'challenge platform',
            'request blocked', 'blocked by', 'web application firewall',
            'blocked', 'waf', 'challenge', 'firewall',
          }.contains(t)) {
            result = 'security check';
          } else {
            final kind = classify(null, v);
            if (kind != ChannelErrorKind.unknown &&
                kind != ChannelErrorKind.network &&
                kind != ChannelErrorKind.protocolChanged) {
              result = v.trim();
            } else if (t == 'captcha' ||
                const {'need verify', 'needs verify',
                        'verification required', 'human verification'}
                    .contains(t)) {
              result = 'captcha';
            } else if (t == 'quota') {
              result = 'quota exceeded';
            } else if (const {
              'auth', 'login', 'signin', 'unauthorized',
              'unauthenticated', 'forbidden', 'needs auth',
              'auth required', 'auth failed', 'auth error',
              'authentication failed', 'login required', 'login failed',
              'login wall', 'sign in required',
            }.contains(t)) {
              result = 'login required';
            } else if (const {
              'challenge', 'waf', 'firewall', 'challenge required',
              'security challenge',
            }.contains(t)) {
              result = 'security check';
            } else if (t == 'risk' || t == 'risk control') {
              result = 'risk control';
            }
          }
        }
    }
    return result;
  }

  // success/type 对象内 message 类字段核查:只沿已知结构键
  // (message 类/wrapper/success/ok/error 类)下钻,未知键不连带;
  // message 良性词(ok/success/loading/ack 等)不误杀,status 等
  // 正常字段由 structuredErrorKind 良性表判。深度+预算双帽。
  static bool _innerMessageErr(Object? v, [int depth = 0]) {
    if (depth > 12 || !_spendBudget(2)) return true;
    const msgKeys = {'message','detail','reason','name','msg','errmsg','error_msg','err_msg','error_message','error_description'};
    // success 内 message:false 与 Kotlin successErrBenign 同表良性。
    const errBenign = {'','ok','success','none','null','true','false','0','1','200','201','202','204','loading','ack','acknowledged'};
    const recurseKeys = {'error','errors','data','result','payload','response','body','detail','details','cause','err','exception','error_info','error_detail','fault','failure','problem','success','ok','items','list','value','records','info','meta','extra','nested','inner'};
    if (v is Map) {
      for (final e in v.entries) {
        final k = _canonKey('${e.key}');
        if (msgKeys.contains(k) && e.value != null && e.value is! Map && e.value is! List &&
            !errBenign.contains(_normBenign(e.value)) &&
            !(e.value is num && _benignValue(e.value))) {
          return true;
        }
        if ((msgKeys.contains(k) || recurseKeys.contains(k)) &&
            _innerMessageErr(e.value, depth + 1)) {
          return true;
        }
      }
    } else if (v is List) {
      return v.length > 512 || v.any((e) => _innerMessageErr(e, depth + 1));
    }
    return false;
  }

  // success/ok 语义与 code 相反:0/'0'/false 是失败,不得按良性码放行。
  // '200' 等 2xx 数字串良性;数组全良性(非空)判良性;对象递归
  // 核查内部错误(无内部错误才良性:success:{message:ok,
  // status:running} 良性,success:{message:captcha}/
  // success:{code:429} 按错误停;空对象无成功证据 fail-closed)。
  static bool _successBenign(Object? v, [int depth = 0]) {
    // 重入成本扣费:success/ok 指数嵌套每层全子树重评,
    // 按成本扣预算封顶,不靠节点数放行指数工作量。
    if (depth > 12 || !_spendBudget(4)) return false;
    if (v == null) return true;
    if (v is bool) return v;
    if (v is num) return v == v.roundToDouble() && (v == 1 || (v >= 200 && v < 300));
    if (v is List) return v.isNotEmpty && v.length <= 512 && v.every((e) => _successBenign(e, depth + 1));
    if (v is Map) {
      return v.isNotEmpty &&
          structuredErrorKind(v.cast<String, dynamic>()) == null &&
          !_innerMessageErr(v);
    }
    final n = _numCode(v);
    if (n != null) return n == 1 || (n >= 200 && n < 300);
    // 重编码/percent 成功标量按内层判(success:'{"ok":true}'/
    // success:'%6fk'),内层停号不豁免。
    final reSuccess = _reencodedHint(v);
    if (reSuccess != null) return reSuccess.isEmpty;
    final pctSuccess = v is String ? _percentDecode(v.trim()) : null;
    if (pctSuccess != null) return _successBenign(pctSuccess, depth + 1);
    if ('$v'.length > 80) return false; // 长串不是成功码形
    final t = _normBenign(v);
    // 精确已解决窄复合(success:"captcha_solved")良性;
    // 含 failed/unsolved 的复合不豁免。
    if (_negatedResolvedHint(t) == null &&
        _exactResolvedSubjectHint(t) != null) {
      return true;
    }
    return t.isEmpty || const {'true','1','ok','success','successful','yes'}.contains(t);
  }
  static String _normBenign(Object? v) {
    // 快路:已是小写单空格形态时归一恒等(success/code 等
    // 常见键/标量免 camel+三遍正则)。
    if (v is String && v.isNotEmpty && v.length <= 8192) {
      var prevSpace = true;
      var plain = true;
      for (final c in v.codeUnits) {
        if (c == 0x20) {
          if (prevSpace) { plain = false; break; }
          prevSpace = true;
        } else if ((c >= 0x61 && c <= 0x7A) ||
            (c >= 0x30 && c <= 0x39)) {
          prevSpace = false;
        } else {
          plain = false;
          break;
        }
      }
      if (plain && !prevSpace) return v;
    }
    // 巨串归一头尾帽:键名/标量归一拷贝有界,头尾停号词不漏。
    var raw = '$v';
    if (raw.length > 8192) {
      raw = '${raw.substring(0, 4096)} ${raw.substring(raw.length - 4096)}';
    }
    return _camelSplit(raw)
        .trim()
        .toLowerCase()
        .replaceAll(RegExp(r'[_\-]+'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ');
  }
  /// 结构键规范化(与 Kotlin canonKey 同表):percent 多轮解码+
  /// 混淆折叠+camel 拆词+分隔符归一——STATUS/Code/error-code/
  /// err.code/ｃｏｄｅ/%63ode/co[ZW]de 与 code 同判,不因键形
  /// 绕过结构字段分发。中文键保留(验证码等短语键)。
  static String _canonKey(String key) {
    // 快路:已是 snake_case 小写形态时规范化恒等(常见结构键
    // 免 percent/camel/四遍正则,指数嵌套节点逐键调用)。
    if (key.isNotEmpty) {
      var prevUnderscore = true;
      var plain = true;
      for (final c in key.codeUnits) {
        if (c == 0x5F) {
          if (prevUnderscore) { plain = false; break; }
          prevUnderscore = true;
        } else if ((c >= 0x61 && c <= 0x7A) ||
            (c >= 0x30 && c <= 0x39)) {
          prevUnderscore = false;
        } else {
          plain = false;
          break;
        }
      }
      if (plain && !prevUnderscore) return key;
    }
    final folded = _camelSplit(_percentDecodeLoose(key)).toLowerCase();
    return folded
        .replaceAll(RegExp(r'[\s\-./\\:;|]+'), '_')
        .replaceAll(RegExp(r'_+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '');
  }

  /// 键规范化视图:无变化原样返回;碰撞键(code:429+CODE:200)
  /// 合并为列表双判,良性值不得覆盖停号值(反之亦然)。
  static Map<String, dynamic> _canonMap(Map<dynamic, dynamic> v) {
    final canonKeys = <String>[];
    var changed = false;
    for (final k in v.keys) {
      final ck = _canonKey('$k');
      canonKeys.add(ck);
      if (ck != '$k') changed = true;
    }
    if (!changed) return v.cast<String, dynamic>();
    final out = <String, dynamic>{};
    var idx = 0;
    for (final e in v.entries) {
      final k = canonKeys[idx++];
      if (!out.containsKey(k)) {
        out[k] = e.value;
      } else {
        final old = out[k];
        out[k] = old is List ? [...old, e.value] : [old, e.value];
      }
    }
    return out;
  }

  static const _benign = {'ok','success','successful','succeeded','active','assigned','pending','running','processing','generating','thinking','streaming','in progress','queued','waiting','waiting for approval','unbanned','not banned','risk free','no risk','created','initialized','not started','completed','complete','done','finished','finish','ended','stopped','ready','idle','none','null','true','1','0','200','201','202','204','open','closed','resolved','approved','dismissed','cancelled','canceled','terminated','aborted','authenticated','enabled','available','provisioning','starting','waking','creating','accepted','sent','delivered','read','archived','loading','loaded','ack','acknowledged','heartbeat','connected','connecting','reconnecting','syncing','fetching','typing','received','seen','unread','draft','online','normal','default','alive','ping','pong','subscribed','trial'};
  static bool _benignValue(Object? v, [int depth = 0]) {
    if (depth > 12 || !_spendBudget()) return false;
    if (v == null) return true;
    // bool 与原生同判:false 非良性(error:false 触发 siblingErr
    // 扫 message,不掩盖同级验证码);type:false 由 type 分支单放。
    if (v is bool) return v;
    if (v is List) return v.length <= 512 && v.every((e) => _benignValue(e, depth + 1));
    if (v is Map) return v.isEmpty;
    // 数值码须整数才良性:200.5/0.5/1.5 等小数不得借 2xx 区间
    // 或 0/1 邻域冒充良性码(code/status/error/success 全同判)。
    if (v is num) {
      return v.isFinite &&
          v == v.roundToDouble() &&
          (v == 0 || v == 1 || v == 10000 || (v >= 200 && v < 300));
    }
    if ('$v'.length > 80) return false; // 长串不是良性码形,CPU 有界
    final pctBenign = v is String ? _percentDecode(v.trim()) : null;
    if (pctBenign != null) return _benignValue(pctBenign, depth + 1);
    final t = _normBenign(v);
    final n = _numCode(t);
    if (n != null) return n == 0 || n == 1 || n == 10000 || (n >= 200 && n < 300);
    // 精确已解决窄复合(status/type:"captcha_solved")良性不误停。
    if (_negatedResolvedHint(t) == null &&
        _exactResolvedSubjectHint(t) != null) {
      return true;
    }
    return t.isEmpty || _benign.contains(t);
  }

  /// 唯一响应分类器:body 结构优先(递归任意层 result/payload/
  /// response/data/body 与列表),body 无结构错误才用 HTTP 状态兜底;
  /// body 具体类与状态类合并只升不降(403+验证码不降 auth)。
  static ChannelErrorKind classifyResponse(int? statusCode, String body) {
    _budgetScoped = true;
    try {
      return _classifyResponseInner(statusCode, body);
    } finally {
      _budgetScoped = false;
    }
  }

  static ChannelErrorKind _classifyResponseInner(
      int? statusCode, String body) {
    // body 上限与 Kotlin 同表(4M):超限不解析不归一,
    // fail-closed 协议停并与状态类合并只升不降。
    if (body.length > 4 * 1024 * 1024) {
      return mergeKind(
          ChannelErrorKind.protocolChanged, classify(statusCode, ''));
    }
    // 全 body 一份预算:标量/嵌套列表/对象元素共享,列表重编码
    // (嵌套列表裹对象)与先标量后对象重置预算都不绕。
    _structuredBudget = 8192 + 16 * body.length;
    _resetClassifierCaches();
    ChannelErrorKind? bodyKind;
    void mergeBody(ChannelErrorKind? k) {
      if (k == null) return;
      final bk = bodyKind;
      bodyKind = bk == null ? k : mergeKind(bk, k);
    }
    void noteScalar(Object? v) {
      // 预算耗尽标量判 protocol,不静默放行扫描外元素。
      if (!_spendBudget()) {
        mergeBody(ChannelErrorKind.protocolChanged);
        return;
      }
      // wrapper 标量:"captcha_required"/429/'429.0' 与对象形态同判;
      // 重编码/percent 标量按内层判,不被长度帽放行。
      ChannelErrorKind? k;
      final reScalar = _reencodedHint(v);
      if (reScalar != null) {
        if (reScalar.isNotEmpty) k = _kindFrom([reScalar], null);
      } else if (v is String && v.contains('%')) {
        final h = _unknownScalarHint(v);
        if (h != null) {
          k = _kindFrom([h], null);
        } else if (!_benignValue(v)) {
          k = _kindFrom([v], _numCode(v));
        }
      } else if (v is String && !_benignValue(v)) {
        k = _kindFrom([v], _numCode(v));
      }
      if (v is num && !_benignValue(v)) k = _kindFrom(const [], _numCode(v));
      if (v is bool && !v) k = ChannelErrorKind.protocolChanged;
      mergeBody(k);
    }
    void noteList(List<dynamic> v, int depth) {
      // 嵌套列表递归同判:广度/深度超帽协议停,深层不静默。
      if (depth > 12 || v.length > 512) {
        mergeBody(ChannelErrorKind.protocolChanged);
      }
      for (final e in v.take(512)) {
        if (_structuredBudget < 0) {
          mergeBody(ChannelErrorKind.protocolChanged);
          break;
        }
        if (e is Map) {
          mergeBody(structuredErrorKind(e.cast<String, dynamic>(),
              resetBudget: false));
        } else if (e is List) {
          noteList(e, depth + 1);
        } else {
          noteScalar(e);
        }
      }
    }
    var decodedJson = false;
    try {
      final v = jsonDecode(body);
      decodedJson = true;
      if (v is Map) {
        bodyKind = structuredErrorKind(v.cast<String, dynamic>(),
            resetBudget: false);
      }
      if (v is List) noteList(v, 0);
      if (v is! Map && v is! List) noteScalar(v);
    } catch (_) {
      // B2:已解析 JSON 的分类异常(深层标量栈溢出等)不得
      // 吞成 unknown 放行;JSON 形畸形同样协议停。纯文本
      // 非 JSON 仍走下方 WAF/状态判定,不误停正文。
      final tr = body.trim();
      if (decodedJson || tr.startsWith('{') || tr.startsWith('[')) {
        mergeBody(ChannelErrorKind.protocolChanged);
      }
    }
    // body 不被预检掩盖:>=300 一律扫 body(结构类与 WAF/验证码文案
    // 合并只升不降);2xx 非 JSON 的强 WAF 挑战页同样停号,正常
    // JSON 回复正文不扫防误停。
    // 弱 WAF 与 Kotlin structuredStop 同表:2xx 非 JSON 的 waf 词界/
    // request blocked/blocked by/security check/cloudflare+挑战
    // 同样停风控,不落 unknown 当成功(DOM/hark 墙面)。全文分块
    // 重叠扫描:中长弱 WAF 嵌中段/>32K 跨头尾界形不放行。
    // 裸墙令牌归一:全角/零宽/percent 形态(ｗａｆ/%77af)同判。
    final lowTrim =
        _foldText(_percentDecodeLoose(body.trim())).trim().toLowerCase();
    final strongWaf = !decodedJson &&
        (const {'captcha','waf','blocked','challenge','firewall','cloudflare','quota'}
                .contains(lowTrim) ||
            _weakWafScan(body));
    final scanBody = (statusCode != null && statusCode >= 300) || strongWaf;
    final statusKind = classify(statusCode, scanBody ? body : '');
    final bk = bodyKind;
    return bk == null ? statusKind : mergeKind(bk, statusKind);
  }

  // 结构递归总深度帽:success/type 对象递归经 structuredErrorKind
  // 重入时 addField depth 会重置,靠此计数封顶防栈溢(fail-closed)。
  static int _structuredDepth = 0;

  static ChannelErrorKind? structuredErrorKind(Map<String, dynamic> body, {bool errorContext = false, int? sourceBytes, bool resetBudget = true}) {
    if (_structuredDepth > 16) return ChannelErrorKind.protocolChanged;
    if (_structuredDepth == 0 && resetBudget) {
      _resetClassifierCaches();
      // 无源字节数时迭代估算(封顶),不 jsonEncode 指数嵌套结构;
      // 栈拷贝封顶:巨列表/巨对象只推入估算所需头部,不整表
      // addAll 拷贝放大内存,估算不足只让预算更早 fail-closed。
      var bytes = sourceBytes ?? 0;
      if (sourceBytes == null) {
        final stack = <Object?>[body];
        while (stack.isNotEmpty && bytes < 131072) {
          final v = stack.removeLast();
          if (v is Map) {
            bytes += 2;
            for (final e in v.entries) {
              bytes += '${e.key}'.length + 4;
              if (stack.length < 8192) stack.add(e.value);
              if (bytes >= 131072) break;
            }
          } else if (v is List) {
            bytes += 2 + v.length * 2;
            if (stack.length < 8192) {
              stack.addAll(v.take(8192 - stack.length));
            }
          } else if (v is String) {
            bytes += v.length + 2;
          } else {
            bytes += 8;
          }
        }
      }
      _structuredBudget = 8192 + 16 * bytes;
    }
    // 重入成本扣费:success/type 对象递归每层全子树重评,
    // 入口按成本扣预算,指数嵌套在预算内 fail-closed 停。
    if (!_spendBudget(8)) return ChannelErrorKind.protocolChanged;
    _structuredDepth++;
    try {
      return _structuredErrorKindInner(body, errorContext: errorContext);
    } finally {
      _structuredDepth--;
    }
  }

  static ChannelErrorKind? _structuredErrorKindInner(Map<String, dynamic> body, {bool errorContext = false}) {
    final hints = <String>[];
    final codes = <int>[];
    var hasError = false;
    // errBenign 与 Kotlin 一致含 loading/ack/acknowledged。
    const errBenign = {'','ok','success','none','null','true','0','1','200','201','202','204','loading','ack','acknowledged'};
    const typeKeys = ['type','error_type','error_kind'];
    const errorishKeys = {'error','errors','cause','err','exception','error_info','error_detail','fault','failure','problem'};
    // 非整数数值/数字串(type:200.5/429.5)不是良性 type:数值区间
    // 良性判定(_benignValue 的 2xx 区间)不得把小数 type 放行,
    // 与原生 typeField 同判 protocolChanged,不冒充具体码定类。
    bool nonIntegerNumeric(Object? x) {
      final d = x is num ? x.toDouble() : (x is String ? double.tryParse(x.trim()) : null);
      return d != null && (!d.isFinite || d != d.roundToDouble());
    }
    bool typeErr(Object? x, [int d = 0]) {
      if (d > 12 || !_spendBudget()) return true;
      if (x == null || x == false) return false; // type:false 良性
      if (x == true) return true; // type:true 与原生同判错误
      final n = _numCode(x);
      if (n != null) return !(n == 0 || n == 1 || n == 10000 || (n >= 200 && n < 300));
      if (x is num) return true;
      if (x is String && double.tryParse(x.trim()) != null) return true;
      if (x is List) return x.length > 512 || x.any((e) => typeErr(e, d + 1));
      if (x is Map) {
        return x.isNotEmpty &&
            (structuredErrorKind(x.cast<String, dynamic>()) != null ||
                _innerMessageErr(x));
      }
      // 重编码/percent type 按内层判(type:'{"captcha":true}'/
      // type:'%63aptcha'),不被外层形态放行。
      final reType = _reencodedHint(x);
      if (reType != null) return reType.isNotEmpty;
      final pctType = x is String ? _percentDecode(x.trim()) : null;
      if (pctType != null) return typeErr(pctType, d + 1);
      // camelCase type 同拆:captchaSolvedFailed 停、精确已解决
      // type(captcha_solved/quota_done)良性、无主 unsolved 停。
      final t = _normBenign(x).replaceAll(RegExp(r'[^a-z]+'), ' ');
      if (_negatedResolvedHint(t.trim()) != null) return true;
      if (_exactResolvedSubjectHint(t.trim()) != null) return false;
      final toks = _stripNegatedBanRisk(t).split(' ').toSet();
      return toks.intersection(_typeErrTokens).isNotEmpty ||
          t.contains('rate limit') || t.contains('risk control') || t.contains('needs auth') || t.contains('login required') || t.contains('login wall') || t.contains('security check') || t.contains('invalid token') || t.contains('token expired') || t.contains('session expired');
    }
    bool siblingErrOf(Map v, bool errCtx,
        [bool Function(String)? successBenignOf]) {
      // 调用方传键规范化视图:STATUS/SUCCESS/error-code 等变体
      // 键的同级错误证据同样触发 message 扫描,不因键形抑制。
      // successBenignOf 懒缓存与下方 success 循环共用一次
      // 子树判定,指数嵌套不重复全子树重评,也不抢字段预算。
      successBenignOf ??= (k) => _successBenign(v[k]);
      return errCtx ||
          errorishKeys.any((k) => v.containsKey(k) && !_benignValue(v[k])) ||
          (v.containsKey('success') && !successBenignOf('success')) ||
          (v.containsKey('ok') && !successBenignOf('ok')) ||
          ['code','error_code','err_code','errno','status_code','result_code','biz_code','sub_code','return_code','resp_code','response_code']
              .any((k) => v.containsKey(k) && !_benignValue(v[k])) ||
          typeKeys.any((k) => v.containsKey(k) && typeErr(v[k]));
    }
    // 未知键递归停号:未知键下嵌套结构字段(success:false/code:429
    // 等)全递归核查,未知键标量值含风控/captcha/auth 强词(短串
    // 码形)按该类停号,未知键名本身是停号短语(captcha_required/
    // needs_auth/risk_control)且值非假亦停。正文类键(text/content
    // 等)豁免标量扫描,正常回复谈验证码不误停;未知数值/布尔
    // (usage 计数等)不冒充错误码。
    const contentKeys = {'text','content','answer','reply','output','delta','completion','summary','title','choices','message_text','response_text'};
    String? unknownScalarHint(Object? v) => _unknownScalarHint(v);
    String? unknownKeyHint(String key, Object? v,
        {bool suppressWeakRay = false}) {
      final k = _normBenign(key);
      // 假值 percent/全角形态(%66alse/ｆａｌｓｅ)同判假。
      final falsy = v == null || v == false || v == 0 ||
          (v is String && v.length <= 512 && const {'','false','0','0.0','no','none','null','off'}.contains(_normBenign(_percentDecodeLoose(v)))) ||
          (v is List && v.isEmpty) || (v is Map && v.isEmpty);
      // WAF 字段本身即证据:cf_ray/ray_id/challenge_platform
      // 值 null/false 亦停(与 Kotlin 同表),不因假值放行。
      // 过停收窄:同对象/祖先有精确已解决真值证据时,假值 ray
      // 窄复合不误停;ray 有真值仍停,无 resolved 证据仍停。
      if (const {'cf ray','ray id','challenge platform'}.contains(k)) {
        return falsy && suppressWeakRay ? null : 'security check';
      }
      // 否定之否定真值停号(captcha_not_solved/quota_not_done);
      // 假值即已解决,不停。精确已解决键真值良性、假值停号
      // (captcha_solved:false);裸 done/success 假值正常。
      final negHint = _negatedResolvedHint(k);
      if (negHint != null) return falsy ? null : negHint;
      final exactSubject = _exactResolvedSubjectHint(k);
      if (exactSubject != null) {
        // 已解决键值本身是否定词(captcha_solved:"failed"/"not")
        // 同假值停号,不因字符串真值放行。
        final valueNorm =
            v is String ? _normBenign(_percentDecodeLoose(v)) : '';
        final valueNegated = v is String &&
            (const {'not','never','failed','failure','failing','unsolved',
                    'unverified','unpassed','incomplete','unfinished','unmet','unresolved','unconfirmed','uncompleted'}
                .contains(valueNorm) ||
                _negatedResolvedHint(valueNorm) != null ||
                valueNorm.split(' ').any(const {
                  'not','never','failed','unsolved','unverified',
                  'incomplete','unfinished','unmet','unresolved','unconfirmed','uncompleted',
                }.contains));
        return (falsy || valueNegated) && exactSubject.isNotEmpty
            ? exactSubject
            : null;
      }
      // 值明确为假/空:停号标志未触发(captcha_required:false/off/0)。
      if (falsy) return null;
      // 裸键与 Kotlin 同表:captcha/need_verify 真值即停;waf/quota
      // 只认裸键整名(quota_remaining/wafers 等正常键不误停)。
      if (k == 'waf') return 'security check';
      if (k == 'quota') return 'quota exceeded';
      // 否定键(not_banned/risk_free)不误停;同键其余停号词仍停。
      final effK = _stripNegatedBanRisk(k);
      for (final phrase in const [
        'captcha','need verify','needs verify','verification required',
        'challenge required','waf blocked','request blocked','account banned',
        'human verification','verify human','security check',
        'just a moment','just moment','attention required',
        'web application firewall','cloudflare challenge','blocked by',
        'needs auth','auth required','login required','risk control',
        'rate limit','account disabled','quota exceeded','quota exhausted',
        'session expired','token expired','unauthorized','unauthenticated',
        'banned','风控','验证码','人机验证','滑块验证','安全验证','未登录',
        '登录失效','限流','封禁',
      ]) {
        if (effK.contains(phrase)) return phrase;
      }
      return null;
    }
    late void Function(Object?, {bool errorContext, bool statusField, int depth, bool suppressWeakRay}) addField;
    void addUnknown(String key, Object? v, bool errCtx, int depth,
        {bool suppressWeakRay = false}) {
      if (depth > 12 || !_spendBudget()) { hasError = true; hints.add('protocol depth'); return; }
      final keyHint = unknownKeyHint(key, v, suppressWeakRay: suppressWeakRay);
      if (keyHint != null) { hasError = true; hints.add(keyHint); }
      if (contentKeys.contains(key)) return;
      if (v is Map) {
        addField(v, errorContext: errCtx, depth: depth + 1, suppressWeakRay: suppressWeakRay);
      } else if (v is List) {
        if (v.length > 512) { hasError = true; hints.add('protocol breadth'); }
        for (final e in v.take(512)) {
          if (e is Map || e is List) {
            addUnknown(key, e, errCtx, depth + 1, suppressWeakRay: suppressWeakRay);
          } else {
            final h = unknownScalarHint(e);
            if (h != null) { hasError = true; hints.add(h); }
          }
        }
      } else {
        final h = unknownScalarHint(v);
        if (h != null) { hasError = true; hints.add(h); }
      }
    }
    addField = (Object? v, {bool errorContext = false, bool statusField = false, int depth = 0, bool suppressWeakRay = false}) {
      if (depth > 12 || !_spendBudget()) { hasError = true; hints.add('protocol depth'); return; }
      if (v == null) return;
      if (v is Map) {
        // 键规范化:变体键(STATUS/error-code/全角/percent)与
        // snake 同分发,碰撞合并双判不覆盖。
        final m = _canonMap(v);
        // success/ok 子树懒判一次:sibling 证据与下方 success
        // 循环共用,指数嵌套不双倍全子树重评(预算仍扣费);
        // sibling 短路时不在字段循环前抢预算。
        final successCache = <String, bool>{};
        bool successBenignOf(String k) => successCache.putIfAbsent(
            k, () => _successBenign(m[k]));
        // 同级错误证据(success:false/非良性 code/error 键/type 错误词)
        // 使 message/detail 进入错误上下文,不被提示门抑制;无证据的
        // 正常回复 message 仍不扫。error:true 本身不触发同级扫描
        // (_benignValue(true)=true),靠下方 msgOnly 第二遍补收。
        final siblingErr = siblingErrOf(m, errorContext, successBenignOf);
        // 已解决真值证据(captcha_solved:true 等)收窄假值 ray 过停。
        final ownResolved = m.entries.any((e) {
          final ek = _normBenign(e.key);
          final ev = e.value;
          // 长串不作已解决证据(不抑制 ray 停号,fail-closed),
          // 也不逐项 percent 全扫。
          final evFalsy = ev == null || ev == false || ev == 0 ||
              (ev is String &&
                  (ev.length > 512 ||
                      const {'', 'false', '0', 'no', 'none', 'null', 'off'}
                          .contains(
                              _normBenign(_percentDecodeLoose(ev)))));
          return !evFalsy &&
              _negatedResolvedHint(ek) == null &&
              (_exactResolvedSubjectHint(ek)?.isNotEmpty ?? false);
        });
        final effSuppressRay = suppressWeakRay || ownResolved;
        // type/kind/category 专用入口(与原生 typeField 同表):数组
        // 逐项仍按 type 判(type:[200.5] 不被区间良性放行),对象按
        // 错误上下文递归,非整数数值只判协议不冒充具体码。
        void addTypeField(Object? tv, int d) {
          if (d > 12 || !_spendBudget()) { hasError = true; hints.add('protocol depth'); return; }
          if (tv == null || tv == false) return;
          if (tv is List) {
            if (tv.length > 512) { hasError = true; hints.add('protocol breadth'); }
            for (final e in tv.take(512)) { addTypeField(e, d + 1); }
            return;
          }
          if (tv is Map) { addField(tv, errorContext: true, depth: d + 1); return; }
          if (!typeErr(tv)) return;
          if (nonIntegerNumeric(tv)) {
            hasError = true;
            hints.add('protocol numeric');
            return;
          }
          addField(tv, errorContext: true, depth: d + 1);
        }
        // 任意嵌套层都查结构字段;message/detail 仅错误上下文。
        for (final k in ['code','error_code','err_code','ret_code','retcode','errno','status_code','http_status','http_code','result_code','biz_code','sub_code','return_code','resp_code','response_code',...typeKeys,'kind','category','status','state','name','reason','message','detail','errmsg','error_msg','err_msg','error_message','error_description','msg']) {
          if (!m.containsKey(k)) continue;
          if ((k == 'message' || k == 'detail' || k == 'reason' || k == 'name' || k == 'msg') && !siblingErr) continue;
          if (typeKeys.contains(k)) {
            addTypeField(m[k], depth + 1);
            continue;
          }
          if (k == 'kind' || k == 'category') {
            if (!typeErr(m[k]) && (_benignValue(m[k]) || _numCode(m[k]) == null)) {
              continue;
            }
            addTypeField(m[k], depth + 1);
            continue;
          }
          addField(m[k], errorContext: true, statusField: !errorContext && {'status','state','code','status_code'}.contains(k), depth: depth + 1);
        }
        for (final k in ['success','ok']) {
          if (m.containsKey(k) && !successBenignOf(k)) {
            hasError = true;
            hints.add('success false');
            // success 对象/数组内层结构 kind 传播,不降 protocolChanged
            // (success:{code:429} 判 rateLimited)。
            void noteSuccessKind(Object? sv, [int d = 0]) {
              if (d > 12 || !_spendBudget()) return;
              if (sv is Map) {
                final sk = structuredErrorKind(sv.cast<String, dynamic>(), errorContext: true);
                if (sk != null) {
                  hints.add(switch (sk) {
                    ChannelErrorKind.captcha => 'captcha',
                    ChannelErrorKind.rateLimited => 'rate limit',
                    ChannelErrorKind.banned => 'banned',
                    ChannelErrorKind.riskControl => 'risk control',
                    ChannelErrorKind.quotaExhausted => 'quota exceeded',
                    ChannelErrorKind.auth => 'unauthorized',
                    _ => 'protocol',
                  });
                }
              } else if (sv is List) {
                if (sv.length > 512) hints.add('protocol breadth');
                for (final e in sv.take(512)) { noteSuccessKind(e, d + 1); }
              } else if (!_successBenign(sv)) {
                // success 标量失败带原文定类(与原生 successCheck
                // 同表):success:"captcha" 判验证码、success:429
                // 判限流,不降 protocolChanged;非整数数值只判协议。
                if (nonIntegerNumeric(sv)) {
                  hints.add('protocol numeric');
                } else {
                  hints.add(_normBenign(sv));
                  final n = _numCode(sv);
                  if (n != null) codes.add(n);
                }
              }
            }
            noteSuccessKind(m[k]);
          }
        }
        // wrapper 递归传播 siblingErr:同级错误证据进 wrapper 内
        // message 收集({data:{message:"captcha"},code:403} 判
        // captcha 不降 auth);无同级证据的正常回复 message 不扫。
        for (final k in ['error','errors','data','result','payload','response','body','detail','details','cause','err','exception','error_info','error_detail','fault','failure','problem','credits','free_quota','items','list','value','records','info','meta','extra','nested','inner']) {
          if (m.containsKey(k)) {
            addField(m[k], errorContext: errorContext || siblingErr || errorishKeys.contains(k), depth: depth + 1, suppressWeakRay: effSuppressRay);
          }
        }
        // 未知键全递归:已知字段/wrapper/success 之外的键一律下钻,
        // 嵌套 success 标量 false/0、未知键 captcha/auth 值不漏。
        const knownKeys = {
          'code','error_code','err_code','ret_code','retcode','errno',
          'status_code','http_status','http_code','result_code',
          'biz_code','sub_code','return_code','resp_code',
          'response_code','type','error_type','error_kind',
          'kind','category','status','state','name','reason',
          'message','detail','errmsg','error_msg','err_msg',
          'error_message','error_description','msg',
          'success','ok','error','errors','data','result','payload','response',
          'body','details','cause','err','exception','error_info',
          'error_detail','fault','failure','problem','credits',
          'free_quota','items','list','value','records','info',
          'meta','extra','nested','inner',
        };
        for (final e in m.entries) {
          final k = '${e.key}';
          if (knownKeys.contains(k)) continue;
          addUnknown(k, e.value, errorContext || siblingErr, depth + 1, suppressWeakRay: effSuppressRay);
        }
        return;
      }
      if (v is List) {
        // 大列表逐项扣预算;预算耗尽即停扫并已标协议错误
        // (fail-closed),不继续迭代放大 hints/耗时。巨列表
        // (>64K)协议停且只扫头尾各 512,迭代总量有界。
        if (v.length > 65536) {
          hasError = true;
          hints.add('protocol breadth');
          for (final e in [...v.take(512), ...v.skip(v.length - 512)]) {
            addField(e, errorContext: errorContext, depth: depth + 1);
            if (_structuredBudget < 0) break;
          }
          return;
        }
        for (final e in v) {
          addField(e, errorContext: errorContext, depth: depth + 1);
          if (_structuredBudget < 0) break;
        }
        return;
      }
      if (v is bool) { if (errorContext && v) hasError = true; return; }
      // 重编码/percent 标量按内层判(code:'{"captcha":true}'/
      // status:'%63aptcha'),长重编码不被 80 字帽放行。
      final reField = _reencodedHint(v);
      if (reField != null) {
        if (reField.isNotEmpty) {
          hasError = true;
          hints.add(reField);
        }
        return;
      }
      if (v is String && v.contains('%')) {
        final h = _unknownScalarHint(v);
        if (h != null) {
          hasError = true;
          hints.add(h);
          return;
        }
      }
      // 精确已解决标量(code/status:"captcha_solved")良性;
      // 否定复合按主体 hint 定类,无主 unsolved 协议停。
      if (v is String && v.length <= 80) {
        final t = _normBenign(v);
        final neg = _negatedResolvedHint(t);
        if (neg != null) {
          hasError = true;
          hints.add(neg);
          return;
        }
        if (_exactResolvedSubjectHint(t) != null) return;
        if (const {'unsolved','unverified','unpassed','incomplete',
                'unfinished','unmet','failed','failure','unresolved','unconfirmed','uncompleted'}
            .contains(t)) {
          hasError = true;
          hints.add('protocol $t');
          return;
        }
      }
      if (statusField ? _benignValue(v) : (errorContext ? errBenign.contains(_normBenign(v)) || (v is num && _benignValue(v)) : _benignValue(v))) return;
      final text = '$v'.trim();
      hasError = true;
      // hint 截断:长 message 不进 classify 全量扫描(CPU 有界)。
      hints.add(text.length > 512 ? text.substring(0, 512) : text);
      final n = _numCode(v);
      if (n != null) codes.add(n);
    };
    addField(body, errorContext: errorContext);
    if (hasError) {
      // msgOnly 第二遍(与原生同表):已有结构错误才补收 message 类
      // 字段定类。error:true/kind 错误等同级证据不触发第一遍
      // message 扫描时,{error:true,message:"安全验证"} 在此判
      // riskControl,不降 protocolChanged;无结构错误的正常回复
      // message 永不扫。只沿 wrapper 键下钻,预算/深度双帽。
      const msgKeys = ['message','detail','reason','name','msg'];
      const wrapperKeys = ['error','errors','data','result','payload','response','body','detail','details','cause','credits','free_quota','err','exception','error_info','error_detail','fault','failure','problem','meta','items','list','value','records','info','extra','nested','inner'];
      void collectMessages(Object? v, bool errCtx, int depth) {
        if (depth > 12 || !_spendBudget()) return;
        if (v is Map) {
          // 键规范化视图:MESSAGE/Data 等变体键同样补收定类。
          final m = _canonMap(v);
          final siblingErr = siblingErrOf(m, errCtx);
          for (final k in msgKeys) {
            if (m.containsKey(k)) collectMessages(m[k], true, depth + 1);
          }
          for (final k in wrapperKeys) {
            if (m.containsKey(k)) {
              collectMessages(m[k], siblingErr || errorishKeys.contains(k), depth + 1);
            }
          }
          return;
        }
        if (v is List) {
          for (final e in v.take(512)) { collectMessages(e, errCtx, depth + 1); }
          return;
        }
        if (!errCtx || v == null || v is bool) return;
        if (errBenign.contains(_normBenign(v)) || (v is num && _benignValue(v))) return;
        final mt = '$v'.trim();
        hints.add(nonIntegerNumeric(v)
            ? 'protocol numeric'
            : (mt.length > 512
                ? '${mt.substring(0, 256)} ${mt.substring(mt.length - 256)}'
                : mt));
        final n = _numCode(v);
        if (n != null) codes.add(n);
      }
      collectMessages(body, errorContext, 0);
    }
    if (!hasError) return null;
    var kind = _kindFrom(hints, null);
    for (final c in codes) { kind = mergeKind(kind, _kindFrom(const [], c)); }
    if (codes.contains(710012001) || codes.contains(710012002)) kind = mergeKind(kind, ChannelErrorKind.auth);
    return kind;
  }
  static ChannelErrorKind _kindFrom(List<String> hints, int? status) {
    final kind = classify(status, hints.join(' '));
    if (kind != ChannelErrorKind.unknown && kind != ChannelErrorKind.network) return kind;
    if (status == 401 || status == 403) return ChannelErrorKind.auth;
    if (status == 429) return ChannelErrorKind.rateLimited;
    return ChannelErrorKind.protocolChanged;
  }

  /// 错误类优先级合并:封号>验证码>限流>风控>额度>auth>协议>
  /// unknown>network。先到通用错误不得掩盖后到具体停号类,
  /// 合并只升不降。
  static ChannelErrorKind mergeKind(ChannelErrorKind a, ChannelErrorKind b) {
    const rank = {
      ChannelErrorKind.banned: 8,
      ChannelErrorKind.captcha: 7,
      ChannelErrorKind.rateLimited: 6,
      ChannelErrorKind.riskControl: 5,
      ChannelErrorKind.quotaExhausted: 4,
      ChannelErrorKind.auth: 3,
      ChannelErrorKind.protocolChanged: 2,
      ChannelErrorKind.unknown: 1,
      ChannelErrorKind.network: 0,
    };
    return (rank[a] ?? 0) >= (rank[b] ?? 0) ? a : b;
  }

  /// 错误落到账号:封号禁用+NeedsAuth,风控冷却,auth 清认证+NeedsAuth。
  static AccountRecord applyError(AccountRecord a, ChannelErrorKind kind, int nowMs) => switch (kind) {
    ChannelErrorKind.banned => AntiBanPolicy.applyBanned(a, nowMs),
    ChannelErrorKind.rateLimited ||
    ChannelErrorKind.captcha ||
    ChannelErrorKind.quotaExhausted ||
    ChannelErrorKind.riskControl => AntiBanPolicy.applyRiskHit(a, nowMs),
    ChannelErrorKind.auth => AntiBanPolicy.applyNeedsAuth(a, nowMs),
    _ => a,
  };

  /// 错误生产者:分类后落盘停号/冷却/NeedsAuth/协议变更,
  /// 不靠调用方记得持久化 applyError 纯函数结果。
  static Future<AccountRecord> recordError(
    AccountStore store,
    AccountRecord account,
    int? statusCode,
    String bodyHint,
    int nowMs,
  ) async {
    await persistStop(store, account, classify(statusCode, bodyHint));
    final fresh = (await store.list()).where((a) => a.id == account.id).firstOrNull;
    return fresh ?? account;
  }

  /// 原生错误串分类:HTTP_429/WS_HANDSHAKE_429/封禁/验证码/风控
  /// 关键词一律映射停号类,不得落 network 绕过冷却落盘。
  static ChannelErrorKind classifyNativeError(String raw) {
    // 下划线/camelCase 形态归一后同判(ACCOUNT_DISABLED/
    // needVerifyFailed 等);NEEDS_AUTH/HTTP_429 按空格形态匹配。
    // percent 编码原生码(HTTP_%34%32%39/%63aptcha)先解码同判。
    final s = _camelSplit(_percentDecodeLoose(raw))
        .toUpperCase()
        .replaceAll(RegExp(r'[_\-]+'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ');
    // 精确已解决整串不误停;否定复合按主体定类,无主 unsolved
    // 协议停不落 network。
    final lowTrim = s.trim().toLowerCase();
    if (_negatedResolvedHint(lowTrim) == null &&
        _exactResolvedSubjectHint(lowTrim) != null) {
      return ChannelErrorKind.unknown;
    }
    final negSubject = _negatedResolvedHint(s.toLowerCase());
    if (negSubject != null) return classify(null, negSubject);
    if (const {'unsolved','unverified','unpassed','incomplete',
            'unfinished','unmet','failed','failure','unresolved','unconfirmed','uncompleted'}
        .contains(lowTrim)) {
      return ChannelErrorKind.protocolChanged;
    }
    // 部分分类优先级:封号 > 验证码 > 429 > 风控 > auth > 协议。
    // NEEDS_AUTH 字样不得掩盖同串的封号/429(部分文本+错误终态)。
    // banned/risk 词界 + 否定豁免(UNBANNED/NOT BANNED/
    // RISK FREE/NO RISK 不误停),同串其余停号词仍判。
    final effS = _stripNegatedBanRisk(s.toLowerCase()).toUpperCase();
    if (RegExp(r'(^| )BANNED( |$)').hasMatch(effS) || s.contains('ACCOUNT DISABLED') || s.contains('DEACTIVATED') ||
        raw.contains('封禁') || raw.contains('账号已禁用') || raw.contains('账户已停用')) {
      return ChannelErrorKind.banned;
    }
    if (s.contains('CAPTCHA') || s.contains('CAPTCHA NOT SOLVED') || s.contains('HUMAN NOT VERIFIED') || s.contains('VERIFICATION FAILED') || s.contains('VERIFY YOU ARE HUMAN') || s.contains('NEED VERIFY') || s.contains('NEEDS VERIFY') || s.contains('VERIFICATION REQUIRED') || raw.contains('验证码') || raw.contains('人机验证') || raw.contains('滑块验证')) {
      return ChannelErrorKind.captcha;
    }
    if (RegExp(r'(^|[^0-9])429([^0-9]|$)').hasMatch(s) ||
        s.contains('RATE LIMIT') ||
        s.contains('TOO MANY REQUESTS') ||
        raw.contains('限流') ||
        raw.contains('请求过于频繁') || raw.contains('操作频繁') ||
        raw.contains('稍后再试')) {
      return ChannelErrorKind.rateLimited;
    }
    if (RegExp(r'(^| )RISK( |$)').hasMatch(effS) || s.contains('SUSPENDED') ||
        RegExp(r'(^|[^A-Z])WAF([^A-Z]|$)').hasMatch(s) || _weakWafScan(raw) ||
        s.contains('WEB APPLICATION FIREWALL') || s.contains('CHALLENGE PLATFORM') ||
        s.contains('ATTENTION REQUIRED') || s.contains('CF RAY') || s.contains('RAY ID') ||
        s.contains('REQUEST BLOCKED') || s.contains('BLOCKED BY') || s.contains('SECURITY CHECK') ||
        (s.contains('CLOUDFLARE') && (s.contains('CHALLENGE') || s.contains('BLOCKED') || s.contains('RAY') || s.contains('DENIED'))) ||
        s.contains('JUST A MOMENT') || s.contains('JUST MOMENT') || raw.contains('风控') || raw.contains('风险控制') || raw.contains('安全验证') || raw.contains('异常访问')) {
      return ChannelErrorKind.riskControl;
    }
    if (s.contains('QUOTA EXCEEDED') || s.contains('INSUFFICIENT QUOTA') || s.contains('QUOTA EXHAUSTED') || s.contains('QUOTA NOT DONE') || s.contains('QUOTA FAILED') || s.contains('QUOTA INCOMPLETE') ||
        raw.contains('额度不足') || raw.contains('用量已达上限') || raw.contains('额度已用尽')) {
      return ChannelErrorKind.quotaExhausted;
    }
    if (s.contains('NEEDS AUTH') || s.contains('NEEDS LOGIN') || s.contains('LOGIN REQUIRED') ||
        s.contains('LOGIN WALL') || s.contains('LOGIN MODAL') || s.contains('SIGN IN REQUIRED') ||
        s.contains('NOT AUTHENTICATED') || s.contains('AUTHENTICATION REQUIRED') ||
        s.contains('PERMISSION DENIED') || s.contains('ACCESS DENIED') || s.contains('TOKEN EXPIRED') ||
        s.contains('SESSION INVALID') || s.contains('INVALID SESSION') || s.contains('INVALID TOKEN') ||
        s.contains('UNAUTHORIZED') || s.contains('UNAUTHENTICATED') || s.contains('SESSION EXPIRED') ||
        s.contains('FORBIDDEN') || s.contains('HTTP 401') || s.contains('HTTP 403') || RegExp(r'HTTP 30[0-9]').hasMatch(s) ||
        s.contains('HANDSHAKE 401') || s.contains('HANDSHAKE 403') || raw.contains('登录失效') || raw.contains('登录已过期') || raw.contains('未登录') || raw.contains('身份验证失败') || raw.contains('请先登录') || raw.contains('需要登录')) {
      return ChannelErrorKind.auth;
    }
    if (s.contains('PROTOCOL') || s.contains('UNSUPPORTED VERSION') || s.contains('HTTP 426') || RegExp(r'(RECENT|QUOTA CODE|RPC|LEASE|TOKEN|WAKE|AUTH CHECK) [0-9]').hasMatch(s)) {
      return ChannelErrorKind.protocolChanged;
    }
    return ChannelErrorKind.network;
  }

  /// 中央停号落盘:风险类先持令牌持久隔离整渠道,落盘成功才按
  /// 令牌解除(持久状态接管);落盘失败隔离保留跨重启。
  /// network/unknown 不隔离、不误清他人隔离。冷却以落盘时刻计。
  static Future<void> persistStop(
    AccountStore store,
    AccountRecord account,
    ChannelErrorKind kind, {
    Object? originalError,
    TurnOutcome? outcome,
    bool needsApproval = false,
  }) async {
    // 审批/未知已提交:kind unknown/network 也落持久冷却停号,
    // 防重启/间隔后重复发送撞审批;人工核对后恢复。
    if ((kind == ChannelErrorKind.network || kind == ChannelErrorKind.unknown) &&
        !needsApproval && outcome != TurnOutcome.submitted && outcome != TurnOutcome.unknown) {
      return;
    }
    final effective = (kind == ChannelErrorKind.network || kind == ChannelErrorKind.unknown)
        ? ChannelErrorKind.riskControl : kind;
    String? token;
    try { token = await AntiBanPolicy.quarantineChannelToken(account.channel); } catch (_) {
      // 隔离落盘失败内存隔离已保留;仍尝试停号落盘,不掩盖原错误/partial。
    }
    try {
      final now = DateTime.now().millisecondsSinceEpoch;
      await switch (effective) {
        ChannelErrorKind.banned || ChannelErrorKind.auth => store.markNeedsAuth(account, now),
        ChannelErrorKind.protocolChanged => store.markProtocolChanged(account, now),
        ChannelErrorKind.rateLimited ||
        ChannelErrorKind.captcha ||
        ChannelErrorKind.quotaExhausted ||
        ChannelErrorKind.riskControl => store.recordRiskHit(account, now),
        _ => Future.value(account),
      };
    } catch (_) {
      if (token != null) AntiBanPolicy.deactivateQuarantineToken(token);
      await invalidateQuotaOrQuarantine(store, account);
      return; // 隔离保留 fail-closed,原异常(含 partial/审批)由调用方重抛
    }
    // invalidate 失败隔离:额度未失效时新隔离令牌保留,不清旧令牌放行。
    var invalidateOk = true;
    try { await store.invalidateManualQuota(account); } catch (_) { invalidateOk = false; }
    if (!invalidateOk) {
      // 新隔离令牌捕获后立即 deactivate 成孤儿:永不 deactivate
      // 会成活跃砖,人工恢复也清不掉;孤儿可人工核对后清。
      try {
        final t2 = await AntiBanPolicy.quarantineChannelToken(account.channel);
        AntiBanPolicy.deactivateQuarantineToken(t2);
      } catch (_) {}
      if (token != null) AntiBanPolicy.deactivateQuarantineToken(token);
      return;
    }
    // 停号已落盘:只清自己令牌。并发他人/无主/损坏令牌保留,
    // 不得整渠道清除放行未落盘的停号(换号续打窗口)。
    if (token != null) {
      try { await AntiBanPolicy.clearQuarantine(account.channel, token); } catch (_) {}
    }
  }

  /// 额度失效:失败即渠道隔离保留(额度仍显已知时不得放行连发),
  /// 人工恢复隔离后才可再发。成功路径与停号路径共用。
  static Future<void> invalidateQuotaOrQuarantine(AccountStore store, AccountRecord account) async {
    try {
      await store.invalidateManualQuota(account);
    } catch (_) {
      // 同 persistStop:新令牌 deactivate 成孤儿,人工恢复可清,
      // 不留永不 deactivate 的活跃砖。
      try {
        final t = await AntiBanPolicy.quarantineChannelToken(account.channel);
        AntiBanPolicy.deactivateQuarantineToken(t);
      } catch (_) {}
    }
  }

  static bool shouldCooldown(ChannelErrorKind kind) =>
      kind == ChannelErrorKind.rateLimited ||
      kind == ChannelErrorKind.captcha ||
      kind == ChannelErrorKind.riskControl ||
      kind == ChannelErrorKind.quotaExhausted ||
      kind == ChannelErrorKind.banned;
}
