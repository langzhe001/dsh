// DOM 渠道发送(custom/instinct/grok,手写对照原版 site_adapters
// generic 适配器 + browser DOM 自动化逻辑,借方法不抄代码):
// 隔离 profile 内打开站点 -> 等 composer -> 记基线 assistant 文本
// -> 填入并点发送(或 Enter) -> 轮询新 assistant 文本稳定收尾。
// 原版 instinct/grok 为 builtin_web_provider 桩、custom 为用户站点,
// 三者均无私有协议,统一走 generic DOM 适配器;选择器下发原生,
// 原生在独占 profile 的无头 WebView 内执行,Dart 不接触 cookie。
// Dot 按 D-3 默认降级手动:不注册执行器、不自动化发送,
// 仅隔离 profile 手动浏览(steps manualBrowse)。
// 抗风控加严:发送前 pickAndReserve(冷却停轮/间隔抖动/并发1/
// 粘性/额度85警告100停),只认 verified(cookie 核实)账号,
// 配代理拒绝直连,错误生产者落盘冷却/NeedsAuth/协议变更。
// TurnOutcome 三态:composer 缺失/登录墙/验证码=notSubmitted,
// 点击后超时=submitted,点击结果未知=unknown,一律不重发。
// 诚实标注:未真机联调,实验性;站点改版选择器即断。
// 期4d DOM 取舍(诚实 partial/login-only):
// - login-only:只复用隔离 profile 内已登录会话,无协议
//   token/API;登录墙/验证码/composer 缺失=notSubmitted
//   停号待人工,不自动过验证码、不换号掩盖。
// - partial:回复是 DOM 稳定窗收集快照,可能截断/漏段;
//   仅原生 POST_DOM_TRUNCATED/超长/重复计数等证据能判
//   partial 并抛错,无证据的短回复不得冒充完整保证。
// - 无受理回执:点击是否被站点受理不可观测,故不实现
//   sendWithAccepted(supportsOnAccepted=false),带
//   onAccepted 派发 fail-closed,不降级冒充幂等。
// - custom 只认精确 origin allowlist(见 custom_site.dart,
//   永不 '*'),sendOnce 直调同样查门+origin,注入
//   transport 不得绕过。
import 'dart:async';
import 'dart:convert';
import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart' show MemberKind;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';
import 'custom_site.dart' show customPresetForOrigin;

/// DOM 适配器(原 generic):composer/send/stop/assistant 选择器。
class DomSiteAdapter {
  const DomSiteAdapter({
    required this.composerSelectors,
    required this.sendButtonSelectors,
    required this.stopButtonSelectors,
    required this.assistantSelectors,
    required this.preferEnterSubmit,
  });
  final List<String> composerSelectors;
  final List<String> sendButtonSelectors;
  final List<String> stopButtonSelectors;
  final List<String> assistantSelectors;
  final bool preferEnterSubmit;

  Map<String, Object?> toNative() => {
    'composerSelectors': composerSelectors,
    'sendButtonSelectors': sendButtonSelectors,
    'stopButtonSelectors': stopButtonSelectors,
    'assistantSelectors': assistantSelectors,
    'preferEnterSubmit': preferEnterSubmit,
  };
}

/// generic 兜底适配器选择器(顺序即优先级):assistant 集与
/// MAAM site_adapters.rs generic 逐字一致,composer/send/
/// stop 为 account_profiles 单源超集(plaintext-only/
/// submit testid/停止),属 intentional 加宽非原版逐字。
const genericDomAdapter = DomSiteAdapter(
  composerSelectors: domComposerSelectors,
  sendButtonSelectors: domSendButtonSelectors,
  stopButtonSelectors: domStopButtonSelectors,
  assistantSelectors: domAssistantSelectors,
  preferEnterSubmit: false,
);

/// 渠道 -> DOM 适配器;非 DOM 渠道(dot/gemini/协议渠道)返回 null。
DomSiteAdapter? domAdapterFor(AccountChannel channel) => switch (channel) {
  AccountChannel.custom || AccountChannel.instinct || AccountChannel.grok => genericDomAdapter,
  _ => null,
};

/// custom 精确 origin 命中预设用预设选择器,否则 generic。
/// 命中预设不等于已授权:allowlist/gate opt-in 另查。
DomSiteAdapter domAdapterForCustomOrigin(String? origin) =>
    customPresetForOrigin(origin)?.adapter ?? genericDomAdapter;

typedef DomTransport = Future<String> Function(AccountRecord account, {required String prompt});

class DomSendException implements Exception {
  DomSendException(this.message, {required this.outcome, this.kind = ChannelErrorKind.unknown, this.partialText = ''});
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  final String partialText;
  @override
  String toString() => 'DomSendException($outcome,$kind): $message';
}

/// 原生错误码 -> 三态/分类:PRE_=未提交,POST_=已提交,
/// DOM_NEEDS_AUTH=登录失效,PRE_RISK=验证码/风控停号。
DomSendException mapDomNativeError(String code, String message, {String partialText = ''}) {
  // 三态由阶段前缀定,停号分类由码/文案定:POST 验证码/限流
  // 已提交但仍须落盘冷却停号,不得映射 network 绕过持久停。
  // PlatformException 串形如 "PlatformException(POST_DOM_CAPTCHA, ...)":
  // 先提取阶段码再判定,不靠整串前缀。
  final tokens = RegExp(r'(PRE|POST|DOM)_[A-Z0-9_]+').allMatches(code).map((m) => m.group(0)!).toList();
  final extracted = tokens.firstOrNull ?? code;
  // 相序双向 fail-closed:任一 POST_ 证据即已提交(重复/冲突相位
  // 不得被先到的 PRE_ 吞掉重发);PRE_ 仅在无部分文本且非超时
  // 歧义时才确认未提交——点击后超时/已有回复文本的 PRE_ 按
  // unknown/submitted 停,绝不回退重发。未知相一律 unknown。
  final hasPost = tokens.any((t) => t.startsWith('POST_'));
  final hasPre = tokens.any((t) => t.startsWith('PRE_'));
  final ambiguousTimeout = tokens.any((t) => t.contains('TIMEOUT'));
  final outcome = hasPost || partialText.trim().isNotEmpty
      ? TurnOutcome.submitted
      : hasPre && !ambiguousTimeout
      ? TurnOutcome.notSubmitted
      : hasPre
      ? TurnOutcome.unknown
      : extracted == 'DOM_NEEDS_AUTH'
      ? TurnOutcome.notSubmitted
      : TurnOutcome.unknown;
  var kind = ChannelFlow.classifyNativeError('$code $message');
  if (tokens.any((t) =>
      t.contains('CAPTCHA') ||
      t.contains('VERIFY') ||
      t.contains('VERIFICATION') ||
      t.contains('HUMAN') ||
      t.contains('SLIDER') ||
      t.contains('CHALLENGE'))) {
    kind = ChannelFlow.mergeKind(kind, ChannelErrorKind.captcha); // iframe/隐藏验证码墙停号冷却
  } else if (tokens.any((t) => t.contains('NO_COMPOSER') || t.contains('COMPOSER_TIMEOUT') || t.contains('PROFILE_BIND'))) {
    // 站点改版/选择器失效:协议变更停号待人工,不反复撞。
    kind = ChannelFlow.mergeKind(kind, ChannelErrorKind.protocolChanged);
  }
  if (tokens.any((t) => t.contains('LOGIN') || t.contains('NEEDS_AUTH') || t.contains('GUEST'))) {
    // 登录墙/游客墙/登录模态截断:auth 停号,不落 network 反复撞墙。
    kind = ChannelFlow.mergeKind(kind, ChannelErrorKind.auth);
  }
  if (tokens.any((t) =>
      t.contains('OCCLUD') ||
      t.contains('CLIP') ||
      t.contains('POINTER') ||
      t.contains('NOT_SHOWN') ||
      t.contains('HIDDEN') ||
      t.contains('BASELINE') ||
      t.contains('HISTORY') ||
      t.contains('REPLAY') ||
      t.contains('DUPLICATE') ||
      t.contains('REPEAT') ||
      t.contains('EDIT') ||
      t.contains('INDUCED') ||
      t.contains('STALE') ||
      t.contains('SAME_TEXT') ||
      t.contains('WALL') ||
      // 变体码:新鲜窗/遮挡采样(1/9 收)/宽限交替/晚基线/编辑
      // 重写/可见性裁剪一律协议停,不落 network 当成功重试。
      t.contains('OCCLUS') ||
      t.contains('WINDOW') ||
      t.contains('FRESH') ||
      t.contains('SAMPLE') ||
      t.contains('COVERAGE') ||
      t.contains('VISIB') ||
      t.contains('VIEWPORT') ||
      t.contains('OFFSCREEN') ||
      t.contains('OVERLAP') ||
      t.contains('TRANSPAREN') ||
      t.contains('OPACITY') ||
      t.contains('INTERSECT') ||
      t.contains('GRACE') ||
      t.contains('ALTERNAT') ||
      t.contains('LATE') ||
      t.contains('MUTAT') ||
      t.contains('REWRITE') ||
      t.contains('REPLAC') ||
      t.contains('SHOWN') ||
      // 计一次变体:双计/多段合并/稳定轮重计/基线重认领一律
      // 协议停(不用 COUNT 子串,ACCOUNT 码不误伤)。
      t.contains('DOUBLE') ||
      t.contains('TWICE') ||
      t.contains('RECOUNT') ||
      t.contains('COUNTED') ||
      t.contains('SEGMENT') ||
      t.contains('MULTIPART') ||
      t.contains('MULTI_PART') ||
      t.contains('RECLAIM') ||
      t.contains('RATIO'))) {
    // 遮挡采样(pointer-events:none 子/clip 裁剪)判未 shown、
    // 基线 shown 窗相同文本、超时宽限墙面:协议停号带部分
    // 文本,不落 network/unknown 当成功或反复重试。guest/
    // captcha token 已在上方定更高类,合并只升不降。
    kind = ChannelFlow.mergeKind(kind, ChannelErrorKind.protocolChanged);
  }
  if (tokens.any((t) => t.contains('TRUNCATED'))) {
    // 截断标记诚实:宽限窗重载/上限截断不冒充完整回复,
    // 协议停号带部分文本,不落 network 当成功重试。
    kind = ChannelFlow.mergeKind(kind, ChannelErrorKind.protocolChanged);
  }
  return DomSendException(message, outcome: outcome, kind: kind, partialText: partialText);
}

abstract final class DomSender {
  /// DOM 无可观测受理点,不声明 onAccepted(见文件头)。
  static const supportsOnAccepted = false;

  /// 纯 DOM 一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(AccountRecord account, String prompt, {DomTransport? transport}) async {
    if (domAdapterFor(account.channel) == null) {
      // dot/gemini/协议渠道永不走 DOM 发送(dot 手动 D-3)。
      throw DomSendException(
        '${account.channel.name} 不走 DOM 发送(dot 仅手动浏览)',
        outcome: TurnOutcome.notSubmitted,
      );
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw DomSendException('prompt 为空或超长', outcome: TurnOutcome.notSubmitted);
    }
    ChannelFlow.requireVerifiedSend(account);
    // 门 epoch + custom 精确 origin:注入 transport 与生产
    // 原生桥同查,直调 sendOnce 不得绕门/allowlist。
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    try {
      // custom 须带 targetOrigin 逐 origin 复验,否则
      // cacheUsable 对 custom 恒 false 把已 opt-in 站点误拒。
      AccountChannelGate.requireEpoch(account.channel, epoch0,
          targetOrigin: account.customSiteOrigin);
      if (account.channel == AccountChannel.custom) {
        AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
      }
    } on AccountGateClosedException {
      throw DomSendException('DOM 渠道门关闭/custom origin 未 opt-in,未提交拒发',
          outcome: TurnOutcome.notSubmitted);
    }
    final t = transport ?? AccountProfileStoreBridge.domSend;
    final String text;
    try {
      text = await t(account, prompt: prompt);
    } on DomSendException catch (e) {
      // 带回复文本却自报未提交是三态冒充:按 submitted 停,
      // 不回 pending 重发。
      if (e.outcome == TurnOutcome.notSubmitted &&
          e.partialText.trim().isNotEmpty) {
        throw DomSendException(e.message,
            outcome: TurnOutcome.submitted,
            kind: e.kind,
            partialText: e.partialText);
      }
      rethrow;
    } catch (e) {
      // 原生 PlatformException 码在串内:映射三态/停号分类后抛,
      // sendWithAntiBan 据此落盘冷却/NeedsAuth(持久停)。
      final mapped = mapDomNativeError('$e', '$e',
          partialText: e is PlatformException && e.details is String ? e.details as String : '');
      // 出站后门翻转:PRE_ 未提交结论失效,按 unknown 停号。
      if (mapped.outcome == TurnOutcome.notSubmitted &&
          AccountChannelGate.epoch != epoch0) {
        throw DomSendException(mapped.message,
            outcome: TurnOutcome.unknown, kind: mapped.kind, partialText: mapped.partialText);
      }
      throw mapped;
    }
    // transport 返回后 epoch 复查:翻转则已出站结局未知停号,
    // 带收集文本,不以新代际认领回复。
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw DomSendException('DOM 发送期间渠道门翻转,结果按未知已提交停号',
          outcome: TurnOutcome.unknown, partialText: text.trim());
    }
    if (text
        .replaceAll(
            RegExp(r'[\s\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]'),
            '')
        .isEmpty) {
      throw DomSendException('DOM 回复为空(已提交,不重发)', outcome: TurnOutcome.submitted);
    }
    final trimmed = text.trim();
    // 超长判 truncated:截断判定以原生为准(probe 逐条 trunc
    // 标记+24000 宽限后 POST_DOM_TRUNCATED),恰 24000 的完整
    // 回复不误杀;>24000 超原生上限必是截断/拼接产物才停。
    if (trimmed.length > 24000) {
      throw DomSendException('DOM 回复截断(truncated,达 24000 上限)',
          outcome: TurnOutcome.submitted,
          kind: ChannelErrorKind.protocolChanged,
          partialText: trimmed);
    }
    // 基线身份防冒充:新鲜收集的最后一条若与 prompt 原文相同,
    // 是用户气泡回声/历史条目冒充 assistant,不认作回复。
    String normEcho(String x) {
      var t = ChannelFlow.foldConfusables(x).trim();
      t = t.replaceAll(RegExp(r'^(?:>\s*)+'), '');
      t = t.replaceFirst(
          RegExp(r'^(?:user|human|you said|prompt|用户|提问|问题)\s*[:：]\s*',
              caseSensitive: false),
          '');
      const strip = ' \t\n「『」』【】《》()[]<>"“”。.!！?？:：;；,，*_`#~';
      while (t.isNotEmpty && strip.contains(t[0])) {
        t = t.substring(1).trimLeft();
      }
      while (t.isNotEmpty && strip.contains(t[t.length - 1])) {
        t = t.substring(0, t.length - 1).trimRight();
      }
      return t.replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
    }

    final echoT = normEcho(trimmed);
    final echoP = normEcho(prompt);
    if (trimmed == prompt.trim() ||
        (echoP.isNotEmpty &&
            (echoT == echoP ||
                echoT.replaceAll(' ', '') == echoP.replaceAll(' ', '') ||
                (echoT.contains(echoP) &&
                    echoT.length <= echoP.length + 12)))) {
      throw DomSendException('DOM 收集到用户回声冒充回复(已提交,不重发)',
          outcome: TurnOutcome.submitted,
          kind: ChannelErrorKind.protocolChanged,
          partialText: trimmed);
    }
    // 计一次:同一回复被多段/稳定轮重复计数拼接(整段精确
    // 重复两遍/多段全同)是收集产物不是回复,协议停带 partial
    // 不冒充完整;段长门槛防短句合法重复(好的好的)误杀。
    bool duplicatedSegments() {
      bool segOk(String seg) => seg.trim().length >= 16 && seg.trim().split('').toSet().length >= 8;
      // 段归一(C4):尾标点/空白/全角差异不掩盖重复
      // (A\n\nA。 与 A 同段),分隔线段(---)不算内容段。
      String segNorm(String seg) {
        var t = ChannelFlow.foldConfusables(seg).trim().toLowerCase();
        t = t.replaceAll(RegExp(r'\s+'), ' ');
        t = t.replaceAll(RegExp(r'[\s。.!！?？:：;；,，、…·\-—_~]+$'), '');
        return t.trim();
      }

      bool isSeparator(String seg) =>
          RegExp(r'^[-—=_*~#\s]+$').hasMatch(seg.trim());
      final paras = trimmed
          .split(RegExp(r'\n\s*\n'))
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty && !isSeparator(e))
          .toList();
      final lines = trimmed
          .split('\n')
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty && !isSeparator(e))
          .toList();
      // 全局多重集重复(C4):非相邻重复 A/B/A、A/---/A 同判;
      // 短段门槛降低但仍防短句合法重复(>=10 字且 >=6 不同字)。
      for (final segs in [paras, lines]) {
        final seen = <String, int>{};
        for (final seg in segs) {
          final n = segNorm(seg);
          if (n.length < 10 || n.split('').toSet().length < 6) continue;
          final c = (seen[n] ?? 0) + 1;
          seen[n] = c;
          if (c >= 2 && segOk(seg)) return true;
          if (c >= 3) return true;
        }
        // 段间包含(C4):父子节点重叠拼接——一段完整包含另一
        // 足够长段且非相等,是祖先+后代双计而非多段回复。
        final norms = [for (final s in segs) segNorm(s)];
        for (var i = 0; i < segs.length && segs.length <= 256; i++) {
          for (var j = 0; j < segs.length; j++) {
            if (i == j) continue;
            final a = norms[i];
            final b = norms[j];
            if (b.length >= 16 &&
                b.split('').toSet().length >= 8 &&
                a.length > b.length &&
                a.contains(b)) {
              return true;
            }
          }
        }
      }
      if (trimmed.length.isEven && trimmed.length >= 32 && segOk(trimmed.substring(0, trimmed.length ~/ 2))) {
        final half = trimmed.length ~/ 2;
        if (trimmed.substring(0, half) == trimmed.substring(half)) {
          return true;
        }
      }
      // 流式克隆前缀重叠(C4):全文后半以长指纹重演前半尾段
      // 并继续,是克隆节点拼接;指纹 >=24 防合法复述误杀。
      if (trimmed.length >= 64) {
        final mid = trimmed.length ~/ 2;
        final head = trimmed.substring(0, mid);
        final tail = trimmed.substring(mid);
        for (var k = head.length < 48 ? head.length : 48; k >= 24; k--) {
          final fp = head.substring(head.length - k);
          // 周期填充(正文内容填充。x60 / a x24000)指纹不同字
          // 过少,是合法重复文本不是克隆拼接,不误杀。
          if (fp.split('').toSet().length < 8) continue;
          if (tail.startsWith(fp)) {
            return true;
          }
        }
      }
      return false;
    }

    // 验证码/游客墙文本:整段短文本是墙面文案(小验证码/纯文本
    // 挑战/游客上限墙)按 captcha/auth 停号,不当回复成功;
    // 长回复正文谈及验证码/登录不误杀。超时/墙宽限下墙面常
    // 拼在基线 shown 窗文本头/尾:长文本只扫头尾窗的强祈使
    // 墙面短语,正文中段谈及不误杀。
    if (trimmed.length >= 300) {
      final head = ChannelFlow.foldConfusables(trimmed.substring(0, 300)).toLowerCase();
      final tail = ChannelFlow.foldConfusables(trimmed.substring(trimmed.length - 300)).toLowerCase();
      bool wallIn(List<String> phrases) =>
          phrases.any((p) => head.contains(p) || tail.contains(p));
      // 强组合任意位置停:长墙填充把 ray/error/waf 嵌中段
      // 不靠头尾窗漏过;单一谈及词不触发组合。
      final lowAll = ChannelFlow.foldConfusables(trimmed).toLowerCase();
      if ((lowAll.contains('cloudflare') &&
              (lowAll.contains('ray id') ||
                  lowAll.contains('attention required') ||
                  lowAll.contains('challenge platform'))) ||
          lowAll.contains('challenge platform') ||
          (lowAll.contains('cf-ray') &&
              (lowAll.contains('blocked') ||
                  lowAll.contains('challenge') ||
                  lowAll.contains('attention required')))) {
        throw DomSendException('DOM WAF 长墙(嵌套 ray/error)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.riskControl,
            partialText: trimmed);
      }
      // 墙嵌中段:单一谈及放行(正文讨论),两个以上不同强墙
      // 短语同现(变体归一后)即墙面拼入中段,按类停号。
      final normAll = lowAll
          .replaceAll(RegExp(r"['’]"), '')
          .replaceAll(RegExp(r'[-_]+'), ' ')
          .replaceAll(RegExp(r'\s+'), ' ');
      const captchaPhrases = [
        'complete the captcha', 'complete captcha', 'captcha required',
        'captcha verification', 'verify you are human',
        'verify youre human', 'verify you are a human',
        'confirm you are human', 'prove you are human',
        'verify you are not a robot', 'verify youre not a robot',
        'human verification required', 'verification required',
        'please complete verification', 'drag the slider',
        'slide to verify', 'complete the verification',
      ];
      const authPhrases = [
        'continue as guest', 'guest mode', 'guest limit',
        'guest quota', 'log in to continue', 'login to continue',
        'sign in to continue', 'please log in', 'please sign in',
        'sign in required', 'login required', 'free limit reached',
        'usage limit reached', 'reached the guest limit',
      ];
      final captchaHits =
          captchaPhrases.where(normAll.contains).length +
              const ['请完成验证码', '完成人机验证', '人机校验', '滑动验证',
                '拖动滑块', '请完成验证', '点击完成验证']
                  .where(trimmed.contains)
                  .length;
      final authHits = authPhrases.where(normAll.contains).length +
          const ['游客模式', '访客模式', '登录后继续', '游客上限', '访客上限',
            '请先登录', '游客额度', '访客额度', '登录后查看']
              .where(trimmed.contains)
              .length;
      if (captchaHits >= 2 || (captchaHits >= 1 && authHits >= 1)) {
        throw DomSendException('DOM 验证码墙(中段组合)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.captcha,
            partialText: trimmed);
      }
      if (authHits >= 2) {
        throw DomSendException('DOM 登录/游客墙(中段组合)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.auth,
            partialText: trimmed);
      }
      if (wallIn(const [
        'complete the captcha', 'complete captcha', 'captcha required',
        'captcha verification', 'verify you are human',
        'verify you are not a robot', 'verify human', 'human check',
        'human verification required', 'verification required',
        'please complete verification', 'drag the slider',
        '请完成验证码', '完成人机验证', '拖动滑块完成验证', '请完成验证',
      ])) {
        throw DomSendException('DOM 验证码墙(头尾窗)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.captcha,
            partialText: trimmed);
      }
      if (wallIn(const [
        'just a moment', 'attention required', 'request blocked',
        'security check', 'web application firewall', 'waf blocked',
        'blocked by cloudflare', 'cf-ray',
      ])) {
        throw DomSendException('DOM WAF 墙(头尾窗)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.riskControl,
            partialText: trimmed);
      }
      if (wallIn(const [
        'continue as guest', 'guest mode', 'guest limit',
        'guest limit reached', 'reached the guest limit',
        'log in to continue', 'login to continue',
        'sign in to continue', 'please login', 'please log in',
        'please sign in', 'sign in required',
        'login required to continue', '游客模式', '访客模式',
        '登录后继续', '游客上限', '访客上限', '游客次数', '访客次数',
        '请先登录后继续', '登录后使用',
      ])) {
        throw DomSendException('DOM 登录/游客墙(头尾窗)',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.auth,
            partialText: trimmed);
      }
    }
    if (trimmed.length < 300) {
      final low = ChannelFlow.foldConfusables(trimmed).toLowerCase();
      // 裸墙词整段短文本(captcha/验证码/access denied 等)
      // 是墙面不是回复,按类停号不冒充成功(裸 captcha 止损)。
      final bare = low.replaceAll(RegExp(r'[^a-z0-9]+'), ' ').trim();
      if (const {'captcha', 'verify', 'verification', 'human check',
            'access denied', 'forbidden', 'rate limit',
            'too many requests', 'quota', '429', '403', '401'}
          .contains(bare) ||
          const {'验证码', '请验证', '人机', '滑块', '风控', '限流',
            '请求过于频繁', '访问被拒绝', '额度'}
              .contains(trimmed)) {
        throw DomSendException('DOM 裸墙面短文本',
            outcome: TurnOutcome.submitted,
            kind: bare == 'access denied' || bare == 'forbidden' || bare == '403' || bare == '401'
                ? ChannelErrorKind.auth
                : (bare == 'rate limit' || bare == 'too many requests' || bare == '429' || trimmed == '限流' || trimmed == '请求过于频繁')
                    ? ChannelErrorKind.rateLimited
                    : (bare == 'quota' || trimmed == '额度')
                        ? ChannelErrorKind.quotaExhausted
                        : trimmed == '风控'
                            ? ChannelErrorKind.riskControl
                            : ChannelErrorKind.captcha,
            partialText: trimmed);
      }
      if (low.contains('complete the captcha') ||
          low.contains('complete captcha') ||
          low.contains('captcha verification') ||
          low.contains('captcha required') ||
          low.contains('verify you are human') ||
          low.contains('need verify') ||
          low.contains('needs verify') ||
          low.contains('verification required') ||
          low.contains('drag the slider') ||
          low.contains('verify you are not a robot') ||
          low.contains('are you human') ||
          low.contains('human verification') ||
          low.contains('complete verification') ||
          low.contains('security verification') ||
          low.contains("verify you're human") ||
          low.contains('confirm you are human') ||
          low.contains('prove you are human') ||
          low.contains('slide to verify') ||
          trimmed.contains('人机校验') ||
          trimmed.contains('滑动验证') ||
          trimmed.contains('点击完成验证') ||
          trimmed.contains('请完成验证码') ||
          trimmed.contains('人机验证') ||
          trimmed.contains('滑块验证') ||
          trimmed.contains('拖动滑块') ||
          trimmed.contains('请完成验证') ||
          trimmed.contains('完成安全验证')) {
        throw DomSendException('DOM 验证码墙',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.captcha,
            partialText: trimmed);
      }
      // 弱 WAF 墙面短文本与分类器同表停风控,不当回复成功;
      // 长回复谈 WAF 不误杀(本段仅 <300 字整段墙面)。
      if (low.contains('just a moment') ||
          low.contains('attention required') ||
          low.contains('challenge platform') ||
          low.contains('cf-ray') ||
          low.contains('web application firewall') ||
          low.contains('request blocked') ||
          low.contains('blocked by') ||
          low.contains('security check') ||
          low.contains('waf blocked') ||
          (low.contains('cloudflare') &&
              (low.contains('challenge') || low.contains('blocked') ||
                  low.contains('denied')))) {
        throw DomSendException('DOM WAF 墙',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.riskControl,
            partialText: trimmed);
      }
      if (low.contains('quota exceeded') ||
          low.contains('quota exhausted') ||
          low.contains('insufficient quota') ||
          trimmed.contains('额度不足') ||
          trimmed.contains('额度已用尽')) {
        throw DomSendException('DOM 额度墙',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.quotaExhausted,
            partialText: trimmed);
      }
      if (low.contains('continue as guest') ||
          low.contains('guest mode') ||
          low.contains('log in to continue') ||
          low.contains('sign in to continue') ||
          low.contains('please log in') ||
          low.contains('please sign in') ||
          low.contains('guest limit') ||
          low.contains('login to continue') ||
          low.contains('please login') ||
          low.contains('login required') ||
          low.contains('sign in required') ||
          low.contains('sign-in required') ||
          low.contains('log-in to continue') ||
          low.contains('guest quota') ||
          low.contains('free limit reached') ||
          low.contains('usage limit reached') ||
          trimmed.contains('游客额度') ||
          trimmed.contains('访客额度') ||
          trimmed.contains('登录后查看') ||
          trimmed.contains('游客模式') ||
          trimmed.contains('访客模式') ||
          trimmed.contains('登录后继续') ||
          trimmed.contains('请先登录') ||
          trimmed.contains('游客上限') ||
          trimmed.contains('访客上限') ||
          trimmed.contains('登录后使用') ||
          trimmed.contains('游客次数')) {
        throw DomSendException('DOM 登录/游客墙',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.auth,
            partialText: trimmed);
      }
    }
    // 200 结构化错误 JSON 当文本返回:整段 JSON 经统一分类器
    // (含未知键/标量向量),停号类才抛,正常 JSON 回复放行。
    try {
      jsonDecode(trimmed);
      final kind = ChannelFlow.classifyResponse(200, trimmed);
      if (kind != ChannelErrorKind.unknown && kind != ChannelErrorKind.network) {
        throw DomSendException('DOM 结构化错误体', outcome: TurnOutcome.submitted, kind: kind);
      }
    } on DomSendException { rethrow; } catch (_) {}
    // 去重判定最后(C4):墙面/结构化错误分类先定 kind
    // (captcha/auth/riskControl),重复计数 protocolChanged
    // 不得抢先掩盖墙 kind(2641b/2642a 周期填充墙面)。
    if (duplicatedSegments()) {
      throw DomSendException('DOM 同一回复重复计数拼接(已提交,不重发)',
          outcome: TurnOutcome.submitted,
          kind: ChannelErrorKind.protocolChanged,
          partialText: trimmed);
    }
    return trimmed;
  }

  /// 完整一轮:门/健康/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> DOM 发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    DomTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
  }) async {
    final accounts = await store.list();
    final target = accounts.where((a) => a.id == accountId).firstOrNull;
    if (target == null) {
      throw DomSendException('账号不存在', outcome: TurnOutcome.notSubmitted);
    }
    AccountChannelGate.require(target.channel);
    if (target.channel == AccountChannel.custom) {
      AccountChannelGate.requireCustomOrigin(target.customSiteOrigin);
    }
    // epoch 入口冻结:选号/markUsed 期间翻转不得发送前重捕获洗白。
    final entryEpoch = AccountChannelGate.epoch;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: target.channel, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: target.channel,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw DomSendException('账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    final gateEpoch = entryEpoch;
    var egressStarted = false;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw DomSendException('登录未经 cookie 核实(用户自证),拒绝 DOM 发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.proxyConfigured) {
        throw DomSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw DomSendException('启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(account.channel, account.id);
      } catch (_) {
        throw DomSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw DomSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      // 出站前 epoch+custom origin 复查:翻转/撤销一律未提交拒发。
      try {
        AccountChannelGate.requireEpoch(account.channel, gateEpoch,
            targetOrigin: account.customSiteOrigin);
        if (account.channel == AccountChannel.custom) {
          AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
        }
      } on AccountGateClosedException {
        throw DomSendException('发送前渠道门翻转/custom origin 撤销,未提交拒发',
            outcome: TurnOutcome.notSubmitted);
      }
      egressStarted = true;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw DomSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw DomSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on DomSendException catch (e) {
      // 门在发送中翻转:未提交结论失效,按 unknown 持久停号不回退。
      final flipped = egressStarted && AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted;
      final eff = flipped
          ? DomSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind, partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind, originalError: eff, outcome: eff.outcome);
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: eff.outcome != TurnOutcome.unknown); } catch (_) {}
      }
      throw eff;
    } catch (_) {
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: !phaseSubmitting); } catch (_) {}
      }
      rethrow;
    } finally {
      AntiBanPolicy.endInFlight(reservation.token);
      try { await store.clearBusy(account, expectedBusyUntilMs: now + 660000); } catch (_) {}
      if (existingReservation == null) AntiBanPolicy.releaseReservation(reservation.token);
    }
  }
}

/// 注册 DOM 渠道执行器:只认 verified(cookie 核实)账号,
/// 用户自证不注册、selectable 恒 false。dot 永不注册(手动 D-3)。
/// 未联调实验性:注册不等于已验证可达。
void registerDomExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (domAdapterFor(a.channel) == null || a.authSource != AuthSource.verified || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        channel: a.channel,
        send: (prompt, {reservation}) =>
            DomSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
      ),
    );
  }
}
