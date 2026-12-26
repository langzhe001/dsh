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

/// 原版 generic 兜底适配器选择器(顺序即优先级)。
const genericDomAdapter = DomSiteAdapter(
  composerSelectors: ['textarea', '[contenteditable="true"]', '[role="textbox"]'],
  sendButtonSelectors: [
    'button[data-testid*="send" i]',
    'button[aria-label*="Send" i]',
    'button[aria-label*="发送"]',
    'button[type="submit"]',
  ],
  stopButtonSelectors: [
    'button[aria-label*="Stop" i]',
    'button[aria-label*="停止"]',
    'button[data-testid*="stop" i]',
    '[aria-busy="true"]',
  ],
  assistantSelectors: [
    '[data-message-author-role="assistant"]',
    '[data-role="assistant"]',
    '[data-testid*="assistant" i]',
  ],
  preferEnterSubmit: false,
);

/// 渠道 -> DOM 适配器;非 DOM 渠道(dot/gemini/协议渠道)返回 null。
DomSiteAdapter? domAdapterFor(AccountChannel channel) => switch (channel) {
  AccountChannel.custom || AccountChannel.instinct || AccountChannel.grok => genericDomAdapter,
  _ => null,
};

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
  final extracted = RegExp(r'(PRE|POST|DOM)_[A-Z0-9_]+').firstMatch(code)?.group(0) ?? code;
  // 相序优先:POST_ 即已提交,含 NEEDS_AUTH 也不得判未提交回退重发;
  // 无前缀 DOM_NEEDS_AUTH 为发送前登录失效才未提交。未知相一律 unknown。
  final outcome = extracted.startsWith('POST_')
      ? TurnOutcome.submitted
      : extracted.startsWith('PRE_') || extracted == 'DOM_NEEDS_AUTH'
      ? TurnOutcome.notSubmitted
      : TurnOutcome.unknown;
  var kind = ChannelFlow.classifyNativeError('$code $message');
  if (extracted.contains('NO_COMPOSER') || extracted.contains('COMPOSER_TIMEOUT') || extracted.contains('PROFILE_BIND')) {
    // 站点改版/选择器失效:协议变更停号待人工,不反复撞。
    kind = ChannelErrorKind.protocolChanged;
  }
  return DomSendException(message, outcome: outcome, kind: kind, partialText: partialText);
}

abstract final class DomSender {
  /// 纯 DOM 一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(AccountRecord account, String prompt, {DomTransport? transport}) async {
    if (domAdapterFor(account.channel) == null) {
      // dot/gemini/协议渠道永不走 DOM 发送(dot 手动 D-3)。
      throw DomSendException(
        '${account.channel.name} 不走 DOM 发送(dot 仅手动浏览)',
        outcome: TurnOutcome.notSubmitted,
      );
    }
    if (prompt.trim().isEmpty) {
      throw DomSendException('prompt 为空', outcome: TurnOutcome.notSubmitted);
    }
    ChannelFlow.requireVerifiedSend(account);
    final t = transport ?? AccountProfileStoreBridge.domSend;
    final String text;
    try {
      text = await t(account, prompt: prompt);
    } on DomSendException {
      rethrow;
    } catch (e) {
      // 原生 PlatformException 码在串内:映射三态/停号分类后抛,
      // sendWithAntiBan 据此落盘冷却/NeedsAuth(持久停)。
      throw mapDomNativeError('$e', '$e', partialText: e is PlatformException && e.details is String ? e.details as String : '');
    }
    if (text.trim().isEmpty) {
      throw DomSendException('DOM 回复为空(已提交,不重发)', outcome: TurnOutcome.submitted);
    }
    // 200 结构化错误 JSON 当文本返回:整段为含 error/非零 code
    // 的 JSON 对象才停号,正常 JSON 回复(code 0/200/无错误字段)放行。
    try {
      final v = jsonDecode(text.trim());
      if (v is Map) {
        final kind = ChannelFlow.structuredErrorKind(v.cast<String, dynamic>());
        if (kind != null) {
          throw DomSendException('DOM 结构化错误体', outcome: TurnOutcome.submitted, kind: kind);
        }
      }
    } on DomSendException { rethrow; } catch (_) {}
    return text.trim();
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
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw DomSendException('登录未经 cookie 核实(用户自证),拒绝 DOM 发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.hasProxy) {
        throw DomSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw DomSendException('启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      final gateEpoch = AccountChannelGate.epoch;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw DomSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      try { await store.invalidateManualQuota(account); } catch (_) {}
      return result;
    } on DomSendException catch (e) {
      await ChannelFlow.persistStop(store, account, e.kind, originalError: e, outcome: e.outcome);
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
        send: (prompt, {reservation}) =>
            DomSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
      ),
    );
  }
}
