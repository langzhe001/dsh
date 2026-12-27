// Dot/ChatGPT 渠道发送接线(期4b,借 Hark/Cue/Muse 方法不抄代码):
// 目标协议 OAuth+Calpico/Celsius(计划 §5 4b,BotArk 路线,
// 与 MAAM 原版 protocol_dot.rs 的 backend-api tbo/messaging
// room 轮询 + ASB NDJSON 路线不同,属 intentional 偏差,
// 不得把 MAAM 端点当已接线出站),但原生桥与
// cookie 捕获步均未落地:dot 账号现只有 userAttested 自证
// (store 明示无捕获步)、registry selectable 硬排除 dot、
// DOM 面 D-3 默认手动。本文件只接 sender 层契约:
//   门 epoch 复查(注入 transport 同样守门,开关默认关零出站)
//   -> verified 硬线/代理未接线拒绝/抗封选号预留/markUsed
//   -> transport 一轮 -> ack 证据恰一次 onAccepted 落盘。
// 诚实 partial:生产 transport 未接线,transport==null 一律
// fail-closed 未提交拒发(DOT_PROTOCOL_NOT_WIRED),绝不臆造
// 端点/凭据路径冒充协议已通;协议 ack 不可用期间 capability
// supportsOnAccepted=false,registry 不得提前声明。注入
// transport 仅测试缝/未来原生桥接点:acked=true 必须来自
// 真实协议 ack 帧;无 ack 时仅成功终态文本作受理证据触发
// (同 Cue),错误/截断无 ack 不触发不冒充。
// TurnOutcome 三态:提交前失败=notSubmitted,写出后断连=
// unknown,已提交无回复=submitted;dot 永不 DOM 回退
// (ChannelFlow.fallbackStep 恒 null),失败只抛不降级重发。
// 额度:dot 无抓取源且手动额度被 store 禁止,中央 health
// 对未知额度 fail-closed;额度源落地前完整一轮恒拒发,
// 已知 >=85 同样拒发保号。未真机联调,实验性。
import 'dart:async';
import 'dart:math';

import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart'
    show ApprovalCapability, MemberKind, ProviderCapabilityDescriptor,
        ProxyCapability, QuotaCapability;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import 'channel_adapter.dart';

/// 原生一轮结果(未来桥契约,不含凭据):acked 仅在真实
/// 协议 ack 帧确认受理时为 true,finished 为流终态标记,
/// errorMessage 为服务端/原生错误文案(不含 token/cookie)。
typedef DotNativeResult = ({
  String text,
  bool finished,
  bool acked,
  String? errorMessage,
});

typedef DotTransport = Future<DotNativeResult> Function(
  AccountRecord account, {
  required String prompt,
  required String msgId,
  required int sentAtMs,
});

class DotSendException implements Exception {
  DotSendException(
    this.message, {
    required this.outcome,
    this.kind = ChannelErrorKind.unknown,
    this.partialText = '',
  });
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  final String partialText;
  @override
  String toString() => 'DotSendException($outcome,$kind): $message';
}

/// 客户端消息 id:UUID v4(对齐 MAAM 原版 request_id/
/// idempotency_token/clientUserMessageId 均 Uuid::new_v4;
/// 此前 22 位字母数字是 Cue id 形态误植到 Dot)。
String dotMsgId() {
  final r = Random.secure();
  final bytes = List<int>.generate(16, (_) => r.nextInt(256));
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10xx
  String hex(int start, int end) => bytes
      .sublist(start, end)
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();
  return '${hex(0, 4)}-${hex(4, 6)}-${hex(6, 8)}-${hex(8, 10)}-${hex(10, 16)}';
}

abstract final class DotSender {
  /// 能力描述符(诚实标注):sender 接线已备,但生产协议/
  /// ack 未落地,supportsOnAccepted 恒 false fail-closed;
  /// 原生桥 ack 联调后才可翻转,不得提前声明。
  static const capability = ProviderCapabilityDescriptor(
    channel: AccountChannel.dot,
    approval: ApprovalCapability.none,
    quota: QuotaCapability.unknown,
    proxy: ProxyCapability.bindableNotWired,
    experimental: true,
    supportsOnAccepted: false,
  );

  /// 纯协议一轮(不含选号):transport 可注入供测试;生产
  /// transport 未接线时 fail-closed 拒发,零出站。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    DotTransport? transport,
    int? nowMs,
    OnAccepted? onAccepted,
  }) async {
    // 直调 sendOnce 同样守硬线,不因绕过 sendWithAntiBan
    // 选号而放行:渠道错配/NeedsAuth/未核实/配代理直连/
    // 已知额度 >=85/UA 畸形/prompt 畸形一律未提交拒发。
    DotSendException refuse(String m, ChannelErrorKind kind) =>
        DotSendException(m, outcome: TurnOutcome.notSubmitted, kind: kind);
    if (account.channel != AccountChannel.dot) {
      throw refuse('Dot 渠道账号不匹配,拒绝发送',
          ChannelErrorKind.protocolChanged);
    }
    if (account.needsAuth || !account.authenticated) {
      throw refuse('Dot NeedsAuth:登录已失效,须人工重新登录',
          ChannelErrorKind.auth);
    }
    // 协议发送只认 verified(cookie 核实);dot 现无捕获步,
    // userAttested 账号在此恒拒,捕获步落地前不降级放行。
    if (account.authSource != AuthSource.verified ||
        !account.authCookieExact) {
      throw refuse('Dot 登录未经 cookie 核实,拒绝协议发送',
          ChannelErrorKind.auth);
    }
    if (account.proxyConfigured) {
      throw refuse('代理尚未接线:拒绝直连发送防出口泄漏',
          ChannelErrorKind.unknown);
    }
    // 额度来源判定:validQuotaSource 尚无 dot 分支(归并行
    // 切片),sender 不自创来源放行;未知/过期在此拒发,完整
    // 一轮另经中央 health 对来源 fail-closed,双层不绕。
    final nowMs0 = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    if (account.quotaUsedPercent == null || account.quotaStale(nowMs0)) {
      throw refuse('Dot 额度未知/过期,拒发(先确认额度已用 <85%)',
          ChannelErrorKind.unknown);
    }
    if (account.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
      throw refuse('Dot 额度已用 >=85%,加严拒发保号',
          ChannelErrorKind.quotaExhausted);
    }
    final ua = account.userAgent;
    if (ua != null &&
        ua.isNotEmpty &&
        (ua.length > 512 ||
            ua != ua.trim() ||
            ua.runes.any((r) => r < 0x20 || r == 0x7F || r > 0x7E))) {
      throw refuse('Dot UA 畸形(CRLF/控制/非 ASCII/超长),拒绝注入发送',
          ChannelErrorKind.unknown);
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw refuse('Dot prompt 为空或超长,拒绝发送',
          ChannelErrorKind.unknown);
    }
    // 门 epoch 复查(同 Hark blocker3):生产与注入 transport
    // 一律守门,无 Zone epoch 时捕获当前 epoch 逐阶段复查,
    // 测试缝不得成为绕门路径;开关默认关零出站拒发。
    final epoch0 =
        Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    bool gateFlipped() =>
        !AccountChannelGate.allows(AccountChannel.dot) ||
        AccountChannelGate.epoch != epoch0;
    if (gateFlipped()) {
      throw refuse('Dot 渠道门关闭/代际翻转,未提交拒发',
          ChannelErrorKind.unknown);
    }
    // onAccepted 恰一次;落盘失败中止上抛 submitted,不返回
    // 回复冒充成功(受理不可逆,绝不重发)。
    var acceptedFired = false;
    Future<void> fireAccepted({String partialText = ''}) async {
      if (onAccepted == null || acceptedFired) return;
      acceptedFired = true;
      try {
        await onAccepted();
      } catch (e) {
        throw DotSendException('Dot 已受理但 accepted 落盘失败,中止不重发: $e',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.unknown,
            partialText: partialText);
      }
    }

    if (transport == null) {
      // 生产协议未接线:不臆造 Calpico/Celsius 端点出站。
      throw refuse('DOT_PROTOCOL_NOT_WIRED:Dot 原生协议未接线,未提交拒发',
          ChannelErrorKind.protocolChanged);
    }
    final msgId = dotMsgId();
    final sentAtMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final DotNativeResult result;
    try {
      result =
          await transport(account, prompt: prompt, msgId: msgId, sentAtMs: sentAtMs);
    } on DotSendException catch (e) {
      if (e.outcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: e.partialText);
      }
      rethrow;
    } catch (e) {
      // 原生错误码带阶段前缀:PRE_=提交前,POST_=已提交,其余未知;
      // auth 字样只定 kind 不推断三态(同 Muse/Cue)。
      final s = e is PlatformException ? '${e.code} ${e.message ?? ''}' : '$e';
      final kind = ChannelFlow.classifyNativeError(s);
      final hasPost = RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(s);
      final hasPre = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(s);
      final outcome = hasPost
          ? TurnOutcome.submitted
          : hasPre
              ? TurnOutcome.notSubmitted
              : TurnOutcome.unknown;
      // POST_ 证据确认已提交才记受理;PRE/未知不触发。
      if (outcome == TurnOutcome.submitted) await fireAccepted();
      if (s.contains('DOT_NEEDS_AUTH') || s.contains('NEEDS_AUTH')) {
        throw DotSendException('Dot 登录已失效',
            outcome: outcome,
            kind: ChannelFlow.mergeKind(ChannelErrorKind.auth, kind));
      }
      throw DotSendException(
          outcome == TurnOutcome.notSubmitted
              ? 'Dot 提交前失败: $s'
              : 'Dot 发送失败(不重发): $s',
          outcome: outcome,
          kind: kind);
    }
    final text = result.text.trim();
    // ack 证据确认受理:先落盘 accepted,再判错误/终态/返回;
    // 无 ack 不触发(有文本也只如实返回,不冒充已受理落盘)。
    if (result.acked) await fireAccepted(partialText: text);
    final err = result.errorMessage?.trim() ?? '';
    if (err.isNotEmpty) {
      // 结果形错误与异常形同判阶段:无 ack 且 PRE_ 明示提交前
      // 失败不得冒充 submitted(会误停号/误判已受理);POST_/
      // ack/无阶段标记一律 submitted fail-closed 不重发。
      final hasPost = RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(err);
      final hasPre = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(err);
      var kind = ChannelFlow.classifyNativeError(err);
      if (err.contains('DOT_NEEDS_AUTH') || err.contains('NEEDS_AUTH')) {
        kind = ChannelFlow.mergeKind(ChannelErrorKind.auth, kind);
      }
      throw DotSendException(err,
          outcome: !result.acked && hasPre && !hasPost
              ? TurnOutcome.notSubmitted
              : TurnOutcome.submitted,
          kind: kind,
          partialText: text);
    }
    if (text.isEmpty) {
      throw DotSendException('Dot 未返回有效回复(已提交,不重发)',
          outcome: TurnOutcome.submitted);
    }
    if (!result.finished) {
      throw DotSendException('Dot 流未终态(截断)',
          outcome: TurnOutcome.submitted, partialText: text);
    }
    // 成功文本本身是受理证据:无 ack 也须恰一次落盘。
    await fireAccepted(partialText: text);
    // 在途门翻转:受理已先落盘(不可逆),回复按未知已提交
    // 上抛停号,不当正常成功返回(同 Cue/Muse)。
    if (gateFlipped()) {
      throw DotSendException('Dot 发送期间渠道门翻转,结果按未知已提交停号',
          outcome: TurnOutcome.unknown, partialText: text);
    }
    return text;
  }

  /// 完整一轮:门/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    DotTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
    OnAccepted? onAccepted,
  }) async {
    AccountChannelGate.require(AccountChannel.dot);
    // 生产协议未接线:选号/markUsed/相位占位前 fail-closed,
    // 不烧账号忙碌/间隔冒充一轮尝试(注入 transport 除外)。
    if (transport == null) {
      throw DotSendException('DOT_PROTOCOL_NOT_WIRED:Dot 原生协议未接线,未提交拒发',
          outcome: TurnOutcome.notSubmitted,
          kind: ChannelErrorKind.protocolChanged);
    }
    // epoch 入口冻结:选号/markUsed 期间门翻转(关后重开
    // epoch 已变)不得靠发送前重捕获新 epoch 洗白旧代际。
    final gateEpoch = AccountChannelGate.epoch;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.dot, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.dot,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw DotSendException('Dot 账号不可用(门关/冷却/忙/间隔/额度/未启用)',
          outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    var egressStarted = false;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified ||
          !account.authCookieExact) {
        throw DotSendException('Dot 登录未经 cookie 核实(用户自证),拒绝协议发送',
            outcome: TurnOutcome.notSubmitted);
      }
      if (account.proxyConfigured) {
        throw DotSendException('代理尚未接线:拒绝直连发送防出口泄漏',
            outcome: TurnOutcome.notSubmitted);
      }
      if (account.quotaUsedPercent == null || account.quotaStale(now)) {
        throw DotSendException('Dot 额度未知/过期,拒发保号',
            outcome: TurnOutcome.notSubmitted);
      }
      if (account.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
        throw DotSendException('Dot 额度已用 >=85%,加严拒发保号',
            outcome: TurnOutcome.notSubmitted);
      }
      final sharedEgress = accounts
          .where((a) => a.channel == AccountChannel.dot && a.enabled && !a.hasProxy)
          .length;
      if (sharedEgress > 1) {
        throw DotSendException('多个 Dot 号同 IP 出口无独立代理,加严拒发防关联',
            outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw DotSendException('Dot 启动被拦:${block.name}',
            outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken =
            await AntiBanPolicy.beginSendPhase(AccountChannel.dot, account.id);
      } catch (_) {
        throw DotSendException('发送相位占位/落盘失败,未提交拒发',
            outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw DotSendException('发送相位推进落盘失败,按未知停号不提交',
            outcome: TurnOutcome.unknown);
      }
      // 出站前 epoch 复查:入口后翻转(关/关后重开)一律
      // 未提交拒发,不以新 epoch 沿用旧选号快照续打。
      try {
        AccountChannelGate.requireEpoch(AccountChannel.dot, gateEpoch);
      } on AccountGateClosedException {
        throw DotSendException('发送前渠道门翻转,未提交拒发',
            outcome: TurnOutcome.notSubmitted);
      }
      egressStarted = true;
      final result = await runZoned(
          () => sendOnce(account, prompt,
              transport: transport, nowMs: now, onAccepted: onAccepted),
          zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw DotSendException('发送期间渠道门翻转,结果按未知已提交停号',
            outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw DotSendException('回复已得但相位清日志失败,按已提交停号不重发',
            outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on DotSendException catch (e) {
      final eff = egressStarted &&
              AccountChannelGate.epoch != gateEpoch &&
              e.outcome == TurnOutcome.notSubmitted
          ? DotSendException(e.message,
              outcome: TurnOutcome.unknown,
              kind: e.kind,
              partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind,
          originalError: eff, outcome: eff.outcome);
      if (phaseToken != null) {
        try {
          await AntiBanPolicy.endSendPhase(phaseToken,
              definite: eff.outcome != TurnOutcome.unknown);
        } catch (_) {}
      }
      throw eff;
    } catch (_) {
      if (phaseToken != null) {
        try {
          await AntiBanPolicy.endSendPhase(phaseToken,
              definite: !phaseSubmitting);
        } catch (_) {}
      }
      rethrow;
    } finally {
      AntiBanPolicy.endInFlight(reservation.token);
      try {
        await store.clearBusy(account, expectedBusyUntilMs: now + 660000);
      } catch (_) {}
      if (existingReservation == null) {
        AntiBanPolicy.releaseReservation(reservation.token);
      }
    }
  }
}

/// 注册 Dot 账号执行器:只认 verified(cookie 核实)账号,
/// 用户自证账号不注册;registry selectable 仍硬排除 dot,
/// 注册本身不放行派发。未联调实验性。
void registerDotExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.dot ||
        a.authSource != AuthSource.verified ||
        !a.authCookieExact) {
      continue;
    }
    // 未接线诚实面:capability supportsOnAccepted=false,
    // 注册不提供 sendWithAccepted,带 onAccepted 派发在
    // 执行器层 fail-closed,不冒充幂等接通。
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        channel: AccountChannel.dot,
        send: (prompt, {reservation}) => DotSender.sendWithAntiBan(
            store, a.id, prompt,
            existingReservation: reservation),
      ),
    );
  }
}
