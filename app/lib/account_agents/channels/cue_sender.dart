// Cue/Manus 渠道协议发送(逐渠道第二项,手写对照原版 protocol_cue.rs
// send_and_stream_reply_with_meta 逻辑,借方法不抄代码):
//   RPC agents.v1.AgentsService/ListAgentsV2 选 isManus 会话
//   (无则 InitManusAgent) -> Socket.IO WS(wss api.manus.im/socket.io/
//   EIO=4) CONNECT{token} -> join_session -> user_message
//   -> 流式 event 累加(chatDelta/chat/statusUpdate,ack 前/过期帧丢弃,
//      delta 去重,settled 后宽限收尾)。
// cookie/token 安全路径:全程只在原生侧解密注入
// (AccountProfileStoreBridge.cueSend:RPC+WS 均原生),Dart 只收
// WS 文本帧与会话 uid,永不接触 cookie/token 真值。
// 抗封:发送前 pickAndReserve 选号(冷却停轮/间隔/并发1/粘性),
// markUsed 持预留 token 落盘,错误经生产者冷却/NeedsAuth/协议变更;
// 代理未接线时配代理账号拒绝发送,绝不直连泄漏出口。
// TurnOutcome 三态:提交前失败=notSubmitted,写帧失败=unknown,
// 已提交无回复=submitted。cue 永不 DOM 回退(原版 group_execution
// 同规,ChannelFlow.fallbackStep 恒 null),失败只抛不降级重发。
// 诚实标注:未真机联调,实验性;附件/审批/媒体/额度未接。
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart' show MemberKind;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';

/// 原生一轮结果:frames 为 WS 文本帧原文(不含凭据)。
typedef CueNativeResult = ({String sessionUid, List<String> frames});

typedef CueTransport = Future<CueNativeResult> Function(
  AccountRecord account, {
  required String prompt,
  required String msgId,
  required int sentAtMs,
});

class CueSendException implements Exception {
  CueSendException(this.message, {required this.outcome, this.kind = ChannelErrorKind.unknown, this.partialText = ''});
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  final String partialText;
  @override
  String toString() => 'CueSendException($outcome,$kind): $message';
}

/// 原版 gen_cue_id22:22 位字母数字。
String cueId22() {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  final r = Random.secure();
  return List.generate(22, (_) => alphabet[r.nextInt(alphabet.length)]).join();
}

/// 流式累加器(对照原版 CueStreamAccumulator):ack 前与发送前
/// 2 秒以上的旧帧丢弃,delta 按 id 去重,chat 全文覆盖 delta 流。
class CueStreamAccumulator {
  CueStreamAccumulator({required this.expectedUserMsgId, required this.sendStartedMs});

  final String expectedUserMsgId;
  final int sendStartedMs;
  final _streams = <String, String>{};
  final _order = <String>[];
  final _seenDeltas = <String>{};
  bool userMsgAcked = false;
  int? _ackTs;
  bool seenRunning = false;
  bool settled = false;
  // ack 前到达的 assistant 帧缓冲:ack 到达后按序重放,不丢 delta;
  // 历史帧靠 stale 时间窗过滤,重放不再用 ack 时刻误杀先到帧。
  final _preAck = <Map<String, dynamic>>[];
  bool _replaying = false;
  String? errorMsg;
  ChannelErrorKind? structuredKind;
  // 帧数/字节上限在 sid 核实前计数:他会话帧洪泛也计入,超限
  // fail-closed 记协议错误并停收,不靠 sid 过滤后才防洪。
  // 字节帽与原生收帧 8MiB 同表;帧数帽防小帧洪泛拖死累加器。
  static const maxFrames = 10000;
  static const maxBytes = 8 * 1024 * 1024;
  int _framesSeen = 0;
  int _bytesSeen = 0;
  bool capExceeded = false;
  bool _countFrame(int bytes) {
    if (capExceeded) return false;
    _framesSeen++;
    _bytesSeen += bytes;
    if (_framesSeen > maxFrames || _bytesSeen > maxBytes) {
      capExceeded = true;
      _noteStructured({'type': 'error', 'message': 'protocol frame cap'});
      return false;
    }
    return true;
  }

  void _noteStructured(Map<String, dynamic> m) {
    // 终态成功吸收:settled 后迟到/陈旧错误帧不得改写已完成
    // 结果的结构分类(与 errorMsg 吸收同规)。
    if (_terminalSuccess) return;
    final k = ChannelFlow.structuredErrorKind(m);
    if (k != null) structuredKind = structuredKind == null ? k : ChannelFlow.mergeKind(structuredKind!, k);
  }

  // sid 别名字段:sessionId/sessionUid/session_id 任一非空须与
  // 会话 uid 一致;多别名取值冲突(或别名非标量)判协议错误,
  // 不取其一冒充本会话。socket 连接 id(sid)不是会话别名,不认。
  static const _sidKeys = ['sessionId', 'sessionUid', 'session_id'];
  static Set<String> _sidValues(Map m) => {
        for (final k in _sidKeys)
          if (m[k] != null && '${m[k]}'.trim().isNotEmpty) '${m[k]}'.trim(),
      };
  static bool _sidMalformed(Map m) =>
      _sidKeys.any((k) => m[k] is Map || m[k] is List);

  String get combinedText =>
      _order.map((id) => (_streams[id] ?? '').trim()).where((s) => s.isNotEmpty).join('\n\n');

  /// 吃一帧 Socket.IO 文本;非 message 事件忽略。
  void pushTextFrame(String frame, String sessionUid) {
    // 上限先于信封/sid 核实计数:畸形/他会话帧洪泛同样封顶。
    if (!_countFrame(frame.length)) return;
    if (!frame.startsWith('42')) return;
    final start = frame.indexOf('[');
    if (start < 0) {
      // 信封畸形不静默丢:42 帧无数组载荷记协议错误。
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      return;
    }
    Object? decoded;
    try {
      decoded = jsonDecode(frame.substring(start));
    } catch (_) {
      if (frame.contains('"message"') && !_terminalSuccess) {
        _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      }
      return;
    }
    if (decoded is! List || decoded.isEmpty) {
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      return;
    }
    if (decoded[0] != 'message') return; // 他 Socket.IO 事件良性忽略
    if (decoded.length < 2 || decoded[1] is! Map) {
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      return;
    }
    _pushFrame((decoded[1] as Map).cast<String, dynamic>(), sessionUid);
  }

  bool get _terminalSuccess => settled && errorMsg == null && _streams.isNotEmpty;

  // 时间戳归一:真实 epoch 场景下秒级 ts 转毫秒,不被陈旧窗误杀。
  int? _tsMs(Object? raw) {
    final v = raw is num ? raw.toInt() : int.tryParse('${raw ?? ''}');
    if (v == null) return null;
    return sendStartedMs > 100000000000 && v > 1000000000 && v < 100000000000 ? v * 1000 : v;
  }

  int _notifyItemsSeen = 0;

  void pushFrame(Map<String, dynamic> obj, String sessionUid, {int depth = 0}) {
    if (!_countFrame(0)) return;
    _pushFrame(obj, sessionUid, depth: depth);
  }

  bool _isStaleTs(int? ts) => ts != null && ts < sendStartedMs - 2000;

  void _pushFrame(Map<String, dynamic> obj, String sessionUid, {int depth = 0}) {
    // 空 uid 不认任意会话帧:无从核实归属的帧一律 fail-closed
    // 记协议错误,不采信其文本/错误冒充本轮(错误路径据此判
    // submitted+protocolChanged,不降 PRE)。
    if (sessionUid.trim().isEmpty) {
      _noteStructured({'type': 'error', 'message': 'protocol empty session uid'});
      return;
    }
    // sid 别名先核再记深度/结构:他会话深嵌套帧不污染本轮分类;
    // 别名冲突判协议,不取与 uid 相同的一个别名放行。
    final sids = _sidValues(obj);
    if (_sidMalformed(obj) || sids.length > 1) {
      _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
      return;
    }
    if (sids.isNotEmpty && sids.single != sessionUid.trim()) return;
    // 终态吸收:错误已 settled 后迟到帧不得 unset/覆盖终态
    // (sid 已核,他会话帧不污染结构分类);陈旧帧连分类都不改写。
    if (settled && errorMsg != null) {
      final ev0 = obj['event'];
      final ts = _tsMs(obj['timestamp'] ?? obj['ts'] ?? obj['createdAt'] ??
          (ev0 is Map ? ev0['timestamp'] : null));
      if (!_isStaleTs(ts)) _noteStructured(obj);
      return;
    }
    final topType = obj['type']?.toString() ?? '';
    if (topType == 'agent_error') {
      // 历史错误同过相序:带时间戳且早于发送窗的顶层错误不误停本轮;
      // settled 成功后迟到错误吸收,不覆盖已完成回复。
      final ts = _tsMs(obj['timestamp'] ?? obj['ts'] ?? obj['createdAt']);
      if (ts != null && ts < sendStartedMs - 2000) return;
      if (_terminalSuccess) { _noteStructured(obj); return; }
      _noteStructured(obj);
      final msg = (obj['message']?.toString() ?? 'Cue Agent 返回错误').trim();
      if (msg.isNotEmpty) errorMsg = msg;
      settled = true;
      return;
    }
    if (topType != 'event') { _noteStructured(obj); return; }
    final ev = obj['event'];
    if (ev is! Map) {
      // 信封结构丢弃不静默:event 非对象记协议错误。
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      return;
    }
    final evMap = ev.cast<String, dynamic>();
    // 嵌套 sid 别名:内层别名冲突判协议,与会话不符即拒,空别名
    // 不掩盖外层不符。核实前不 note 外层:他会话 inner 不污染。
    final evSids = _sidValues(evMap);
    if (_sidMalformed(evMap) || evSids.length > 1 ||
        (sids.isNotEmpty && evSids.isNotEmpty && sids.single != evSids.single)) {
      _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
      return;
    }
    if (evSids.isNotEmpty && evSids.single != sessionUid.trim()) return;
    // 深度帽在 sid 核实后:超深记协议错误,防畸形帧栈溢出。
    if (depth > 4) { _noteStructured({'type': 'error', 'message': 'protocol depth'}); return; }
    if (evMap['type'] == 'eventsNotifyEventsAfter') {
      // notify 帧不 note 外层(全嵌套含他会话 item);只在逐 item
      // sid 过滤后由 _pushSingle/递归 note 本会话 inner。
      final arr = evMap['events'] ?? evMap['items'];
      if (arr is! List) {
        if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
        return;
      }
      {
        // 数量帽不静默截断:超 200 记协议错误(终态帧可能被截),
        // 总量帽防多帧累计拖死;只处理帽内 item。
        if (arr.length > 200 && !_terminalSuccess) {
          _noteStructured({'type': 'error', 'message': 'protocol notify cap'});
        }
        for (final item in arr.take(200)) {
          if (++_notifyItemsSeen > 2000) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol notify cap'});
            break;
          }
          if (item is! Map) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            continue;
          }
          if (item.containsKey('event') && item['event'] is! Map) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            continue;
          }
          final inner = item['event'] is Map ? (item['event'] as Map).cast<String, dynamic>() : item.cast<String, dynamic>();
          // item/inner 两层别名合并核查:任一层冲突或两层取值不一
          // 判协议,不取 inner 覆盖 item 冒充本会话。
          final itemSids = {..._sidValues(item), ..._sidValues(inner)};
          if (_sidMalformed(item) || _sidMalformed(inner) || itemSids.length > 1) {
            _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
            continue;
          }
          final isid = itemSids.isEmpty ? '' : itemSids.single;
          if (isid.isNotEmpty && isid != sessionUid.trim()) continue;
          if (inner['type'] == 'eventsNotifyEventsAfter') {
            _pushFrame({'type': 'event', 'sessionId': isid, 'event': inner}, sessionUid, depth: depth + 1);
          } else {
            _pushSingle(inner);
          }
        }
      }
      return;
    }
    _noteStructured(obj);
    _pushSingle(evMap);
  }

  bool get _awaitingAck => !userMsgAcked;

  void _pushSingle(Map<String, dynamic> ev) {
    final type = ev['type']?.toString() ?? '';
    final ts = _tsMs(ev['timestamp']);
    final stale = _isStaleTs(ts);
    // 终态吸收(含 notify 内帧):陈旧帧不改写结果/分类,新鲜迟到
    // 错误只合并分类不 unset 终态。
    if (settled && errorMsg != null) {
      if (!stale) _noteStructured(ev);
      return;
    }
    final beforeAck = _ackTs != null && ts != null && ts < _ackTs!;
    if (stale || beforeAck) return; // 历史/ack前帧不复活
    final isUserChat = type == 'chat' && ev['sender']?.toString() == 'user';
    if (!isUserChat) _noteStructured(ev); // 用户回显结构字段不污染分类
    if (_awaitingAck && !_replaying) {
      // ack 前帧缓冲重放:assistant delta/全文/状态先存,ack 后按序应用;
      // 错误帧同过相序也缓冲(ack 永不到时 finish 兜底),不抢先终态。
      final isAckChat = type == 'chat' && ev['sender']?.toString() == 'user';
      final isError = type == 'agent_error' ||
          (type == 'statusUpdate' && ev['agentStatus']?.toString() == 'error');
      if (!isAckChat && !isError) {
        // ack 前缓冲帽:超量记协议错误不无限积压。
        if (_preAck.length >= 200) {
          _noteStructured({'type': 'error', 'message': 'protocol preack cap'});
          return;
        }
        _preAck.add(ev);
        return;
      }
    }
    if (ev['type'] == 'agent_error') {
      if (_terminalSuccess) return; // settled 吸收迟到错误
      errorMsg ??= (ev['message']?.toString() ?? 'Cue Agent 返回错误'); settled = true; return;
    }
    switch (type) {
      case 'chatDelta':
        if (_awaitingAck || stale || beforeAck) return;
        if ((ev['sender']?.toString() ?? 'assistant') != 'assistant') return;
        final rawChunk = ev['delta'] is Map ? (ev['delta'] as Map)['content'] : null;
        final chunk = rawChunk is String ? rawChunk : '';
        if (chunk.isEmpty) return;
        final target = ev['targetEventId']?.toString() ?? '_default';
        if (target == expectedUserMsgId) return; // 增量毒:指向用户消息的 delta 不入回复流
        final deltaId = ev['id']?.toString() ?? '';
        final dedupKey = deltaId.isNotEmpty ? deltaId : (ts != null ? '$target|$ts|$chunk' : '');
        if (dedupKey.isNotEmpty && !_seenDeltas.add(dedupKey)) return;
        seenRunning = true;
        if (!_terminalSuccess) settled = false; // settled 后宽限收 delta 不 unset
        if (!_streams.containsKey(target)) _order.add(target);
        _streams[target] = (_streams[target] ?? '') + chunk;
      case 'chat':
        final sender = ev['sender']?.toString() ?? '';
        if (sender == 'user') {
          if (ev['id']?.toString() == expectedUserMsgId && !userMsgAcked) {
            userMsgAcked = true;
            _ackTs = ts;
            final buffered = List.of(_preAck);
            _preAck.clear();
            _replaying = true;
            try { for (final b in buffered) { _pushSingle(b); } } finally { _replaying = false; }
          }
          return;
        }
        if (_awaitingAck || stale || beforeAck || sender != 'assistant') return;
        if (ev['noRender'] == true || ev['userCanceled'] == true || ev['fromSnapshot'] == true) return;
        final msgId = ev['id']?.toString() ?? '_default';
        final content = _extractContent(ev);
        if (content.isNotEmpty) {
          seenRunning = true;
          if (!_terminalSuccess) settled = false; // settled 后宽限收全文不 unset
          // 全文覆盖 delta 流:同文/前缀流删除防双份;晚到短全文
          // 不回滚已累加的长流(晚覆截断)。
          for (final k in _streams.keys.toList()) { if (k != msgId && content.startsWith(_streams[k]!)) { _streams.remove(k); _order.remove(k); } }
          if (!_streams.containsKey(msgId)) _order.add(msgId);
          final existingStream = _streams[msgId] ?? '';
          if (content.length >= existingStream.length || content.startsWith(existingStream)) {
            _streams[msgId] = content;
          }
        }
        final errType = ev['errorType']?.toString().trim() ?? '';
        if (errType.isNotEmpty && !_terminalSuccess) errorMsg ??= 'Cue 响应异常: $errType';
      case 'statusUpdate':
        if (stale || ev['fromSnapshot'] == true) return;
        final st = ev['agentStatus']?.toString() ?? '';
        if (const {'running', 'thinking', 'working', 'pending'}.contains(st)) {
          seenRunning = true;
          if (!_terminalSuccess) settled = false;
        } else if (st == 'error') {
          if (beforeAck || _terminalSuccess) return; // settled 吸收迟到错误状态
          final desc = (ev['description']?.toString() ?? 'Cue 任务运行出错').trim();
          if (desc.isNotEmpty) errorMsg = desc;
          settled = true;
        } else if (st == 'stopped') {
          if (beforeAck) return;
          if (seenRunning || userMsgAcked || _streams.isNotEmpty) { settled = true; } // stopped 不清已有错误,不掩盖停号
        }
    }
  }

  /// 流结束兜底:ack 永不到时只重放缓冲的错误帧定终态
  /// (delta/全文无 ack 不认,防历史回复冒充本轮)。
  void finish() {
    if (userMsgAcked || _preAck.isEmpty) { _preAck.clear(); return; }
    final buffered = List.of(_preAck);
    _preAck.clear();
    _replaying = true;
    // 临时置 acked 让错误帧过相序,重放后恢复真实 ack 状态。
    userMsgAcked = true;
    try {
      for (final b in buffered) {
        final t = b['type']?.toString();
        if (t == 'agent_error' ||
            (t == 'statusUpdate' && b['agentStatus']?.toString() == 'error')) {
          _pushSingle(b);
        }
      }
    } finally {
      _replaying = false;
      userMsgAcked = false;
    }
  }

  static String _extractContent(Map<String, dynamic> ev) {
    final raw = ev['content']?.toString() ?? '';
    if (raw.isNotEmpty) return raw;
    final arr = ev['contents'];
    if (arr is List) {
      final parts = <String>[];
      for (final item in arr) {
        if (item is! Map || item['noRender'] == true) continue;
        final v = (item['value'] ?? item['text'])?.toString().trim() ?? '';
        if (v.isNotEmpty) parts.add(v);
      }
      return parts.join('\n');
    }
    return '';
  }
}

abstract final class CueSender {
  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    CueTransport? transport,
    int? nowMs,
  }) async {
    ChannelFlow.requireVerifiedSend(account);
    final t = transport ?? AccountProfileStoreBridge.cueSend;
    final msgId = cueId22();
    final sentAtMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final CueNativeResult result;
    try {
      result = await t(account, prompt: prompt, msgId: msgId, sentAtMs: sentAtMs);
    } on CueSendException {
      rethrow;
    } catch (e) {
      // 原生错误码带阶段前缀:PRE_=提交前,POST_=已提交,其余未知。
      final s = e is PlatformException ? e.code : '$e';
      final kind = ChannelFlow.classifyNativeError(s);
      var partial = '';
      ChannelErrorKind? structured;
      var partialEvidence = false;
      if (e is PlatformException && e.details is String) {
        // details 为帧原文:任一非空碎片(哪怕截断不可解析/无
        // message 字样)都是已收流证据,判 submitted 不判 PRE。
        partialEvidence = (e.details as String).trim().isNotEmpty;
        final acc = CueStreamAccumulator(expectedUserMsgId: msgId, sendStartedMs: sentAtMs);
        for (final frame in (e.details as String).split('\n')) {
          if (acc.capExceeded) break;
          if (frame.isNotEmpty) acc.pushTextFrame(frame, '');
        }
        acc.finish();
        // 空 uid 不认任意会话帧文本:partial 恒空,只留证据定三态。
        partial = acc.combinedText;
        structured = acc.structuredKind;
      }
      // 相位:POST_/部分碎片/结构错误证据即已提交;PRE_ 仅无证据
      // 确认未提交;auth 字样只定 kind 不推断三态。碎片不可核实
      // 归属时 kind 至少 protocolChanged,不降 network 放行。
      final hasPost = RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(s);
      final hasPre = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(s);
      final outcome = hasPost || partialEvidence || partial.isNotEmpty || structured != null
          ? TurnOutcome.submitted
          : hasPre
              ? TurnOutcome.notSubmitted
              : TurnOutcome.unknown;
      var mergedKind = structured == null ? kind : ChannelFlow.mergeKind(kind, structured);
      if (partialEvidence) {
        mergedKind = ChannelFlow.mergeKind(mergedKind, ChannelErrorKind.protocolChanged);
      }
      if (s.contains('CUE_NEEDS_AUTH')) {
        throw CueSendException('Cue 登录已失效', outcome: outcome,
            kind: ChannelFlow.mergeKind(ChannelErrorKind.auth, mergedKind), partialText: partial);
      }
      throw CueSendException(
          outcome == TurnOutcome.notSubmitted ? 'Cue 提交前失败: $s' : 'Cue 发送失败(不重发): $s',
          outcome: outcome, kind: mergedKind, partialText: partial);
    }
    // 会话 uid 空:帧 sid 无从核实,任意会话帧不得认作本轮回复。
    if (result.sessionUid.trim().isEmpty) {
      throw CueSendException('Cue 原生未回会话 uid(已提交,不重发)',
          outcome: TurnOutcome.submitted, kind: ChannelErrorKind.protocolChanged);
    }
    final acc = CueStreamAccumulator(expectedUserMsgId: msgId, sendStartedMs: sentAtMs);
    for (final frame in result.frames) {
      if (acc.capExceeded) break; // 超限停收,不逐帧空转洪泛列表
      acc.pushTextFrame(frame, result.sessionUid);
    }
    acc.finish();
    final text = acc.combinedText;
    // 部分文本+错误帧(429/风控/封禁):不得当成功掩盖停号,
    // 抛错带部分文本,生产者落盘冷却。
    final errKind = acc.structuredKind == null ? ChannelFlow.classifyNativeError(acc.errorMsg ?? '') : ChannelFlow.mergeKind(ChannelFlow.classifyNativeError(acc.errorMsg ?? ''), acc.structuredKind!);
    if (acc.errorMsg != null || acc.structuredKind != null) {
      // 部分分类:有错误帧即终态抛错带部分文本,network 类也不当成功。
      throw CueSendException(acc.errorMsg ?? 'Cue 结构化错误体', outcome: TurnOutcome.submitted, kind: errKind, partialText: text);
    }
    if (!acc.settled && text.isNotEmpty) {
      throw CueSendException('Cue 流未终态(截断)', outcome: TurnOutcome.submitted, partialText: text);
    }
    if (text.isEmpty) {
      // 已提交但无有效回复:cue 永不 DOM 回退,只如实抛。
      throw CueSendException(
        acc.errorMsg ?? 'Cue 未返回有效回复(已提交,不重发)',
        outcome: TurnOutcome.submitted,
        kind: ChannelFlow.classifyNativeError(acc.errorMsg ?? ''),
      );
    }
    return text;
  }

  /// 完整一轮:门/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    CueTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
  }) async {
    AccountChannelGate.require(AccountChannel.cue);
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.cue, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.cue,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw CueSendException('Cue 账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    var gateEpoch = AccountChannelGate.epoch;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw CueSendException('Cue 登录未经 cookie 核实(用户自证),拒绝协议发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.hasProxy) {
        throw CueSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw CueSendException('Cue 启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(AccountChannel.cue, account.id);
      } catch (_) {
        throw CueSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw CueSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      gateEpoch = AccountChannelGate.epoch;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw CueSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw CueSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on CueSendException catch (e) {
      final eff = AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
          ? CueSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind, partialText: e.partialText)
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

/// 注册 cue 账号执行器:只认 verified(cookie 核实)账号,
/// 用户自证账号不注册、selectable 恒 false。未联调实验性。
void registerCueExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.cue || a.authSource != AuthSource.verified || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        send: (prompt, {reservation}) => CueSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
      ),
    );
  }
}
