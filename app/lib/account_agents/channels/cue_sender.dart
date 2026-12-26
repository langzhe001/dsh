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
  // ack 前到达的 assistant 帧缓冲:ack 到达后按 ts 排序合并重放,
  // 不丢 ts<ack 的先到 delta/终态;错误帧同样延迟到 ack 后判定
  // (或 finish 兜底),不抢先终态。历史帧靠 stale 时间窗+标记过滤。
  // stop 分类入缓冲时算一次缓存:满缓冲逐出扫描只读布尔,
  // 不对 2000 帧逐帧重跑结构分类(漏洪扫 CPU 有界)。
  final _preAck = <({Map<String, dynamic> ev, Map<String, dynamic>? outer, bool sidVerified, int seq, bool stop, String sessionUid, bool requireSid})>[];
  int _preAckSeq = 0;
  bool _replaying = false;

  static bool _isTerminalEv(Map<String, dynamic> ev) =>
      ev['type'] == 'agent_error' ||
      (ev['type'] == 'statusUpdate' &&
          const {'error', 'stopped'}.contains(ev['agentStatus']?.toString()));

  // 结构停号帧(验证码/风控/额度等):逐出/丢弃前先记其分类,
  // 不得被缓冲帽静默吞掉降成成功或普通协议。
  bool _isStopEv(Map<String, dynamic> ev, Map<String, dynamic>? outer) =>
      _isTerminalEv(ev) ||
      ChannelFlow.structuredErrorKind(ev) != null ||
      (outer != null && ChannelFlow.structuredErrorKind(outer) != null);

  void _noteDroppedPreAck(Map<String, dynamic> ev, Map<String, dynamic>? outer) {
    if (outer != null) _noteStructured(outer);
    _noteStructured(ev);
    _noteStructured({'type': 'error', 'message': 'protocol preack cap'});
  }

  // ack 前缓冲帽与 notify 总量同量级:200 帽会截断先到长流
  // delta 冒充完整成功;2000 仍受帧数/字节总帽约束。
  static const _preAckCap = 2000;

  void _bufferPreAck(Map<String, dynamic> ev, Map<String, dynamic>? outer,
      bool sidVerified,
      {String sessionUid = '', bool requireSid = false}) {
    final newStop = _isStopEv(ev, outer) || _isTerminalEv(ev);
    if (_preAck.length >= _preAckCap) {
      // 逐出序:先逐重放时本就会丢的帧(指向用户消息的 delta/
      // 非 assistant 增量/无 sid 终态),再逐最旧非终态非停号帧;
      // 逐出真成功帧必记截断协议错误,不静默截成功。终态/停号
      // 帧永不被逐;新帧被丢同样记其结构分类(验证码不丢停)。
      bool disposable(({Map<String, dynamic> ev, Map<String, dynamic>? outer, bool sidVerified, int seq, bool stop, String sessionUid, bool requireSid}) e) {
        // 一次性不变式:结构停号/终态帧永不算可逐帧——哪怕它
        // 伪装成指向用户消息的 delta/非 assistant 增量/无 sid
        // 终态,逐出即静默丢停号证据冒充成功。停号帧只能靠
        // 重放/finish 定类,或在无处可逐时由新帧丢弃记分类。
        if (e.stop) return false; // 缓存分类,不重扫
        final t = e.ev['type']?.toString() ?? '';
        if (t == 'chatDelta' &&
            (e.ev['targetEventId']?.toString() == expectedUserMsgId ||
                (e.ev['sender']?.toString() ?? e.ev['role']?.toString() ?? 'assistant') != 'assistant')) {
          return true;
        }
        return false;
      }
      var idx = _preAck.indexWhere(disposable);
      if (idx < 0 && newStop) {
        idx = _preAck.indexWhere((e) => !e.stop);
      }
      if (idx >= 0) {
        final dropped = _preAck.removeAt(idx);
        if (!disposable(dropped)) {
          _noteDroppedPreAck(dropped.ev, dropped.outer);
        } else {
          // 可逐帧被逐也留分类痕:结构字段照记(无结构即无痕),
          // 不给任何逐出路径留静默吞停号的口子。
          if (dropped.outer != null) _noteStructured(dropped.outer!);
          _noteStructured(dropped.ev);
        }
      } else {
        _noteDroppedPreAck(ev, outer);
        return;
      }
    }
    _preAck.add((ev: ev, outer: outer, sidVerified: sidVerified, seq: _preAckSeq++, stop: newStop, sessionUid: sessionUid, requireSid: requireSid));
  }

  // 历史/重放标记:delta/chat/status/错误/结构帧任一层带标记
  // 不入本轮(notify 历史增量重放防冒充);标记值 true/'true'/1/
  // 'yes' 同认,不靠布尔形态绕过。强标记键(history/replay 等)
  // 的非良性字符串/非空容器/非零数同认(history:{...}、
  // replay:'<id>' 形不绕过);嵌套父层(parent/meta/source 等)
  // 里的标记与 type/kind='history' 同认,父历史不因只查本层漏。
  static String _normKey(Object? k) =>
      '$k'.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');

  static bool _historyMarked(Map<String, dynamic> ev) {
    // 迭代深扫(父链 13 层以上同认):camelCase 键归一后含
    // history/replay/snapshot、list 值(tags/flags/labels)含
    // 历史词或标记对象、嵌套任意层标记一律认;节点帽防洪,
    // 超帽 fail-closed 认标记不放行冒充。
    bool truthy(Object? v) =>
        v == true ||
        (v is num && v != 0) ||
        (v is String &&
            const {'true', 'yes', '1', 'on', 'y'}
                .contains(v.trim().toLowerCase()));
    bool benign(Object? v) =>
        v == null ||
        v == false ||
        (v is num && v == 0) ||
        (v is Map && v.isEmpty) ||
        (v is List && v.isEmpty) ||
        (v is String &&
            const {'', 'false', 'no', '0', 'none', 'off', 'null', 'live',
              'fresh', 'new', 'current', 'nocache', 'no-cache'}
                .contains(v.trim().toLowerCase()));
    bool historyWord(Object? v) {
      if (v is! String) return false;
      final camel = v.replaceAllMapped(
          RegExp(r'([a-z0-9])([A-Z])'), (m) => '${m[1]} ${m[2]}');
      final toks = camel
          .toLowerCase()
          .replaceAll(RegExp(r'[^a-z]+'), ' ')
          .split(' ')
          .toSet();
      if (toks.intersection(const {
        'history', 'historical', 'replay', 'replayed', 'snapshot',
        'cache', 'cached', 'archive', 'archived',
      }).isNotEmpty) {
        return true;
      }
      final n = _normKey(v);
      return n.contains('history') || n.contains('replay') ||
          n.contains('snapshot') || n.contains('archived');
    }

    const wordKeys = {
      'source', 'kind', 'origin', 'channel', 'mode', 'visibility',
      'provenance', 'delivery', 'phase', 'type', 'status', 'state',
      'tag', 'tags', 'flag', 'flags', 'label', 'labels', 'category',
      'categories',
    };
    var nodes = 0;
    final stack = <Object?>[ev];
    while (stack.isNotEmpty) {
      if (++nodes > 20000) return true;
      final cur = stack.removeLast();
      if (cur is Map) {
        for (final e in cur.entries) {
          final nk = _normKey(e.key);
          final v = e.value;
          final strongKey = (nk.contains('history') ||
                  nk.contains('historical') ||
                  nk.contains('replay') ||
                  nk.contains('snapshot')) &&
              !nk.endsWith('length') &&
              !nk.endsWith('count') &&
              !nk.endsWith('size') &&
              !nk.endsWith('total');
          if (strongKey && !benign(v)) return true;
          final weakKey = (nk.contains('cache') ||
                  nk.contains('archive') ||
                  nk == 'norender' ||
                  nk == 'usercanceled' ||
                  nk == 'usercancelled') &&
              nk != 'cachecontrol' &&
              nk != 'cachekey';
          if (weakKey && (truthy(v) || historyWord(v) ||
              ((nk.contains('archivedat') || nk.contains('cachedat') ||
                      nk.contains('fromcache') || nk.contains('iscached')) &&
                  !benign(v)))) {
            return true;
          }
          if (wordKeys.contains(nk)) {
            if (historyWord(v)) return true;
            // 嵌套 list 标记表(tags:[[history]])同样认。
            final flat = <Object?>[v];
            var flatNodes = 0;
            while (flat.isNotEmpty && ++flatNodes <= 256) {
              final fv = flat.removeLast();
              if (historyWord(fv)) return true;
              if (fv is List) flat.addAll(fv);
            }
          }
          if (v is Map || v is List) stack.add(v);
        }
      } else if (cur is List) {
        for (final v in cur) {
          if (v is Map || v is List) stack.add(v);
        }
      }
    }
    return false;
  }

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
  static const _sidKeys = ['sessionId', 'sessionUid', 'session_id', 'sessionID', 'session_uid'];
  // sid 别名归一集:camel/snake/大小写/conversation/chatSession
  // 等变体同认,不靠别名形态冒充本会话(socket sid 非会话别名)。
  static const _sidNormKeys = {
    'sessionid', 'sessionuid', 'conversationid', 'conversationuid',
    'chatsessionid', 'agentsessionid', 'sessionkey',
  };
  static bool _isSidKey(Object? k) => _sidNormKeys.contains(_normKey(k));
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
    if (raw is String) {
      final t = raw.trim();
      // ISO8601 旧 ts 同认陈旧,不因非整数形态绕过时间窗。
      final iso = DateTime.tryParse(t);
      if (iso != null && (t.contains('T') || t.contains('-'))) {
        return iso.millisecondsSinceEpoch;
      }
    }
    final d = raw is num ? raw.toDouble() : double.tryParse('${raw ?? ''}');
    if (d == null || !d.isFinite) return null;
    var v = d.toInt();
    if (sendStartedMs > 100000000000) {
      // 秒/微秒/纳秒 epoch 归一毫秒,旧 ts 不靠单位形态绕窗。
      if (v > 1000000000 && v < 100000000000) v = v * 1000;
      while (v > 100000000000000) {
        v = v ~/ 1000;
      }
    }
    return v;
  }

  static const _tsNormKeys = {
    'timestamp', 'ts', 'createdat', 'created', 'createdtime',
    'eventtime', 'eventtimestamp', 'sentat', 'sendtime', 'time',
    'date', 'datetime', 'timestampms', 'tsms', 'timems', 'epoch',
    'epochms', 'updatedat', 'occurredat', 'emittedat',
  };

  // 嵌套 sid/ts 全扫:delta/meta/parent/envelope/wrapper/origin
  // 等任意层别名与旧 ts 同认;skipKeys 子树(notify 兄弟 item)
  // 不扫,防他会话兄弟污染本帧。节点帽超限 fail-closed 标记。
  ({Set<String> sids, bool malformed, int? earliestTs, bool overflow})
      _scanSidTs(Object? root, {Set<String> skipKeys = const {}}) {
    final sids = <String>{};
    var malformed = false;
    int? earliest;
    var nodes = 0;
    final stack = <Object?>[root];
    while (stack.isNotEmpty) {
      if (++nodes > 20000) {
        return (sids: sids, malformed: true, earliestTs: earliest, overflow: true);
      }
      final cur = stack.removeLast();
      if (cur is Map) {
        for (final e in cur.entries) {
          final nk = _normKey(e.key);
          if (skipKeys.contains(nk)) continue;
          if (_isSidKey(e.key)) {
            if (e.value is Map || e.value is List) {
              malformed = true;
            } else if (e.value != null && '${e.value}'.trim().isNotEmpty) {
              sids.add('${e.value}'.trim());
            }
          }
          if (_tsNormKeys.contains(nk)) {
            final v = _tsMs(e.value);
            if (v != null && (earliest == null || v < earliest)) {
              earliest = v;
            }
          }
          if (e.value is Map || e.value is List) stack.add(e.value);
        }
      } else if (cur is List) {
        for (final v in cur) {
          if (v is Map || v is List) stack.add(v);
        }
      }
    }
    return (sids: sids, malformed: malformed, earliestTs: earliest, overflow: false);
  }

  int? _evTs(Map<String, dynamic> ev, Map<String, dynamic>? outer) {
    // ev/outer 任意嵌套层旧 ts 即陈旧:取最早 present 值判定,
    // 信封/父层旧 ts 不因 inner 无 ts 漏过。
    final a = _scanSidTs(ev).earliestTs;
    final b = outer == null
        ? null
        : _scanSidTs(outer, skipKeys: const {'event', 'events', 'items'})
            .earliestTs;
    if (a == null) return b;
    if (b == null) return a;
    return a < b ? a : b;
  }

  int _notifyItemsSeen = 0;

  void pushFrame(Map<String, dynamic> obj, String sessionUid, {int depth = 0}) {
    // 直调帧同样计字节(迭代估算封顶):大 map 洪泛不绕字节帽。
    var bytes = 0;
    final stack = <Object?>[obj];
    while (stack.isNotEmpty && bytes <= maxBytes) {
      final v = stack.removeLast();
      if (v is Map) {
        bytes += 2;
        for (final e in v.entries) {
          bytes += '${e.key}'.length + 4;
          stack.add(e.value);
        }
      } else if (v is List) {
        bytes += 2;
        stack.addAll(v);
      } else if (v is String) {
        bytes += v.length + 2;
      } else {
        bytes += 8;
      }
    }
    if (!_countFrame(bytes)) return;
    _pushFrame(obj, sessionUid, depth: depth);
  }

  bool _isStaleTs(int? ts) => ts != null && ts < sendStartedMs - 2000;

  // 信封层结构错误(error_code:429/captcha 等)不随 events 载荷
  // 被丢:浅拷贝去掉载荷键后分类,嵌套 notify 同判;陈旧信封
  // ts 的旧错误不误停本轮。
  void _noteEnvelope(Map<String, dynamic> m, Set<String> dropKeys) {
    if (_isStaleTs(_evTs(m, null))) return;
    final shallow = <String, dynamic>{
      for (final e in m.entries)
        if (!dropKeys.contains(e.key)) e.key: e.value,
    };
    const benignKeys = {'type', ..._sidKeys};
    if (shallow.keys.any((k) => !benignKeys.contains(k))) {
      _noteStructured(shallow);
    }
  }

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
    // 外层嵌套(meta/parent/envelope) sid 别名同核,event 子树
    // 另核、notify 兄弟 item 不扫。
    final outerScan =
        _scanSidTs(obj, skipKeys: const {'event', 'events', 'items'});
    final sids = outerScan.sids;
    if (outerScan.malformed || sids.length > 1) {
      _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
      return;
    }
    if (sids.isNotEmpty && sids.single != sessionUid.trim()) return;
    // 终态吸收:错误已 settled 后迟到帧不得 unset/覆盖终态
    // (sid 已核,他会话帧不污染结构分类);陈旧帧连分类都不改写。
    if (settled && errorMsg != null) {
      final ts = _scanSidTs(obj, skipKeys: const {'events', 'items'})
          .earliestTs;
      if (!_isStaleTs(ts)) _noteStructured(obj);
      return;
    }
    final topType = obj['type']?.toString() ?? '';
    if (topType == 'agent_error') {
      // 历史错误同过相序:带时间戳且早于发送窗的顶层错误不误停本轮;
      // settled 成功后迟到错误吸收,不覆盖已完成回复。
      // ack 前错误延迟判定:先缓冲,ack 后(或 finish)再定终态,
      // 历史错误不抢先停本轮。终态须 sid 匹配:无 sid 错误只在
      // 判定时刻记结构分类,不采信其文本定终态。
      final ts = _scanSidTs(obj).earliestTs;
      if (ts != null && ts < sendStartedMs - 2000) return;
      if (_historyMarked(obj)) return; // 历史错误不入本轮/不占缓冲
      if (_terminalSuccess) { _noteStructured(obj); return; }
      if (_awaitingAck && !_replaying) {
        _bufferPreAck(obj, obj, sids.isNotEmpty, sessionUid: sessionUid);
        return;
      }
      _noteStructured(obj);
      if (sids.isEmpty) return;
      final msg = (obj['message']?.toString() ?? 'Cue Agent 返回错误').trim();
      if (msg.isNotEmpty) errorMsg = msg;
      settled = true;
      return;
    }
    if (topType != 'event') {
      if (_historyMarked(obj)) return; // 历史结构帧不重放停本轮
      // 非 event 结构帧 ack 前同样延迟:结构错误不抢先定类停号,
      // ack 后重放判定,ack 永不到 finish 兜底。
      if (_awaitingAck && !_replaying) {
        _bufferPreAck(const {'type': '_structured'}, obj, sids.isNotEmpty, sessionUid: sessionUid);
        return;
      }
      _noteStructured(obj);
      return;
    }
    final ev = obj['event'];
    if (ev is! Map) {
      // 信封结构丢弃不静默:event 非对象记协议错误。
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      return;
    }
    final evMap = ev.cast<String, dynamic>();
    // 嵌套 sid 别名:内层别名冲突判协议,与会话不符即拒,空别名
    // 不掩盖外层不符。核实前不 note 外层:他会话 inner 不污染。
    final evScan =
        _scanSidTs(evMap, skipKeys: const {'events', 'items'});
    final evSids = evScan.sids;
    if (evScan.malformed || evSids.length > 1 ||
        (sids.isNotEmpty && evSids.isNotEmpty && sids.single != evSids.single)) {
      _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
      return;
    }
    if (evSids.isNotEmpty && evSids.single != sessionUid.trim()) return;
    // 深度帽在 sid 核实后:超深记协议错误,防畸形帧栈溢出。
    if (depth > 8) { _noteStructured({'type': 'error', 'message': 'protocol depth'}); return; }
    if (evMap['type'] == 'eventsNotifyEventsAfter') {
      // 信封层历史标记:外层 obj 或 notify 事件本身带历史/重放
      // 标记时整批增量都是历史重放,不逐 item 放行冒充新回复。
      if (_historyMarked(obj) || _historyMarked(evMap)) return;
      // 信封 error429/验证码不丢项:obj/evMap 浅层结构先分类,
      // 不因只逐 item 处理而静默成功。
      _noteEnvelope(obj, const {'event'});
      _noteEnvelope(evMap, const {'events', 'items'});
      // notify 帧不 note 外层全嵌套(含他会话 item);逐 item
      // sid 过滤后由 _pushSingle/递归 note 本会话 inner。
      // events 与 items 双表合并处理:只取其一会丢另一表终态/
      // 停号冒充成功;单表非列表记协议但另一表照常处理,
      // 单对象表降级为单 item 并记协议不静默丢。
      final arr = <Object?>[];
      var notifyMalformed = false;
      for (final key in const ['events', 'items']) {
        final v = evMap[key];
        if (v == null) continue;
        if (v is List) {
          arr.addAll(v);
        } else if (v is Map) {
          notifyMalformed = true;
          arr.add(v);
        } else {
          notifyMalformed = true;
        }
      }
      if (notifyMalformed || arr.isEmpty) {
        if (!_terminalSuccess) {
          _noteStructured({'type': 'error', 'message': 'protocol envelope'});
        }
        if (arr.isEmpty) return;
      }
      {
        // 数量帽不静默截断:超 200 记协议错误(终态帧可能被截),
        // 总量帽防多帧累计拖死;只处理帽内 item。
        if (arr.length > 200 && !_terminalSuccess) {
          _noteStructured({'type': 'error', 'message': 'protocol notify cap'});
        }
        for (final rawItem in arr.take(200)) {
          if (++_notifyItemsSeen > 2000) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol notify cap'});
            break;
          }
          // 非对象 item 降级展开:JSON 字符串/列表裹对象展开
          // 后同门核查,不展开即丢停号;展开不了记协议。
          Object? itemRaw = rawItem;
          for (var unwrap = 0; unwrap < 4 && itemRaw is! Map; unwrap++) {
            if (itemRaw is String) {
              try {
                itemRaw = jsonDecode(itemRaw);
              } catch (_) {
                break;
              }
            } else if (itemRaw is List && itemRaw.length == 1) {
              itemRaw = itemRaw.first;
            } else {
              break;
            }
          }
          if (itemRaw is! Map) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            continue;
          }
          final item = itemRaw;
          if (item.containsKey('event') && item['event'] is! Map) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            continue;
          }
          // item 层(含嵌套父层)历史标记先滤:嵌套 notify 递归会
          // 丢 item 外壳,标记必须在此拦截,不靠 inner 自带。
          if (_historyMarked(item.cast<String, dynamic>())) continue;
          final inner = item['event'] is Map ? (item['event'] as Map).cast<String, dynamic>() : item.cast<String, dynamic>();
          // item/inner 两层别名合并核查:任一层冲突或两层取值不一
          // 判协议,不取 inner 覆盖 item 冒充本会话。
          final itemScan = _scanSidTs(item, skipKeys: const {'event'});
          final innerScan =
              _scanSidTs(inner, skipKeys: const {'events', 'items'});
          final itemSids = {...itemScan.sids, ...innerScan.sids};
          if (itemScan.malformed || innerScan.malformed || itemSids.length > 1) {
            _noteStructured({'type': 'error', 'message': 'protocol session id conflict'});
            continue;
          }
          final isid = itemSids.isEmpty ? '' : itemSids.single;
          if (isid.isNotEmpty && isid != sessionUid.trim()) continue;
          if (inner['type'] == 'eventsNotifyEventsAfter') {
            // 嵌套 notify 的 item 信封错误不随外壳丢失。
            _noteEnvelope(item.cast<String, dynamic>(), const {'event'});
            _pushFrame({'type': 'event', 'sessionId': isid, 'event': inner}, sessionUid, depth: depth + 1);
          } else {
            // notify 终态须 item/inner 自带匹配 sid,外层 notify 的
            // sid 不为历史终态背书;item 层历史标记随 outer 传入
            // 过滤,不只查 inner。
            _pushSingle(inner,
                sidVerified: itemSids.isNotEmpty,
                outer: item.cast<String, dynamic>(),
                sessionUid: sessionUid,
                // notify 内容须 item/inner 自带匹配 sid:无 sid
                // 历史增量不冒充本轮成功(终态门同规)。
                requireSidForContent: true);
          }
        }
      }
      return;
    }
    // ack 前不抢先 note 外层结构(错误延迟判定);用户回显外层
    // 结构字段不污染分类。_pushSingle 缓冲/判定时刻统一 note。
    _pushSingle(evMap,
        sidVerified: sids.isNotEmpty || evSids.isNotEmpty,
        outer: obj,
        sessionUid: sessionUid);
  }

  bool get _awaitingAck => !userMsgAcked;

  // ack 身份别名:id/messageId/userMessageId/clientId 任一与
  // 本轮 msgId 一致才认 ack;多别名取值冲突不认(防别名冒充)。
  Set<String> _ackIds(Map<String, dynamic> ev) => {
        for (final k in const ['id', 'messageId', 'message_id', 'userMessageId', 'user_message_id', 'clientId', 'clientMessageId', 'client_message_id', 'msgId'])
          if (ev[k] != null && '${ev[k]}'.trim().isNotEmpty) '${ev[k]}'.trim(),
      };
  bool _isAckChat(Map<String, dynamic> ev) {
    if (ev['type']?.toString() != 'chat') return false;
    final sender = ev['sender']?.toString() ?? ev['role']?.toString() ?? '';
    if (sender != 'user') return false;
    final ids = _ackIds(ev);
    return ids.length == 1 && ids.single == expectedUserMsgId;
  }

  void _replayPreAck({required bool errorsOnly}) {
    final buffered = List.of(_preAck);
    _preAck.clear();
    // 按 ts 排序合并重放(同 ts 保持到达序):先到 delta/全文/
    // 终态不因 ts<ack 被丢,乱序到达也按时间序拼接不截断。
    buffered.sort((a, b) {
      // 重放序:ev/outer 时间戳优先,同刻按 delta seq 标记,
      // 再按到达序;无 ts 帧不被 ack 时刻一刀切排到终态后截断。
      int tsOf(({Map<String, dynamic> ev, Map<String, dynamic>? outer, bool sidVerified, int seq, bool stop, String sessionUid, bool requireSid}) e) =>
          _tsMs(e.ev['timestamp'] ?? e.ev['ts'] ??
              e.outer?['timestamp'] ?? e.outer?['ts']) ??
          _ackTs ??
          sendStartedMs;
      int? seqOf(Map<String, dynamic> ev) {
        final v = ev['seq'] ?? ev['sequence'] ?? ev['index'] ??
            ev['offset'] ?? ev['chunkIndex'] ?? ev['deltaIndex'];
        return v is num ? v.toInt() : int.tryParse('${v ?? ''}');
      }
      final d = tsOf(a).compareTo(tsOf(b));
      if (d != 0) return d;
      final sa = seqOf(a.ev);
      final sb = seqOf(b.ev);
      if (sa != null && sb != null && sa != sb) return sa.compareTo(sb);
      return a.seq.compareTo(b.seq);
    });
    _replaying = true;
    try {
      for (final b in buffered) {
        if (errorsOnly && !b.stop) { // 缓存分类,不重扫
          continue;
        }
        _pushSingle(b.ev,
            sidVerified: b.sidVerified,
            outer: b.outer,
            sessionUid: b.sessionUid,
            requireSidForContent: b.requireSid);
      }
    } finally {
      _replaying = false;
    }
  }

  void _pushSingle(Map<String, dynamic> ev,
      {bool sidVerified = false,
      Map<String, dynamic>? outer,
      String sessionUid = '',
      bool requireSidForContent = false}) {
    final type = ev['type']?.toString() ?? '';
    final ts = _evTs(ev, outer);
    final stale = _isStaleTs(ts);
    // sid 别名增量核查:ev/outer 任意嵌套层(delta/meta/parent/
    // envelope/wrapper/origin)别名与本会话不符即他会话帧,
    // 内容/终态都不认;冲突/畸形判协议不取其一冒充。
    if (sessionUid.trim().isNotEmpty) {
      final evScan = _scanSidTs(ev, skipKeys: const {'events', 'items'});
      final outerScan = outer == null
          ? null
          : _scanSidTs(outer, skipKeys: const {'event', 'events', 'items'});
      final nestedSids = {...evScan.sids, ...?outerScan?.sids};
      if (evScan.malformed || (outerScan?.malformed ?? false) ||
          nestedSids.length > 1) {
        _noteStructured(
            {'type': 'error', 'message': 'protocol session id conflict'});
        return;
      }
      if (nestedSids.isNotEmpty &&
          nestedSids.single != sessionUid.trim()) {
        return;
      }
      if (nestedSids.isNotEmpty) sidVerified = true;
    }
    // 终态吸收(含 notify 内帧):陈旧帧不改写结果/分类,新鲜迟到
    // 错误只合并分类不 unset 终态。
    if (settled && errorMsg != null) {
      if (!stale) _noteStructured(ev);
      return;
    }
    // 历史帧(stale 窗外)不复活;ts<ack 本身不丢——先到/迟到
    // 本轮 delta 与终态靠 ack 相序+sid+标记判定,不靠 ack 时刻
    // 一刀切截断。陈旧 ack(ts 在发送窗外)在此同样被忽略。
    if (stale) return;
    // 历史标记先于缓冲/ack 过滤:历史帧不占 preAck 帽、不冒充
    // ack/回复/终态,outer/item 层标记同认。
    if (_historyMarked(ev) ||
        (outer != null && _historyMarked(outer))) {
      return;
    }
    final isUserChat = type == 'chat' &&
        (ev['sender']?.toString() ?? ev['role']?.toString() ?? '') == 'user';
    if (_awaitingAck && !_replaying && !_isAckChat(ev)) {
      // ack 前全帧缓冲:delta/全文/状态/错误一律延迟到 ack 后
      // 按 ts 重放判定,错误不抢先终态(ack 永不到 finish 兜底)。
      _bufferPreAck(ev, outer, sidVerified,
          sessionUid: sessionUid, requireSid: requireSidForContent);
      return;
    }
    if (outer != null && !isUserChat) _noteStructured(outer);
    if (!isUserChat) _noteStructured(ev); // 用户回显结构字段不污染分类
    if (type == '_structured') return;
    if (type == 'agent_error') {
      if (_terminalSuccess) return; // settled 吸收迟到错误
      if (!sidVerified) return; // 终态须 sid 匹配,无 sid 不定终态
      errorMsg ??= (ev['message']?.toString() ?? 'Cue Agent 返回错误');
      settled = true;
      return;
    }
    switch (type) {
      case 'chatDelta':
        if (_awaitingAck || stale || _historyMarked(ev)) return;
        if (requireSidForContent && !sidVerified) return;
        if ((ev['sender']?.toString() ?? ev['role']?.toString() ?? 'assistant') != 'assistant') return;
        final deltaMap = ev['delta'] is Map ? (ev['delta'] as Map) : null;
        if (deltaMap != null && _historyMarked(deltaMap.cast<String, dynamic>())) return;
        final rawChunk = deltaMap?['content'];
        final chunk = rawChunk is String ? rawChunk : '';
        if (chunk.isEmpty) return;
        final target = ev['targetEventId']?.toString() ?? '_default';
        if (target == expectedUserMsgId) return; // 增量毒:指向用户消息的 delta 不入回复流
        // delta 标记去重:id/seq/offset 标记带 target 入键,历史
        // 增量重放(同标记)不双拼;无标记靠 target|ts|chunk。
        final deltaId = (ev['id'] ?? deltaMap?['id'])?.toString().trim() ?? '';
        final seqMark = ev['seq'] ?? ev['sequence'] ?? ev['index'] ??
            ev['offset'] ?? ev['chunkIndex'] ?? ev['deltaIndex'] ??
            deltaMap?['seq'] ?? deltaMap?['offset'];
        final dedupKey = deltaId.isNotEmpty
            ? '$target|id|$deltaId'
            : seqMark != null
                ? '$target|seq|$seqMark'
                : (ts != null ? '$target|$ts|$chunk' : '');
        if (dedupKey.isNotEmpty && !_seenDeltas.add(dedupKey)) return;
        seenRunning = true;
        if (!_terminalSuccess) settled = false; // settled 后宽限收 delta 不 unset
        if (!_streams.containsKey(target)) _order.add(target);
        _streams[target] = (_streams[target] ?? '') + chunk;
      case 'chat':
        final sender = ev['sender']?.toString() ?? ev['role']?.toString() ?? '';
        if (sender == 'user') {
          // 陈旧 ack 已被 stale 窗忽略;别名冲突 ack 不认。
          // 重复 ack 不重放缓冲。
          if (_isAckChat(ev) && !userMsgAcked) {
            userMsgAcked = true;
            _ackTs = ts;
            _replayPreAck(errorsOnly: false);
          }
          return;
        }
        if (_awaitingAck || stale || sender != 'assistant') return;
        if (requireSidForContent && !sidVerified) return;
        if (_historyMarked(ev)) return;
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
        if (stale || _historyMarked(ev)) return;
        final st = ev['agentStatus']?.toString() ?? '';
        if (const {'running', 'thinking', 'working', 'pending'}.contains(st)) {
          seenRunning = true;
          if (!_terminalSuccess) settled = false;
        } else if (st == 'error') {
          // 终态须 sid 匹配:无 sid 历史错误不信任定终态
          // (结构分类已在判定时刻记录)。
          if (!sidVerified || _terminalSuccess) return;
          final desc = (ev['description']?.toString() ?? 'Cue 任务运行出错').trim();
          if (desc.isNotEmpty) errorMsg = desc;
          settled = true;
        } else if (st == 'stopped') {
          if (!sidVerified) return; // 无 sid 历史终态不结算本轮
          if (seenRunning || userMsgAcked || _streams.isNotEmpty) { settled = true; } // stopped 不清已有错误,不掩盖停号
        }
    }
  }

  /// 流结束兜底:ack 永不到时只重放缓冲的错误帧定终态
  /// (delta/全文无 ack 不认,防历史回复冒充本轮)。
  void finish() {
    if (userMsgAcked || _preAck.isEmpty) { _preAck.clear(); return; }
    // 临时置 acked 让错误帧过相序,重放后恢复真实 ack 状态。
    userMsgAcked = true;
    try {
      _replayPreAck(errorsOnly: true);
    } finally {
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
        if (item is! Map || _historyMarked(item.cast<String, dynamic>())) continue;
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
