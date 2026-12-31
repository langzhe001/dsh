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
// 期4a onAccepted:原生一轮整包返回帧,Dart 无中途 ack 回调;
// 受理证据(userMsgAcked/POST_ 已提交)一经 Dart 观测即在
// 返回回复/抛 submitted 前恰一次 await onAccepted 落盘。
// 原生在途崩溃靠 outbox dispatchStarted 墓碑恢复 noReply
// 不重发,accepted 迟记不产生重发窗口;真中途 ack 需原生
// 流式回调,记残余。无 ack 证据不触发,不冒充已受理。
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
  bool _replayingErrorsOnly = false;

  static String _normType(Object? v) =>
      '$v'.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');

  static String? _senderOf(Map<String, dynamic> ev) {
    String normSender(String raw) {
      final t = raw.trim().toLowerCase();
      if (const {'user', 'human', 'customer', 'member', 'self', 'me', 'owner'}
          .contains(t)) {
        return 'user';
      }
      if (const {'assistant', 'agent', 'bot', 'model', 'ai', 'manus', 'system'}
          .contains(t)) {
        return t == 'system' ? 'system' : 'assistant';
      }
      return t;
    }

    for (final k in const ['sender', 'role', 'from', 'author']) {
      final v = ev[k];
      if (v is String && v.trim().isNotEmpty) return normSender(v);
      if (v is Map) {
        for (final kk in const ['type', 'role', 'name', 'kind']) {
          final vv = v[kk];
          if (vv is String && vv.trim().isNotEmpty) {
            return normSender(vv);
          }
        }
      }
    }
    return null;
  }

  static String? _statusOf(Map<String, dynamic> ev) {
    for (final k in const ['agentStatus', 'status', 'state', 'result', 'phase']) {
      final v = ev[k];
      if (v is String && v.trim().isNotEmpty) {
        final t = v.trim().toLowerCase().replaceAll(RegExp(r'[^a-z]'), '');
        return switch (t) {
          'inprogress' || 'processing' || 'queued' || 'streaming' ||
          'generating' || 'thinking' || 'working' || 'pending' =>
            t == 'pending' ? 'pending' : 'running',
          // fidelity A:原版 statusUpdate 终态只有 stopped/error;
          // idle/ready 是等待态,不得冒充 completed 提前结算
          // 部分文本。finished 保留显式完成词。
          'finished' || 'finish' => 'completed',
          'timedout' || 'timeout' => 'error',
          _ => v.trim().toLowerCase(),
        };
      }
    }
    return null;
  }

  static bool _isTerminalEv(Map<String, dynamic> ev) =>
      _normType(ev['type']) == 'agenterror' ||
      (const {'statusupdate', 'agentstatus'}.contains(_normType(ev['type'])) &&
          const {'error', 'failed', 'failure', 'stopped', 'cancelled',
            'canceled', 'aborted'}
              .contains(_statusOf(ev)));

  // 结构停号帧(验证码/风控/额度等):逐出/丢弃前先记其分类,
  // 不得被缓冲帽静默吞掉降成成功或普通协议。他会话子树
  // (events/items 载荷/异 sid 子树)先剪枝不污染分类。
  bool _isStopEv(Map<String, dynamic> ev, Map<String, dynamic>? outer,
          [String sessionUid = '']) =>
      _isTerminalEv(ev) ||
      _structuredKindPruned(ev, sessionUid) != null ||
      (outer != null && _structuredKindPruned(outer, sessionUid) != null);

  void _noteDroppedPreAck(Map<String, dynamic> ev,
      Map<String, dynamic>? outer,
      [String sessionUid = '']) {
    if (outer != null) _noteStructured(outer, sessionUid: sessionUid);
    _noteStructured(ev, sessionUid: sessionUid);
    _noteStructured({'type': 'error', 'message': 'protocol preack cap'});
  }

  // ack 前缓冲帽与 notify 总量同量级:200 帽会截断先到长流
  // delta 冒充完整成功;2000 仍受帧数/字节总帽约束。
  static const _preAckCap = 2000;

  void _bufferPreAck(Map<String, dynamic> ev, Map<String, dynamic>? outer,
      bool sidVerified,
      {String sessionUid = '', bool requireSid = false}) {
    final newStop = _isStopEv(ev, outer, sessionUid) || _isTerminalEv(ev);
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
        final t = _normType(e.ev['type']);
        if (t == 'chatdelta' &&
            (e.ev['targetEventId']?.toString() == expectedUserMsgId ||
                (_senderOf(e.ev) ?? 'assistant') != 'assistant')) {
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
          _noteDroppedPreAck(dropped.ev, dropped.outer, dropped.sessionUid);
        } else {
          // 可逐帧被逐也留分类痕:结构字段照记(无结构即无痕),
          // 不给任何逐出路径留静默吞停号的口子。
          if (dropped.outer != null) {
            _noteStructured(dropped.outer!, sessionUid: dropped.sessionUid);
          }
          _noteStructured(dropped.ev, sessionUid: dropped.sessionUid);
        }
      } else {
        _noteDroppedPreAck(ev, outer, sessionUid);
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

  // B5 skipPayload:信封层只查自身层,跳 event/events/items
  // 载荷子树——notify 一历史 item 不污染整批当前停号 item,
  // item 逐个过滤;载荷自身历史标记由 item/inner 检查认。
  static bool _historyMarked(Map<String, dynamic> ev,
      {bool skipPayload = false}) {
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
      'categories', 'marker', 'markers',
    };
    var nodes = 0;
    final stack = <Object?>[ev];
    while (stack.isNotEmpty) {
      if (++nodes > 20000) return true;
      final cur = stack.removeLast();
      if (cur is Map) {
        for (final e in cur.entries) {
          final nk = _normKey(e.key);
          if (skipPayload &&
              const {'event', 'events', 'items'}.contains(nk)) {
            continue;
          }
          final v = e.value;
          final strongKey = (nk.contains('history') ||
                  nk.contains('historical') ||
                  nk.contains('replay') ||
                  nk.contains('snapshot') ||
                  nk.contains('backfill') ||
                  nk.contains('resync') ||
                  nk.contains('catchup') ||
                  nk == 'stale' ||
                  nk == 'isstale' ||
                  nk == 'isold' ||
                  nk == 'oldmessage') &&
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
                      nk.contains('fromcache') || nk.contains('iscached') ||
                      nk == 'archived' || nk == 'cached' ||
                      nk == 'isarchived' || nk == 'fromarchive') &&
                  !benign(v)))) {
            return true;
          }
          if (wordKeys.contains(nk)) {
            if (historyWord(v)) return true;
            // 嵌套 list 标记表(tags:[[history]])同样认。B5:
            // 顺序遍历(队列)不 LIFO 跳队首,帽 4096 节点;
            // 超帽未扫完 fail-closed 认历史,不靠填充藏标记。
            // 正常 300 tags 帽内扫完不误丢。
            final flat = <Object?>[v];
            var flatHead = 0;
            var flatNodes = 0;
            while (flatHead < flat.length) {
              if (++flatNodes > 4096) return true;
              final fv = flat[flatHead++];
              if (historyWord(fv)) return true;
              if (fv is List) flat.addAll(fv);
              if (fv is Map) {
                // source:{name:history}/tags:[{name:replay}] 同认。
                for (final kk in const [
                  'name', 'value', 'label', 'title', 'type', 'kind',
                  'source', 'origin'
                ]) {
                  final vv = fv[kk];
                  if (historyWord(vv)) return true;
                  if (vv is List || vv is Map) flat.add(vv);
                }
              }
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

  // 直接 sid 集(本层别名/session 对象/sessionIds 列表):
  // 剪枝判他会话子树用,不深扫。
  static Set<String> _directSids(Map<dynamic, dynamic> m) {
    final out = <String>{};
    for (final e in m.entries) {
      final nk = _normKey(e.key);
      if (_isSidKey(e.key) || nk == 'session' || nk == 'conversation') {
        final v = e.value;
        if (v is Map) {
          for (final kk in const ['id', 'uid', 'key', 'value', 'name', 'sessionId', 'sessionUid', 'session_id', 'conversationId']) {
            final vv = v[kk];
            if (vv != null && vv is! Map && vv is! List &&
                '$vv'.trim().isNotEmpty) {
              out.add('$vv'.trim());
            }
          }
        } else if (v is List) {
          for (final vv in v) {
            if (vv != null && vv is! Map && vv is! List &&
                '$vv'.trim().isNotEmpty) {
              out.add('$vv'.trim());
            }
          }
        } else if (v != null && '$v'.trim().isNotEmpty) {
          out.add('$v'.trim());
        }
      } else if (const {'sessionids', 'conversationids', 'chatids', 'threadids'}
          .contains(nk)) {
        final v = e.value;
        if (v is List) {
          for (final vv in v) {
            if (vv != null && vv is! Map && vv is! List &&
                '$vv'.trim().isNotEmpty) {
              out.add('$vv'.trim());
            }
          }
        } else if (v != null && v is! Map && '$v'.trim().isNotEmpty) {
          out.add('$v'.trim());
        }
      }
    }
    return out;
  }

  // 信封/结构分类剪枝:events/items/event 载荷子树(兄弟
  // item)与异 sid 子树整棵剪掉,他会话验证码/429 不污染
  // 本轮;本会话信封 meta/detail 子树保留分类。深度/节点
  // 超帽回协议标记不静默丢停号。
  Object? _pruneForNote(Object? v, String sessionUid,
      [int depth = 0, List<int>? budget]) {
    budget ??= [65536]; // B8:与帧字节帽同量级,大 content 不误停
    if (--budget[0] < 0 || depth > 12) {
      return {'type': 'error', 'message': 'protocol envelope depth'};
    }
    if (v is Map) {
      if (sessionUid.trim().isNotEmpty) {
        final sids = _directSids(v);
        if (sids.any((x) => x != sessionUid.trim())) return null;
      }
      final out = <String, dynamic>{};
      for (final e in v.entries) {
        final nk = _normKey(e.key);
        if (const {'event', 'events', 'items'}.contains(nk)) continue;
        final pv = _pruneForNote(e.value, sessionUid, depth + 1, budget);
        if (pv != null) out['${e.key}'] = pv;
      }
      return out;
    }
    if (v is List) {
      final out = <Object?>[];
      for (final e in v) {
        final pv = _pruneForNote(e, sessionUid, depth + 1, budget);
        if (pv != null) out.add(pv);
      }
      return out;
    }
    return v;
  }

  ChannelErrorKind? _structuredKindPruned(
      Map<String, dynamic> m, String sessionUid) {
    if (sessionUid.trim().isEmpty) {
      return ChannelFlow.structuredErrorKind(m);
    }
    final pruned = _pruneForNote(m, sessionUid);
    if (pruned is! Map<String, dynamic>) return null;
    return ChannelFlow.structuredErrorKind(pruned);
  }

  void _noteStructured(Map<String, dynamic> m, {String sessionUid = ''}) {
    // 终态成功吸收:settled 后迟到/陈旧错误帧不得改写已完成
    // 结果的结构分类(与 errorMsg 吸收同规)。
    if (_terminalSuccess) return;
    final k = _structuredKindPruned(m, sessionUid);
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
    'chatid', 'threadid', 'conversationkey', 'chatsessionuid',
  };
  static bool _isSidKey(Object? k) => _sidNormKeys.contains(_normKey(k));
  String get combinedText =>
      _order.map((id) => (_streams[id] ?? '').trim()).where((s) => s.isNotEmpty).join('\n\n');

  /// 吃一帧 Socket.IO 文本;非 message 事件忽略。
  void pushTextFrame(String frame, String sessionUid) {
    // 上限先于信封/sid 核实计数:畸形/他会话帧洪泛同样封顶。
    if (!_countFrame(frame.length)) return;
    if (!frame.startsWith('42')) return;
    // 命名空间帧(42/admin,[...])不是本会话默认命名空间:
    // 不采信其 message 冒充本轮。
    if (frame.length > 2 && frame[2] == '/') return;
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
    // 多余参数不静默丢:内含结构停号照记(他会话子树剪枝)。
    for (final extra in decoded.skip(2).take(16)) {
      if (extra is Map) {
        _noteStructured(extra.cast<String, dynamic>(),
            sessionUid: sessionUid);
      } else if (extra is List) {
        for (final e in extra.take(16)) {
          if (e is Map) {
            _noteStructured(e.cast<String, dynamic>(),
                sessionUid: sessionUid);
          }
        }
      }
    }
    _pushFrame((decoded[1] as Map).cast<String, dynamic>(), sessionUid);
  }

  bool get _terminalSuccess => settled && errorMsg == null && _streams.isNotEmpty;

  // 时间戳归一:真实 epoch 场景下秒级 ts 转毫秒,不被陈旧窗误杀。
  int? _tsMs(Object? raw, [int depth = 0]) {
    if (depth > 4) return null;
    if (raw is List) {
      // ts 列表取最早可解析值,不靠容器形态绕窗。
      int? best;
      for (final e in raw.take(16)) {
        final v = _tsMs(e, depth + 1);
        if (v != null && (best == null || v < best)) best = v;
      }
      return best;
    }
    if (raw is Map) {
      // ts 对象 {value/epoch/ms/seconds/nanos:...} 同认。
      int? best;
      for (final e in raw.entries) {
        final nk = _normKey(e.key);
        if (!const {'value', 'epoch', 'ms', 'millis', 'timestamp', 'ts',
          'time', 'seconds', 'sec', 'nanos', 'nanosec', 'microseconds'}
            .contains(nk)) {
          continue;
        }
        var v = _tsMs(e.value, depth + 1);
        if (v != null && (nk == 'seconds' || nk == 'sec') &&
            sendStartedMs <= 100000000000 && v < 100000000000) {
          v = v * 1000;
        }
        if (v != null && (best == null || v < best)) best = v;
      }
      return best;
    }
    if (raw is String) {
      var t = raw
          .trim()
          .replaceAll(',', '')
          .replaceAll('_', '')
          .replaceAllMapped(RegExp(r'[０-９]'),
              (m) => '${m[0]!.codeUnitAt(0) - 0xFF10}');
      // d/m/yyyy 与 m/d/yyyy 歧义斜杠日期取最早解释判陈旧。
      final slash = RegExp(r'^(\d{1,2})/(\d{1,2})/(\d{4})(?:[ T].*)?$')
          .firstMatch(t);
      if (slash != null) {
        final a = int.parse(slash[1]!), b = int.parse(slash[2]!);
        final y = int.parse(slash[3]!);
        final cands = <int>[];
        for (final (mo, d) in [(a, b), (b, a)]) {
          if (mo >= 1 && mo <= 12 && d >= 1 && d <= 31) {
            cands.add(DateTime.utc(y, mo, d).millisecondsSinceEpoch);
          }
        }
        if (cands.isNotEmpty) return cands.reduce((x, y2) => x < y2 ? x : y2);
      }
      // ISO8601/斜杠日期旧 ts 同认陈旧,不因形态绕窗。
      final isoText = RegExp(r'^\d{4}/\d{1,2}/\d{1,2}').hasMatch(t)
          ? t.replaceAll('/', '-')
          : t;
      final iso = DateTime.tryParse(isoText);
      if (iso != null && (isoText.contains('T') || isoText.contains('-'))) {
        return iso.millisecondsSinceEpoch;
      }
      // 后缀单位:1000ms / 1700000000s 同认。
      final suffix = RegExp(r'^(.*?)(ms|millis|s|sec|secs)$',
              caseSensitive: false)
          .firstMatch(t);
      if (suffix != null && double.tryParse(suffix[1]!.trim()) != null) {
        final base = double.parse(suffix[1]!.trim());
        final unit = suffix[2]!.toLowerCase();
        t = '${(unit == 's' || unit == 'sec' || unit == 'secs') ? base * 1000 : base}';
      }
      raw = t;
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

  // B6 ts 只认事件自身层强键:排除歧义词 time/date/datetime/
  // created/updatedat/starttime 等(会话创建/部件日期/时长
  // 不一票陈旧),嵌套 meta/parent/part 的 ts 不参与。
  static const _tsNormKeys = {
    'timestamp', 'ts', 'createdat', 'createdtime',
    'eventtime', 'eventtimestamp', 'sentat', 'sendtime',
    'timestampms', 'tsms', 'epoch',
    'epochms', 'occurredat', 'emittedat',
    'createdatms', 'eventts', 'sentatms',
    'receivedat', 'servertime',
    'clienttimestamp', 'epochtime', 'epochseconds',
    'epochsec', 'timeepoch', 'occurredtime',
    'emittedtime',
  };

  // 本层 ts:map 直接键强 ts + delta 子对象直接强 ts;
  // epoch 合理区间(真实 epoch 场景 2000 年后、发送后
  // 30 天内),区间外(0/部件日期)忽略不判陈旧。
  int? _ownLayerTs(Map<dynamic, dynamic> m) {
    int? best;
    void consider(Object? raw) {
      final v = _tsMs(raw);
      if (v == null) return;
      if (sendStartedMs > 100000000000 &&
          (v < 946684800000 ||
              v > sendStartedMs + 30 * 24 * 3600 * 1000)) {
        return;
      }
      if (best == null || v < best!) best = v;
    }

    for (final e in m.entries) {
      if (_tsNormKeys.contains(_normKey(e.key))) consider(e.value);
    }
    final delta = m['delta'];
    if (delta is Map) {
      for (final e in delta.entries) {
        if (_tsNormKeys.contains(_normKey(e.key))) consider(e.value);
      }
    }
    return best;
  }

  // 嵌套 sid/ts 全扫:delta/meta/parent/envelope/wrapper/origin
  // 等任意层别名与旧 ts 同认;skipKeys 子树(notify 兄弟 item)
  // 不扫,防他会话兄弟污染本帧。节点帽超限 fail-closed 标记。
  ({Set<String> sids, bool malformed, int? earliestTs, bool overflow})
      _scanSidTs(Object? root, {Set<String> skipKeys = const {}}) {
    final sids = <String>{};
    var malformed = false;
    // B6:earliest 只取根 map 本层 ts,深扫只管 sid。
    int? earliest = root is Map ? _ownLayerTs(root) : null;
    var nodes = 0;
    // skipKeys 跳根层与 meta 等信封层载荷键(兄弟 item
    // 不污染);delta/content/message 内的载荷键是本帧
    // 子树,sid/ts 照扫不靠嵌套绕过。
    final stack = <(Object?, bool, String)>[(root, true, '')];
    while (stack.isNotEmpty) {
      if (++nodes > 20000) {
        return (sids: sids, malformed: true, earliestTs: earliest, overflow: true);
      }
      final (cur, isRoot, parentKey) = stack.removeLast();
      if (cur is Map) {
        for (final e in cur.entries) {
          final nk = _normKey(e.key);
          if (skipKeys.contains(nk) &&
              !const {'delta', 'content', 'message'}.contains(parentKey)) {
            continue;
          }
          if (_isSidKey(e.key) || nk == 'session' || nk == 'conversation' ||
              const {'sessionids', 'conversationids', 'chatids', 'threadids'}
                  .contains(nk)) {
            final direct = _directSids({e.key: e.value});
            if (direct.isEmpty &&
                (e.value is Map || e.value is List) &&
                e.value.toString() != '{}' && e.value.toString() != '[]') {
              // sid 容器无可提取标量(session:{foo:bar}/
              // sessionId:{value:...} 已扩表):畸形不取其一冒充,
              // 也不当无 sid 放行。
              malformed = true;
            }
            sids.addAll(direct);
          }
          if (e.value is Map || e.value is List) {
            stack.add((e.value, false, nk));
          }
        }
      } else if (cur is List) {
        for (final v in cur) {
          if (v is Map || v is List) stack.add((v, false, parentKey));
        }
      }
    }
    return (sids: sids, malformed: malformed, earliestTs: earliest, overflow: false);
  }

  int? _evTs(Map<String, dynamic> ev, Map<String, dynamic>? outer) {
    // B6:ev/outer 本层强 ts 取最早;嵌套 meta/part/delta.time
    // 等歧义/父链元数据不一票陈旧整帧。顶层旧 timestamp 仍丢。
    final a = _ownLayerTs(ev);
    final b = outer == null ? null : _ownLayerTs(outer);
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
  void _noteEnvelope(Map<String, dynamic> m, Set<String> dropKeys,
      String sessionUid) {
    // 信封自身 ts(不含载荷子树)陈旧:旧信封错误不误停本轮。
    final envTs = _scanSidTs(m,
            skipKeys: {...dropKeys, 'event', 'events', 'items'})
        .earliestTs;
    if (_isStaleTs(envTs)) return;
    final shallow = <String, dynamic>{
      for (final e in m.entries)
        if (!dropKeys.contains(e.key)) e.key: e.value,
    };
    const benignKeys = {'type', ..._sidKeys};
    if (shallow.keys.any((k) => !benignKeys.contains(k))) {
      _noteStructured(shallow, sessionUid: sessionUid);
    }
  }

  // 帽外 item 只记结构分类不收内容:尾部验证码/429 不因
  // 数量帽静默降级,内容截断仍有协议标记。
  void _noteOverflowItem(Object? raw, String sessionUid) {
    Object? v = raw;
    for (var i = 0; i < 8 && v is! Map; i++) {
      if (v is String) {
        try {
          v = jsonDecode(v);
        } catch (_) {
          return;
        }
      } else if (v is List && v.isNotEmpty) {
        for (final e in v.take(64)) {
          _noteOverflowItem(e, sessionUid);
        }
        return;
      } else {
        return;
      }
    }
    if (v is Map) {
      _noteStructured(v.cast<String, dynamic>(), sessionUid: sessionUid);
      final inner = v['event'];
      if (inner is Map) {
        _noteStructured(inner.cast<String, dynamic>(),
            sessionUid: sessionUid);
      }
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
      if (!_isStaleTs(ts)) _noteStructured(obj, sessionUid: sessionUid);
      return;
    }
    final topType = _normType(obj['type']);
    if (topType == 'agenterror') {
      // 历史错误同过相序:带时间戳且早于发送窗的顶层错误不误停本轮;
      // settled 成功后迟到错误吸收,不覆盖已完成回复。
      // ack 前错误延迟判定:先缓冲,ack 后(或 finish)再定终态,
      // 历史错误不抢先停本轮。终态须 sid 匹配:无 sid 错误只在
      // 判定时刻记结构分类,不采信其文本定终态。
      final ts = _scanSidTs(obj).earliestTs;
      if (ts != null && ts < sendStartedMs - 2000) return;
      if (_historyMarked(obj)) return; // 历史错误不入本轮/不占缓冲
      if (_terminalSuccess) { _noteStructured(obj, sessionUid: sessionUid); return; }
      if (_awaitingAck && !_replaying) {
        _bufferPreAck(obj, obj, sids.isNotEmpty, sessionUid: sessionUid);
        return;
      }
      _noteStructured(obj, sessionUid: sessionUid);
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
      _noteStructured(obj, sessionUid: sessionUid);
      return;
    }
    Object? ev = obj['event'];
    if (ev is String) {
      // event JSON 字符串裹对象/列表:展开同门核查记协议,
      // 不展开即丢内含停号。
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      try {
        ev = jsonDecode(ev);
      } catch (_) {
        return;
      }
    }
    if (ev is List) {
      // event 列表裹多事件:逐个同门核查,停号不丢。
      if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
      if (depth > 32) return;
      for (final el in ev.take(200)) {
        if (el is Map) {
          final m = el.cast<String, dynamic>();
          if (const {'event', 'agenterror'}.contains(_normType(m['type'])) &&
              m.containsKey('event')) {
            _pushFrame(m, sessionUid, depth: depth + 1);
          } else {
            _pushFrame(
                {'type': 'event', 'sessionId': sids.isEmpty ? '' : sids.single, 'event': m},
                sessionUid,
                depth: depth + 1);
          }
        } else {
          _noteOverflowItem(el, sessionUid);
        }
      }
      for (final el in ev.skip(200)) {
        _noteOverflowItem(el, sessionUid);
      }
      return;
    }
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
    if (depth > 32) { _noteStructured({'type': 'error', 'message': 'protocol depth'}); return; }
    if (_normType(evMap['type']) == 'eventsnotifyeventsafter') {
      if (depth > 12) _noteStructured({'type': 'error', 'message': 'protocol depth'});
      // 信封层历史标记:外层 obj 或 notify 事件本身带历史/重放
      // 标记时整批增量都是历史重放,不逐 item 放行冒充新回复。
      if (_historyMarked(obj, skipPayload: true) ||
          _historyMarked(evMap, skipPayload: true)) return;
      // 信封层旧 ts 整批历史:外层/notify 事件层 ts 陈旧时
      // item 再新鲜也不冒充本轮,旧信封错误亦不误停。
      final objEnvTs =
          _scanSidTs(obj, skipKeys: const {'event'}).earliestTs;
      final evEnvTs = _scanSidTs(evMap,
              skipKeys: const {'events', 'items'})
          .earliestTs;
      if (_isStaleTs(objEnvTs) || _isStaleTs(evEnvTs)) return;
      // 信封 error429/验证码不丢项:obj/evMap 子树结构先
      // 分类(他会话子树剪枝),不因只逐 item 处理而静默成功。
      _noteEnvelope(obj, const {'event'}, sessionUid);
      _noteEnvelope(evMap, const {'events', 'items'}, sessionUid);
      // notify 帧不 note 外层全嵌套(含他会话 item);逐 item
      // sid 过滤后由 _pushSingle/递归 note 本会话 inner。
      // events 与 items 双表合并处理:只取其一会丢另一表终态/
      // 停号冒充成功;单表非列表记协议但另一表照常处理,
      // 单对象表降级为单 item 并记协议不静默丢。
      final arr = <Object?>[];
      var notifyMalformed = false;
      // events/items 形态展开:JSON 字符串/id 映射表/深嵌套
      // 列表/多元素列表裹 item 一律展开同门核查并记协议,
      // 不展开即丢内含终态/停号冒充成功。
      void expandArr(Object? v, int depth) {
        if (v == null) return;
        if (arr.length > 2200) {
          // 展开总量帽:超帽只扫结构分类,不无限收集拖死。
          notifyMalformed = true;
          _noteOverflowItem(v, sessionUid);
          return;
        }
        if (depth > 8) {
          notifyMalformed = true;
          _noteOverflowItem(v, sessionUid);
          return;
        }
        if (v is List) {
          for (final e in v) {
            expandArr(e, depth + 1);
          }
        } else if (v is String) {
          notifyMalformed = true;
          try {
            expandArr(jsonDecode(v), depth + 1);
          } catch (_) {}
        } else if (v is Map) {
          final looksItem = v.containsKey('type') ||
              v.containsKey('event') ||
              v.keys.any((k) => _isSidKey(k));
          if (looksItem) {
            arr.add(v);
          } else {
            notifyMalformed = true;
            for (final e in v.values) {
              expandArr(e, depth + 1);
            }
          }
        } else {
          notifyMalformed = true;
        }
      }

      for (final key in const ['events', 'items']) {
        final v = evMap[key];
        if (v == null) continue;
        if (v is! List) notifyMalformed = true;
        expandArr(v, 0);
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
        for (var arrIdx = 0; arrIdx < arr.length; arrIdx++) {
          final rawItem = arr[arrIdx];
          if (arrIdx >= 200 || ++_notifyItemsSeen > 50000) { // B8 长流累计帽与字节帽同量级
            // 帽外只扫结构分类:尾部停号不静默降级。
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol notify cap'});
            for (final rest in arr.skip(arrIdx)) {
              _noteOverflowItem(rest, sessionUid);
            }
            break;
          }
          // 非对象 item 降级展开:JSON 字符串/列表裹对象展开
          // 后同门核查,不展开即丢停号;展开不了记协议。
          Object? itemRaw = rawItem;
          for (var unwrap = 0; unwrap < 8 && itemRaw is! Map; unwrap++) {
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
            _noteOverflowItem(rawItem, sessionUid);
            continue;
          }
          final item = itemRaw;
          // item 层(含嵌套父层)历史标记先滤:嵌套 notify 递归会
          // 丢 item 外壳,标记必须在此拦截,不靠 inner 自带。
          if (_historyMarked(item.cast<String, dynamic>(),
              skipPayload: true)) continue; // B5 inner 逐个查,不整批污染
          // item.event 字符串/列表裹事件展开为多 inner 同门核查。
          final inners = <Map<String, dynamic>>[];
          Object? innerRaw = item.containsKey('event') ? item['event'] : item;
          for (var unwrap = 0; unwrap < 8 && innerRaw is String; unwrap++) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            try {
              innerRaw = jsonDecode(innerRaw as String);
            } catch (_) {
              break;
            }
          }
          if (innerRaw is Map) {
            inners.add(innerRaw.cast<String, dynamic>());
          } else if (innerRaw is List) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            for (final el in innerRaw.take(200)) {
              if (el is Map) inners.add(el.cast<String, dynamic>());
            }
            for (final el in innerRaw.skip(200)) {
              _noteOverflowItem(el, sessionUid);
            }
          }
          if (inners.isEmpty) {
            if (!_terminalSuccess) _noteStructured({'type': 'error', 'message': 'protocol envelope'});
            _noteOverflowItem(item, sessionUid);
            continue;
          }
          for (final inner in inners) {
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
            if (_normType(inner['type']) == 'eventsnotifyeventsafter') {
              // 嵌套 notify 的 item 信封错误/ts 不随外壳丢失:
              // item 层最早 ts 随合成帧传入,旧 item 整批历史。
              _noteEnvelope(
                  item.cast<String, dynamic>(), const {'event'}, sessionUid);
              final itemTs = itemScan.earliestTs;
              _pushFrame({
                'type': 'event',
                'sessionId': isid,
                if (itemTs != null) 'timestamp': itemTs,
                'event': inner,
              }, sessionUid, depth: depth + 1);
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
  Set<String> _ackIds(Map<String, dynamic> ev) {
    const normKeys = {
      'id', 'messageid', 'usermessageid', 'clientid', 'clientmessageid',
      'msgid', 'localid', 'localmessageid', 'clientmsgid',
    };
    final out = <String>{};
    void collect(Map<dynamic, dynamic> m, int depth) {
      if (depth > 3) return;
      for (final e in m.entries) {
        final nk = _normKey(e.key);
        final v = e.value;
        if (normKeys.contains(nk) &&
            v != null && v is! Map && v is! List &&
            '$v'.trim().isNotEmpty) {
          out.add('$v'.trim());
        }
        if (const {'message', 'meta', 'data', 'payload', 'delta', 'content'}
                .contains(nk) &&
            v is Map) {
          collect(v, depth + 1);
        }
      }
    }

    collect(ev, 0);
    return out;
  }

  bool _isAckChat(Map<String, dynamic> ev) {
    if (!const {'chat', 'message', 'usermessage', 'chatmessage'}
        .contains(_normType(ev['type']))) {
      return false;
    }
    final sender = _senderOf(ev);
    if (sender != null && sender != 'user') return false;
    final ids = _ackIds(ev);
    return ids.length == 1 && ids.single == expectedUserMsgId;
  }

  void _replayPreAck({required bool errorsOnly}) {
    final buffered = List.of(_preAck);
    _preAck.clear();
    // 重放序:ev/outer 任意别名/嵌套层最早 ts 优先;无 ts
    // 帧继承到达序相邻已知 ts(前填/首帧后填),不被 ack
    // 时刻一刀切排到终态后截断;同刻按嵌套 seq 标记,
    // 再按到达序。
    final knownTs = <int, int?>{
      for (final e in buffered) e.seq: _evTs(e.ev, e.outer),
    };
    final firstKnown = knownTs.values.whereType<int>().firstOrNull;
    final effTs = <int, int>{};
    int? lastKnown;
    for (final e in buffered) {
      final ts = knownTs[e.seq];
      if (ts != null) lastKnown = ts;
      effTs[e.seq] = ts ?? lastKnown ?? firstKnown ?? _ackTs ?? sendStartedMs;
    }
    int? seqOf(Map<String, dynamic> ev, Map<String, dynamic>? outer) {
      final maps = <Map<dynamic, dynamic>>[
        ev,
        if (ev['delta'] is Map) ev['delta'] as Map,
        if (ev['meta'] is Map) ev['meta'] as Map,
        if (outer != null) outer,
        if (outer?['meta'] is Map) outer!['meta'] as Map,
      ];
      for (final m in maps) {
        for (final e in m.entries) {
          if (const {'seq', 'sequence', 'index', 'offset', 'chunkindex',
            'deltaindex', 'chunkseq'}
              .contains(_normKey(e.key))) {
            final v = e.value;
            final parsed =
                v is num ? v.toInt() : int.tryParse('${v ?? ''}');
            if (parsed != null) return parsed;
          }
        }
      }
      return null;
    }

    buffered.sort((a, b) {
      final d = effTs[a.seq]!.compareTo(effTs[b.seq]!);
      if (d != 0) return d;
      final sa = seqOf(a.ev, a.outer);
      final sb = seqOf(b.ev, b.outer);
      if (sa != null && sb != null && sa != sb) return sa.compareTo(sb);
      return a.seq.compareTo(b.seq);
    });
    _replaying = true;
    _replayingErrorsOnly = errorsOnly;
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
      _replayingErrorsOnly = false;
    }
  }

  void _pushSingle(Map<String, dynamic> ev,
      {bool sidVerified = false,
      Map<String, dynamic>? outer,
      String sessionUid = '',
      bool requireSidForContent = false}) {
    var type = _normType(ev['type']);
    if (const {'message', 'usermessage', 'chatmessage'}.contains(type)) {
      type = 'chat';
    }
    if (type == 'agenterror') type = 'agent_error';
    if (type == 'statusupdate' || type == 'agentstatus') {
      type = 'statusUpdate';
    }
    if (type == 'chatdelta') type = 'chatDelta';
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
      if (!stale) _noteStructured(ev, sessionUid: sessionUid);
      return;
    }
    // 历史帧(stale 窗外)不复活;ts<ack 本身不丢——先到/迟到
    // 本轮 delta 与终态靠 ack 相序+sid+标记判定,不靠 ack 时刻
    // 一刀切截断。陈旧 ack(ts 在发送窗外)在此同样被忽略。
    if (stale) return;
    // 历史标记先于缓冲/ack 过滤:历史帧不占 preAck 帽、不冒充
    // ack/回复/终态,outer/item 层标记同认。
    if (_historyMarked(ev) ||
        (outer != null && _historyMarked(outer, skipPayload: true))) {
      return;
    }
    final isUserChat =
        type == 'chat' && (_senderOf(ev) == 'user' || _isAckChat(ev));
    if (_awaitingAck && !_replaying && !_isAckChat(ev)) {
      // ack 前全帧缓冲:delta/全文/状态/错误一律延迟到 ack 后
      // 按 ts 重放判定,错误不抢先终态(ack 永不到 finish 兜底)。
      _bufferPreAck(ev, outer, sidVerified,
          sessionUid: sessionUid, requireSid: requireSidForContent);
      return;
    }
    if (outer != null && !isUserChat) {
      _noteStructured(outer, sessionUid: sessionUid);
    }
    if (!isUserChat) {
      _noteStructured(ev, sessionUid: sessionUid);
    } // 用户回显结构字段不污染分类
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
        // finish 无 ack 只定错误:停号 delta 内容不入回复流。
        if (_replayingErrorsOnly) return;
        if (_awaitingAck || stale || _historyMarked(ev)) return;
        if (requireSidForContent && !sidVerified) return;
        if ((_senderOf(ev) ?? 'assistant') != 'assistant') return;
        final deltaMap = ev['delta'] is Map ? (ev['delta'] as Map) : null;
        if (deltaMap != null && _historyMarked(deltaMap.cast<String, dynamic>())) return;
        // delta 字符串/content 分片列表/text/chunk 别名同认。
        String chunkOf(Object? v, [int depth = 0]) {
          if (depth > 8) return '';
          if (v is String) return v;
          if (v is List) {
            return v.take(256).map((e) {
              if (e is String) return e;
              if (e is Map) {
                return chunkOf(
                    e['text'] ?? e['value'] ?? e['content'], depth + 1);
              }
              return '';
            }).join();
          }
          if (v is Map) {
            return chunkOf(
                v['content'] ?? v['text'] ?? v['chunk'] ?? v['value'],
                depth + 1);
          }
          return '';
        }

        final chunk = ev['delta'] is String
            ? ev['delta'] as String
            : chunkOf(deltaMap?['content'] ?? deltaMap?['text'] ??
                deltaMap?['chunk'] ?? deltaMap?['value'] ??
                ev['text'] ?? ev['chunk']);
        if (chunk.isEmpty) return;
        final target = ev['targetEventId']?.toString() ?? '_default';
        if (target == expectedUserMsgId) return; // 增量毒:指向用户消息的 delta 不入回复流
        // delta 标记去重:id/seq/offset 标记带 target 入键,历史
        // 增量重放(同标记)不双拼;无标记靠 target|ts|chunk。
        final deltaId = (ev['id'] ?? deltaMap?['id'])?.toString().trim() ?? '';
        final seqMark = ev['seq'] ?? ev['sequence'] ?? ev['index'] ??
            ev['offset'] ?? ev['chunkIndex'] ?? ev['deltaIndex'] ??
            deltaMap?['seq'] ?? deltaMap?['offset'];
        // fidelity A:原版只按 delta id 去重;无 id/seq 标记的
        // 同 ts 同文合法重复 chunk 不得按 ts|chunk 误杀截断。
        final dedupKey = deltaId.isNotEmpty
            ? '$target|id|$deltaId'
            : seqMark != null
                ? '$target|seq|$seqMark'
                : '';
        if (dedupKey.isNotEmpty && !_seenDeltas.add(dedupKey)) return;
        seenRunning = true;
        if (!_terminalSuccess) settled = false; // settled 后宽限收 delta 不 unset
        if (!_streams.containsKey(target)) _order.add(target);
        _streams[target] = (_streams[target] ?? '') + chunk;
      case 'chat':
        final sender = _senderOf(ev) ?? '';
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
        if (_replayingErrorsOnly) return;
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
        final st = _statusOf(ev) ?? '';
        if (const {'running', 'thinking', 'working', 'pending'}.contains(st)) {
          seenRunning = true;
          if (!_terminalSuccess) settled = false;
        } else if (const {'error', 'failed', 'failure'}.contains(st)) {
          // 终态须 sid 匹配:无 sid 历史错误不信任定终态
          // (结构分类已在判定时刻记录)。
          if (!sidVerified || _terminalSuccess) return;
          final desc = (ev['description']?.toString() ?? 'Cue 任务运行出错').trim();
          if (desc.isNotEmpty) errorMsg = desc;
          settled = true;
        } else if (const {'stopped', 'cancelled', 'canceled', 'aborted',
          'completed', 'complete', 'done', 'success', 'succeeded'}
            .contains(st)) {
          if (_replayingErrorsOnly) return; // 无 ack 不结算成功终态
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
    if (ev['content'] is List) {
      final parts = <String>[];
      for (final item in ev['content'] as List) {
        if (item is String && item.trim().isNotEmpty) parts.add(item.trim());
        if (item is Map && !_historyMarked(item.cast<String, dynamic>())) {
          final v =
              (item['value'] ?? item['text'] ?? item['content'])
                      ?.toString()
                      .trim() ??
                  '';
          if (v.isNotEmpty) parts.add(v);
        }
      }
      if (parts.isNotEmpty) return parts.join('\n');
    }
    final raw = ev['content'] is String ? ev['content'] as String : '';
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
    OnAccepted? onAccepted,
  }) async {
    if (account.channel != AccountChannel.cue) {
      throw CueSendException('Cue 渠道账号不匹配,拒绝发送',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.protocolChanged);
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw CueSendException('Cue prompt 为空或超长,拒绝发送',
          outcome: TurnOutcome.notSubmitted);
    }
    if (account.proxyConfigured) {
      throw CueSendException('代理尚未接线:拒绝直连发送防出口泄漏',
          outcome: TurnOutcome.notSubmitted);
    }
    final guardBlock = ChannelFlow.sendOnceGuardBlock(
        account, DateTime.now().millisecondsSinceEpoch);
    if (guardBlock != null) {
      throw CueSendException(guardBlock.message,
          outcome: TurnOutcome.notSubmitted, kind: guardBlock.kind);
    }
    try {
      ChannelFlow.requireVerifiedSend(account);
    } on ChannelSendException catch (e) {
      throw CueSendException(e.message,
          outcome: TurnOutcome.notSubmitted, kind: e.kind);
    }
    // 门 epoch 复查:生产 transport 与 sendWithAntiBan 注入的
    // Zone epoch 两路都查(同 Hark);注入 transport 直调是
    // 测试缝。开关默认关:出站前 requireEpoch 零出站拒发。
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    final gateChecked = true;
    bool gateFlipped() =>
        gateChecked &&
        (!AccountChannelGate.allows(AccountChannel.cue) ||
            AccountChannelGate.epoch != epoch0);
    if (gateFlipped()) {
      throw CueSendException('Cue 渠道门关闭/代际翻转,未提交拒发',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.unknown);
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
        throw CueSendException('Cue 已受理但 accepted 落盘失败,中止不重发: $e',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.unknown,
            partialText: partialText);
      }
    }
    final t = transport ?? AccountProfileStoreBridge.cueSend;
    final msgId = cueId22();
    final sentAtMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final CueNativeResult result;
    try {
      result = await t(account, prompt: prompt, msgId: msgId, sentAtMs: sentAtMs);
    } on CueSendException catch (e) {
      // transport 自报 submitted 是受理证据:先恰一次落盘
      // accepted 再上抛,不留零触发窗口。
      if (e.outcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: e.partialText);
      }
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
      // POST_/帧证据确认已提交才记受理;PRE/未知不触发。
      if (outcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: partial);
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
    // ack 证据确认受理:先落盘 accepted,再判错误帧/终态/
    // 返回回复;无 ack 不触发(错误帧无 ack 时结局按既有
    // submitted 上抛,outbox 转 noReply 不重发)。
    if (acc.userMsgAcked) await fireAccepted(partialText: text);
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
    // 成功文本本身是受理证据:无 ack 也须在返回/门翻转上抛
    // 前恰一次落盘 accepted,不以零触发冒充幂等成功。
    await fireAccepted(partialText: text);
    // 在途门翻转:受理已先落盘(不可逆),回复按未知已提交
    // 上抛停号,不当正常成功返回(同 sendWithAntiBan 既有判)。
    if (gateFlipped()) {
      throw CueSendException('Cue 发送期间渠道门翻转,结果按未知已提交停号',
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
    CueTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
    OnAccepted? onAccepted,
  }) async {
    AccountChannelGate.require(AccountChannel.cue);
    final entryEpoch = AccountChannelGate.epoch;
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
    var gateEpoch = entryEpoch;
    var egressStarted = false;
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
      // 出站前 epoch 复查:入口后翻转(关/关后重开)一律
      // 未提交拒发,不以新 epoch 沿用旧选号/额度快照续打。
      try {
        AccountChannelGate.requireEpoch(AccountChannel.cue, gateEpoch);
      } on AccountGateClosedException {
        throw CueSendException('发送前渠道门翻转,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      egressStarted = true;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport, onAccepted: onAccepted), zoneValues: {#accountGateEpoch: gateEpoch});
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
      final eff = egressStarted && AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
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
        channel: AccountChannel.cue,
        send: (prompt, {reservation}) => CueSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
        sendWithAccepted: (prompt, {reservation, required onAccepted}) =>
            CueSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation, onAccepted: onAccepted),
      ),
    );
  }
}
