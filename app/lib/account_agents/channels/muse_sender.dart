// Muse 渠道协议发送(逐渠道第四项,手写对照原版 protocol_muse.rs
// send_and_stream_reply 逻辑,借方法不抄代码):
//   auth/check -> wake/lease-vm(standard/hatch_vm 轮换,50s 截止)
//   -> hatch/token + noise-notary-token(delegation.=CVM 机密实例)
//   -> Noise_XX_25519_AESGCM_SHA256 WS(wss 网关 /v1/noise)
//   -> POST /chat/subscribe(delta_stream) -> POST /chat/stream
//      (items text + node_id + capabilities delta_stream)
//   -> delta.text_append 累加 / delta.message_done 收尾;
//      审批 sentinel 事件 -> SERVICE_SENTINEL GET /approvals 核实,
//      只上报 NeedsApproval,永不自动批准(原版 auto-approve 不移植)。
// cookie/token 全程只在原生侧解密注入
// (AccountProfileStoreBridge.museSend),Dart 只收事件行与审批 JSON,
// 永不接触 cookie/token 真值。主号永不进此工具:只用小号,
// UI 启用确认与账号页均明示警告。
// 抗封(原版基础上加严自创):额度>=85 拒发、同出口多号拒发、
// 审批永不自动批、lease 轮询抖动。发送前 pickAndReserve 选号(冷却停轮/间隔/并发1/粘性),
// markUsed 持预留 token 落盘,错误经生产者冷却/NeedsAuth/协议变更;
// 代理未接线时配代理账号拒绝发送,绝不直连泄漏出口。
// TurnOutcome 三态:提交前失败=notSubmitted,写出后断连=unknown,
// 已提交无回复/待审批=submitted。Muse 仅 CVM 机密实例且确认
// 未提交时许 DOM 回退(ChannelFlow.fallbackStep 精确 CVM 词界),
// 其余失败只抛不降级重发。
// 诚实标注:未真机联调,实验性;附件上传/媒体/额度/旁聊未接。
// 期4b onAccepted:原生一轮整包返回事件行,Dart 无中途 ack
// 回调;受理证据(POST 相位/部分文本/审批/结构错误)确认后
// 返回回复/抛 submitted 前恰一次 await onAccepted 落盘,
// 无证据(空结果/PRE/未知)不触发不冒充(同 Cue 迟记姿势)。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart'
    show ApprovalCapability, MemberKind, ProviderCapabilityDescriptor,
        ProxyCapability, QuotaCapability;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';

/// 原生一轮结果:lines 为 daemon 事件 JSON 行,approvalJson 为
/// sentinel GET /approvals 原文(均不含凭据)。
typedef MuseNativeResult = ({List<String> lines, String? approvalJson});

typedef MuseTransport = Future<MuseNativeResult> Function(
  AccountRecord account, {
  required String prompt,
  required String nodeId,
});

class MuseSendException implements Exception {
  MuseSendException(
    this.message, {
    required this.outcome,
    this.kind = ChannelErrorKind.unknown,
    this.cvmFallback = false,
    this.needsApproval = false,
    this.approvalId,
    this.partialText = '',
  });
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;

  /// CVM 机密实例且未提交:唯一许 DOM 回退的 Muse 情形。
  final bool cvmFallback;

  /// 审批 sentinel 命中:已提交待人工审批,永不自动批准。
  final bool needsApproval;
  final String? approvalId;
  final String partialText;
  @override
  String toString() => 'MuseSendException($outcome,$kind): $message';
}

/// 变体归一化:全角 ASCII/标点、percent 编码、camelCase、
/// 分隔符(-/_/./空格/斜杠)统一成小写 token,防 approval-request /
/// approvalRequest / approval%2Erequest / approval。request 等
/// 同类变体绕过审批判定(2.6.43d 自查)。
String _fullwidthToAscii(String s) => String.fromCharCodes(s.runes.map((r) {
      if (r >= 0xFF01 && r <= 0xFF5E) return r - 0xFEE0;
      if (r == 0x3002 || r == 0xFF0E) return 0x2E; // 。．
      if (r == 0x3000) return 0x20;
      return r;
    }));

String _percentDecodeLoose(String s) {
  var out = s;
  for (var i = 0; i < 2; i++) {
    final next = out.replaceAllMapped(RegExp(r'%([0-9A-Fa-f]{2})'), (m) {
      final code = int.parse(m.group(1)!, radix: 16);
      return (code >= 0x20 && code < 0x7F) ? String.fromCharCode(code) : m.group(0)!;
    });
    if (next == out) break;
    out = next;
  }
  return out;
}

List<String> _normTokens(String raw) {
  // 同形字/零宽先折叠(C6):西里尔 аpproval_request、
  // appro\u200bval_request 与 approval_request 同判,
  // 不因 _fullwidthToAscii 不认同形字漏审批信号。
  var s = _percentDecodeLoose(
      _fullwidthToAscii(ChannelFlow.foldConfusables(raw.trim())));
  s = s.replaceAllMapped(
    RegExp(r'([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])'),
    (m) => m.group(1) != null ? '${m.group(1)} ${m.group(2)}' : '${m.group(3)} ${m.group(4)}',
  );
  return s
      .toLowerCase()
      .split(RegExp(r'[^a-z0-9]+'))
      .where((e) => e.isNotEmpty)
      .toList();
}

String _normKey(String raw) => _normTokens(raw).join('_');

const _terminalStatus = {
  'resolved', 'approved', 'denied', 'dismissed', 'expired',
  'cancelled', 'canceled', 'completed', 'complete', 'done',
};
const _pendingApprovalStatus = {
  'pending', 'waiting', 'waiting_approval', 'awaiting_approval',
  'approval_pending', 'approval_required', 'requires_action',
  'action_required', 'needs_approval', 'needs_review',
  'pending_approval', 'open', 'created',
};

/// status 变体归一化:字符串数字/全角/percent/camel/分隔符,以及
/// status 为列表/嵌套 map({state:pending}) 时取内层标量。
String _statusNorm(Object? v, [int depth = 0]) {
  if (depth > 3 || v == null) return '';
  if (v is String) return _normKey(v);
  if (v is num || v is bool) return '$v'.toLowerCase();
  if (v is List) {
    for (final e in v) {
      final s = _statusNorm(e, depth + 1);
      if (s.isNotEmpty) return s;
    }
    return '';
  }
  if (v is Map) {
    for (final k in ['status', 'state', 'value', 'code', 'name']) {
      final s = _statusNorm(v[k], depth + 1);
      if (s.isNotEmpty) return s;
    }
  }
  return '';
}

/// status 混合值(C6):resolved_pending 类终态+pending 同现
/// 按 pending fail-closed,不认终态清待批。
bool _statusIsPending(String status) {
  if (_pendingApprovalStatus.contains(status)) return true;
  final toks = status.split('_').toSet();
  return toks.intersection({'pending', 'waiting', 'awaiting'}).isNotEmpty;
}

bool _statusIsTerminal(String status) =>
    _terminalStatus.contains(status) && !_statusIsPending(status);

bool _truthyFlag(Object? v) {
  if (v is bool) return v;
  if (v is num) return v != 0;
  if (v is String) {
    return const {'true', 'yes', '1', 'on', 'required', 'pending'}
        .contains(_normKey(v));
  }
  return false;
}

/// 文本字段变体提取:字符串直取;列表 parts / map{text,content,
/// value} 递归拼;数字/布尔等畸形标记(不静默丢弃冒充完整回复)。
(String, bool) _extractText(Object? v, [int depth = 0]) {
  if (v == null) return ('', false);
  if (v is String) return (v, false);
  if (depth > 4) return ('', true);
  if (v is List) {
    final buf = StringBuffer();
    var bad = false;
    for (final e in v) {
      final (t, b) = _extractText(e, depth + 1);
      buf.write(t);
      bad = bad || b;
    }
    return (buf.toString(), bad);
  }
  if (v is Map) {
    // part 角色封堵(C7):transcript/content 内嵌 tool/system/
    // user/function part 文本不拼入回复,标畸形 fail-closed;
    // type:text/output_text 等良性 part 不受影响。
    for (final rk in ['role', 'type', 'kind', 'sender', 'author']) {
      final rv = v[rk];
      if (rv is String) {
        final toks = _normTokens(rv).toSet();
        if (toks
            .intersection(
                {'tool', 'system', 'user', 'function', 'developer', 'human'})
            .isNotEmpty) {
          return ('', true);
        }
      }
    }
    for (final k in ['text', 'content', 'value', 'delta']) {
      if (v.containsKey(k)) return _extractText(v[k], depth + 1);
    }
    return ('', true);
  }
  return ('', true);
}

/// 审批事件判定(对照原版 is_explicit_muse_approval_event):
/// status/list 结尾不算;终态不算(否定终态 not_resolved 算待批);
/// 否定需求(not_approval_request/approval_not_required)不算;
/// 其余 approval/permission/review/sentinel/egress 需求形态
/// (分隔符/camel/percent/全角变体归一后)一律算待审批。
bool isMuseApprovalEvent(String raw) {
  final tokens = _normTokens(raw);
  if (tokens.isEmpty) return false;
  final set = tokens.toSet();
  // status/list 结尾本身不算,但 pending_approval_status 这类
  // 带 pending/required 需求词的状态事件仍是待审批证据。
  if ((tokens.last == 'status' || tokens.last == 'list') &&
      set.intersection({'pending', 'required', 'waiting', 'awaiting'}).isEmpty) {
    return false;
  }
  final negatedTerminal = tokens.asMap().entries.any((e) =>
      (e.value == 'not' || e.value == 'no' || e.value == 'never') &&
      e.key + 1 < tokens.length &&
      _terminalStatus.contains(tokens[e.key + 1]));
  // 终态名与 pending 同现 fail-closed(C6):
  // approval_resolved_pending_request 不写墓碑抑制真待批,
  // 按待审批处理;纯终态 approval_request_resolved 不受影响。
  if (set.intersection(_terminalStatus).isNotEmpty &&
      set.intersection({'pending', 'waiting', 'awaiting'}).isNotEmpty &&
      set.intersection({'approval', 'permission', 'review', 'sentinel'})
          .isNotEmpty) {
    return true;
  }
  if (set.intersection(_terminalStatus).isNotEmpty && !negatedTerminal) {
    return false;
  }
  // 否定需求:not/no/never 紧邻 approval/permission/review/
  // required/needed/action,且非否定终态形态。
  if (!negatedTerminal) {
    for (var i = 0; i + 1 < tokens.length; i++) {
      if (const {'not', 'no', 'never'}.contains(tokens[i]) &&
          const {'approval', 'permission', 'review', 'required', 'needed', 'action'}
              .contains(tokens[i + 1])) {
        return false;
      }
    }
    if (set.contains('not') &&
        (set.contains('required') || set.contains('needed'))) {
      return false;
    }
  }
  final subject = set.intersection({'approval', 'permission', 'review'});
  if (subject.isNotEmpty) {
    if (tokens.length == 1) return true;
    const demand = {
      'request', 'requested', 'required', 'pending', 'waiting',
      'awaiting', 'needed', 'needs', 'requires', 'action',
      'egress', 'sentinel', 'task', 'created', 'open',
    };
    if (set.intersection(demand).isNotEmpty) return true;
    if (const {'approval', 'permission', 'review'}.contains(tokens.first)) {
      return true;
    }
  }
  if (set.contains('sentinel') && set.contains('approval')) return true;
  if (set.contains('egress') &&
      (set.contains('approval') || set.contains('request'))) {
    return true;
  }
  if (set.contains('requires') && set.contains('action')) return true;
  if (set.contains('needs') &&
      (set.contains('review') || set.contains('approval'))) {
    return true;
  }
  return false;
}

/// 事件累加器(对照原版 process_muse_event_line 核心):
/// delta.text_append 前缀去重累加,delta.message_done 以
/// display_text/transcript 兜底并收尾,message.assistant 全文,
/// message.user 跳过,审批 sentinel 只记录不上报批准。
class MuseStreamAccumulator {
  MuseStreamAccumulator({this.expectedNodeId = ''});

  /// 本轮 node_id(fidelity A):原版以 message.user 匹配
  /// node 后绑定 origin/execution,异轮事件整行丢弃;
  /// 空=不绑定(直调累加器测试)。
  final String expectedNodeId;
  String? _originId;
  String? _executionId;
  final _ignoredExecutions = <String>{};
  String _activityCode = '';
  int _subagentCount = 0;
  bool _sawBenignDone = false;
  String _text = '';
  String _bubble = '';
  bool finished = false;
  bool approvalSignal = false;
  String? approvalId;
  String? sessionId;
  String? errorMsg;
  ChannelErrorKind? structuredKind;
  bool malformedSentinel = false;
  final pendingApprovalIds = <String>{};
  final decidedApprovalIds = <String>{};
  bool unknownApproval = false;
  bool get hasPendingApproval => unknownApproval || pendingApprovalIds.isNotEmpty || (approvalSignal && approvalId == null);

  // B7 sentinel 空队列证据(GET /approvals 回空/全终态):
  // pending 已空时 unknown 可清除,不永砖待审批。
  void noteApprovalQueueEmpty() {
    if (pendingApprovalIds.isEmpty) {
      unknownApproval = false;
      approvalSignal = false;
      approvalId = null;
    }
  }

  String get text => _text.trim();

  // 已完成气泡指纹(C7):message_start 重置后整气泡重放
  // 不双计;只认足够长气泡,短句合法多气泡重复不误杀。
  final _seenBubbles = <String>{};

  // 重放前缀扣住(C7):新气泡首片只是已完成气泡的真前缀
  // 时先扣住不入正文,等后续片判定补全重放/延伸/分叉新
  // 气泡;done/start 时未补全的扣住片按重放残片丢弃。
  String _heldReplay = '';
  String _heldSeen = '';

  void _append(String chunk) {
    if (chunk.isEmpty) return;
    // 扣住片续判(C7)。
    if (_heldReplay.isNotEmpty) {
      final seen = _heldSeen;
      final ct = chunk.trim();
      // 后续片整气泡重发/延伸:扣住前缀作废,按重放处理。
      if (ct == seen || (ct.length > seen.length && ct.startsWith(seen))) {
        _heldReplay = '';
        _heldSeen = '';
        _bubble = seen;
        if (ct.length > seen.length) {
          final suffix = ct.substring(seen.length);
          _text += suffix;
          _bubble = ct;
        }
        return;
      }
      // 同一前缀片重发:仍扣住,不叠加。
      if (ct == _heldReplay) return;
      final candidate = _heldReplay + chunk;
      if (candidate == seen || seen.startsWith(candidate)) {
        if (candidate == seen) {
          _heldReplay = '';
          _heldSeen = '';
          _bubble = seen;
        } else {
          _heldReplay = candidate;
        }
        return;
      }
      if (candidate.startsWith(seen)) {
        // 补全后延伸:只入延伸后缀(分隔已由 message_start 入)。
        final suffix = candidate.substring(seen.length);
        _heldReplay = '';
        _heldSeen = '';
        _text += suffix;
        _bubble = candidate;
        return;
      }
      // 分叉:合法新气泡,扣住前缀如实入正文不丢失。
      final flushed = _heldReplay + chunk;
      _heldReplay = '';
      _heldSeen = '';
      _text += flushed;
      _bubble = flushed;
      return;
    }
    // 气泡重放包含(C7):新气泡首 chunk 与已完成长气泡相等
    // 或以其为前缀,是重放不入 _text;后续延伸只入新后缀。
    // 首 chunk 只是已完成气泡真前缀(>=6)先扣住续判。
    if (_bubble.isEmpty && _seenBubbles.isNotEmpty) {
      final ct = chunk.trim();
      final seenSorted = _seenBubbles.toList()
        ..sort((a, b) => b.length.compareTo(a.length));
      for (final seen in seenSorted) {
        if (ct == seen) {
          _bubble = chunk;
          return;
        }
        if (ct.length > seen.length && ct.startsWith(seen)) {
          _bubble = seen;
          chunk = ct.substring(seen.length);
          break;
        }
        if (ct.length >= 6 &&
            ct.length < seen.length &&
            seen.startsWith(ct)) {
          _heldReplay = ct;
          _heldSeen = seen;
          return;
        }
      }
    }
    // 无 message_start 的整气泡分片重放:当前长气泡本身即
    // 已完成面,真前缀片同样扣住续判,不双计。
    if (_bubble.trim().length >= 16 &&
        chunk.trim().length >= 6 &&
        chunk.trim().length < _bubble.trim().length &&
        _bubble.trim().startsWith(chunk.trim())) {
      _heldSeen = _bubble.trim();
      _heldReplay = chunk.trim();
      _bubble = '';
      return;
    }
    // 前缀去重加强:不设原版 >=4 字门槛,短气泡全量重发也不重复。
    if (_bubble.isNotEmpty) {
      if (chunk == _bubble) return;
      if (chunk.startsWith(_bubble)) chunk = chunk.substring(_bubble.length);
      if (chunk.isEmpty) return;
      // 全尾段重发(C7):chunk 整片等于 _bubble 长尾段
      // (>=6)无新字,整片丢弃不把尾段再拼一遍。
      if (chunk.length >= 6 && _bubble.endsWith(chunk)) return;
      // delta 重叠后缀(C7):chunk 以 _bubble 长尾段开头是
      // 重叠重发,只入非重叠后缀;指纹 >=6 防短增量误合并。
      final maxK = chunk.length - 1 < _bubble.length
          ? chunk.length - 1
          : _bubble.length;
      for (var k = maxK; k >= 6; k--) {
        if (_bubble.endsWith(chunk.substring(0, k))) {
          chunk = chunk.substring(k);
          break;
        }
      }
      if (chunk.isEmpty) return;
    }
    _text += chunk;
    _bubble += chunk;
  }

  void pushLine(String line) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) return;
    Object? decoded;
    try {
      decoded = jsonDecode(trimmed);
    } catch (_) {
      // 畸形行 fail-closed:非空行解析失败不得静默忽略当完成。
      malformedSentinel = true;
      final rawTokens = _normTokens(trimmed).toSet();
      if (rawTokens.intersection({'approval', 'sentinel', 'permission'}).isNotEmpty) {
        approvalSignal = true;
        unknownApproval = true;
      }
      return;
    }
    if (decoded is! Map) {
      malformedSentinel = true;
      return;
    }
    final ev = decoded.cast<String, dynamic>();
    // 事件名别名/变体:event/event_name/type/name,大小写/分隔符/
    // camel/percent/全角归一成 token 串(delta_text_append)。
    var name = '';
    for (final k in ['event', 'event_name', 'eventName', 'type', 'name']) {
      final v = ev[k];
      if (v == null) continue;
      if (v is! String) {
        malformedSentinel = true;
        continue;
      }
      if (name.isEmpty && v.trim().isNotEmpty) name = v;
    }
    final low = _normKey(name);
    if (ev['payload'] != null && ev['payload'] is! Map) malformedSentinel = true;
    var payload = ev['payload'] is Map
        ? (ev['payload'] as Map).cast<String, dynamic>()
        : const <String, dynamic>{};
    // payload 缺失时 data/delta 子对象承载同字段(变体信封)。
    if (payload.isEmpty) {
      for (final k in ['data', 'delta', 'result']) {
        if (ev[k] is Map) {
          payload = (ev[k] as Map).cast<String, dynamic>();
          break;
        }
      }
    }
    // session 绑定:首个 session_id/sessionId/conversation_id 定
    // 本轮会话,异 session 事件整行不采信(文本/审批/错误不污染
    // 本轮)且标畸形 fail-closed,不冒充本轮回复/终态。
    // 非标量(session_id:["s2"])/嵌套异值(meta.session_id、
    // session:{id})同标 malformed(C6),不因 sidOf 只认标量
    // 顶层而放行异 session 文本污染。
    final sidValues = <String>{};
    var sidMalformed = false;
    void scanSid(Object? node, int depth) {
      if (depth > 4 || node is! Map) return;
      for (final e in node.entries) {
        final k = _normKey('${e.key}');
        if (const {'transcript', 'messages', 'message', 'content', 'text'}
            .contains(k)) {
          continue;
        }
        if (k == 'session_id' || k == 'conversation_id') {
          final v = e.value;
          if (v is String && v.trim().isNotEmpty) {
            sidValues.add(v.trim());
          } else if (v is num) {
            sidValues.add('$v');
          } else if (v != null) {
            sidMalformed = true;
          }
          continue;
        }
        if ((k == 'session' || k == 'conversation') && e.value is Map) {
          final inner = (e.value as Map)['id'];
          if (inner is String && inner.trim().isNotEmpty) {
            sidValues.add(inner.trim());
          } else if (inner is num) {
            sidValues.add('$inner');
          } else if (inner != null) {
            sidMalformed = true;
          }
        }
        if (e.value is Map) scanSid(e.value, depth + 1);
      }
    }

    scanSid(ev, 0);
    if (sidMalformed || sidValues.length > 1) {
      malformedSentinel = true;
      return;
    }
    final sid = sidValues.isEmpty ? '' : sidValues.single;
    if (sid.isNotEmpty) {
      if (sessionId == null) {
        sessionId = sid;
      } else if (sessionId != sid) {
        malformedSentinel = true;
        return;
      }
    }
    // origin/execution 绑定(fidelity A,原版 process_muse_
    // event_line):message.user 匹配本轮 node 才绑定;异轮
    // execution 记忽略集,origin/execution 不符的 delta/
    // assistant/done/审批/错误整行不采信。
    String? metaStr(List<String> path) {
      Object? cur = payload;
      for (final k in path) {
        if (cur is Map) {
          cur = cur[k];
        } else {
          return null;
        }
      }
      final s = cur is String ? cur.trim() : '';
      return s.isEmpty ? null : s;
    }

    final evOrigin = metaStr(['chat_context', 'device_id']) ??
        metaStr(['metadata', 'client_device_id']);
    final evExecution =
        metaStr(['metadata', 'root_message_execution_id']);
    if (expectedNodeId.isNotEmpty) {
      if (low == 'message_user') {
        final candidates = <Object?>[
          ev['node_id'], ev['client_node_id'], ev['request_id'],
          ev['message_id'], ev['id'],
          payload['node_id'], payload['client_node_id'],
          payload['request_id'], payload['message_id'], payload['id'],
          metaStr(['metadata', 'node_id']),
          metaStr(['metadata', 'client_node_id']),
        ];
        if (candidates.any((c) => '$c'.trim() == expectedNodeId)) {
          _executionId ??= evExecution;
          _originId ??= evOrigin;
        } else if (evExecution != null && evExecution != _executionId) {
          _ignoredExecutions.add(evExecution);
        }
      }
      if (evExecution != null &&
          _ignoredExecutions.contains(evExecution)) {
        return;
      }
      if ((_originId != null && evOrigin != null && _originId != evOrigin) ||
          (_executionId != null &&
              evExecution != null &&
              _executionId != evExecution)) {
        return;
      }
    }
    // subagent lane(fidelity A):stream_lane/transcript_surface
    // =subagent 的文本/done 不是根回复,原版只计活动/审批。
    final isSubagentLane = [ev, payload].any((m) =>
        '${m['stream_lane'] ?? ''}'.trim().toLowerCase() == 'subagent' ||
        '${m['transcript_surface'] ?? ''}'.trim().toLowerCase() ==
            'subagent');
    // 终态审批事件的 status=denied/expired 不是账号错误,不进结构分类。
    final lowStatus0 = _statusNorm(payload['status'] ?? payload['state'] ?? ev['status'] ?? ev['state']);
    final nameTokens = _normTokens(name).toSet();
    final approvalish = nameTokens
        .intersection({'approval', 'permission', 'review', 'sentinel'}).isNotEmpty;
    if (!(approvalish && _terminalStatus.contains(lowStatus0))) {
      for (final m in [ev, payload]) {
        final k = ChannelFlow.structuredErrorKind(m);
        if (k != null) {
          structuredKind = structuredKind == null ? k : ChannelFlow.mergeKind(structuredKind!, k);
        }
      }
    }

    // id/status 同节点绑定:不跨子对象拼凑(A 对象 id + B 对象
    // status 不得合成终态/待批)。列表形态(approvals:[{id,status}])
    // 逐项绑定,多 id 逐个结算,不因多 id 整批未知/误清。
    final bound = <({String id, String status})>[];
    var boundOverflow = false;
    void collectBound(Object? node, bool ctx, int depth) {
      if (depth > 6) {
        boundOverflow = true;
        return;
      }
      if (node is List) {
        for (final e in node) {
          collectBound(e, ctx, depth + 1);
        }
        return;
      }
      if (node is! Map) return;
      final m = node.cast<String, dynamic>();
      var ownId = '';
      for (final k in ['approval_id', 'approvalId', 'approvalID']) {
        final v = m[k];
        if (v is String && v.trim().isNotEmpty) ownId = v.trim();
        if (v is num) ownId = '$v';
        if (ownId.isNotEmpty) break;
      }
      if (ownId.isEmpty && (ctx || (depth == 0 && approvalish))) {
        final v = m['id'];
        if (v is String && v.trim().isNotEmpty) ownId = v.trim();
        if (v is num) ownId = '$v';
      }
      if (ownId.isNotEmpty) {
        bound.add((id: ownId, status: _statusNorm(m['status'] ?? m['state'])));
      }
      // B7 bound 上下文收窄到审批键:generic items/data/
      // result/request/pending/action 只遍历找 explicit
      // approval_id,不作审批上下文——payload:{items:[{id,
      // status:open}]} 不误报 pending 砖成功回复。
      const ctxKeys = {
        'approval', 'sentinel', 'approvals', 'pending_approvals',
        'approval_request', 'permission', 'review',
      };
      for (final k in [...ctxKeys, 'data', 'result', 'request', 'items']) {
        final nestedAp = m[k];
        if (nestedAp is Map || nestedAp is List) {
          collectBound(nestedAp, ctx || ctxKeys.contains(k), depth + 1);
        }
      }
    }

    // 审批事件本身即上下文(items 内 generic id 可打捞);
    // 非审批事件 generic items 不作上下文(B7)。
    // 信封合并扫描(C6):payload bound 不掩盖顶层待批,
    // 两层都收,同 id 非终态优先(下方 boundById)。
    collectBound(payload, approvalish, 0);
    collectBound(ev, approvalish, 0);
    // 同 id 多 status:非终态优先(fail-closed 不假终态清待批)。
    final boundById = <String, String>{};
    for (final b in bound) {
      final prev = boundById[b.id];
      if (prev == null ||
          (_statusIsTerminal(prev) && !_statusIsTerminal(b.status))) {
        boundById[b.id] = b.status;
      }
    }
    final eventApproval = isMuseApprovalEvent(name);
    // 终态名+pending 同现不是终态(C6),不落墓碑。
    final terminalEvent = approvalish &&
        nameTokens.intersection(_terminalStatus).isNotEmpty &&
        nameTokens
            .intersection({'pending', 'waiting', 'awaiting'}).isEmpty &&
        !nameTokens.contains('not') &&
        !nameTokens.contains('no');
    // 布尔/字符串数字审批标志与 pending 类 status(任意事件,
    // 含 message_done status=waiting_approval)同样是待审批证据,
    // 不因事件名无 approval 而当成功回复供数。
    bool flagIn(Map<String, dynamic> m, [int depth = 0]) {
      if (const [
        'requires_approval', 'approval_required', 'needs_approval',
        'needs_review', 'requires_action', 'approval_pending',
        'sentinel_pending', 'pending_approval', 'waiting_approval',
        'awaiting_approval', 'approval_waiting', 'egress_approval',
        'approval_egress',
      ].any((k) => _truthyFlag(m[k]))) {
        return true;
      }
      // 嵌套 approval/sentinel 对象内 required/pending 标志;
      // B7 generic data.required 不算审批(表单必填误报)。
      if (depth < 3) {
        for (final k in ['approval', 'sentinel']) {
          final nestedFlag = m[k];
          if (nestedFlag is Map) {
            final nm = nestedFlag.cast<String, dynamic>();
            if (_truthyFlag(nm['required']) || _truthyFlag(nm['pending'])) {
              return true;
            }
            if (flagIn(nm, depth + 1)) return true;
          }
        }
        // payload/data 内 explicit 审批标志打捞(B7),但其
        // required/pending generic 键不算。
        for (final k in ['data', 'result', 'payload']) {
          final nestedFlag = m[k];
          if (nestedFlag is Map &&
              flagIn(nestedFlag.cast<String, dynamic>(), depth + 1)) {
            return true;
          }
        }
      }
      return false;
    }
    final boolFlag = flagIn(ev) || flagIn(payload);
    // status 双层合并(C6):payload 终态不掩盖顶层 pending。
    final statusPending = _statusIsPending(lowStatus0) ||
        _statusIsPending(
            _statusNorm(ev['status'] ?? ev['state'])) ||
        _statusIsPending(
            _statusNorm(payload['status'] ?? payload['state'])) ||
        boundById.values.any(_statusIsPending);
    final approvalEvidence =
        eventApproval || boolFlag || statusPending || boundById.isNotEmpty;
    if (boundOverflow && approvalish) {
      approvalSignal = true;
      unknownApproval = true;
    } else if (approvalEvidence) {
      var sawPending = false;
      var sawTerminal = false;
      // 同载荷多 id 混合待批/终态:跨子对象拼凑不可信,未知待批
      // 且终态不落墓碑(防 B 对象 resolved 终结 A 对象待批)。
      final mixedBound = boundById.length > 1 &&
          boundById.values.any(_statusIsPending) &&
          boundById.values.any(_statusIsTerminal);
      if (mixedBound) unknownApproval = true;
      for (final e in boundById.entries) {
        final isTerminal = _statusIsTerminal(e.value) ||
            (e.value.isEmpty && terminalEvent);
        if (isTerminal && !_statusIsPending(e.value)) {
          sawTerminal = true;
          if (!mixedBound) {
            decidedApprovalIds.add(e.key); // 墓碑:乱序/重放 pending 不复活
            pendingApprovalIds.remove(e.key);
          }
        } else if (eventApproval ||
            boolFlag ||
            statusPending ||
            _statusIsPending(e.value)) {
          if (!decidedApprovalIds.contains(e.key)) {
            sawPending = true;
            pendingApprovalIds.add(e.key);
          }
        }
      }
      if (boundById.isEmpty &&
          (eventApproval || boolFlag || statusPending) &&
          !terminalEvent &&
          (statusPending || !_statusIsTerminal(lowStatus0))) {
        sawPending = true;
        unknownApproval = true;
      }
      if (sawPending) {
        approvalSignal = true;
        if (pendingApprovalIds.isNotEmpty) {
          approvalId = pendingApprovalIds.first;
        }
      } else if (sawTerminal) {
        // B7 全终态+空队列清 unknown:混合多 id 后逐个终态
        // 结算完,unknown 不永砖;仍有 pending 时不清。
        if (pendingApprovalIds.isEmpty &&
            boundById.isNotEmpty &&
            boundById.values.every((v) =>
                _terminalStatus.contains(v) ||
                (v.isEmpty && terminalEvent))) {
          unknownApproval = false;
        }
        // 终态不清未知:已知 id 终态不能证明无 id 待审批已决。
        if (pendingApprovalIds.isEmpty && !unknownApproval) {
          approvalSignal = false;
          approvalId = null;
        } else if (pendingApprovalIds.isNotEmpty) {
          approvalSignal = true;
          approvalId = pendingApprovalIds.first;
        } else {
          approvalSignal = true;
          approvalId = null;
        }
      }
    }
    // payload 错误码字段(code/error_code/type)同样参与分类:
    // 事件名无 error 时 rate_limited/account_disabled 不得漏判。
    final nested = payload['error'] is Map ? (payload['error'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    // 只认结构化 code/status/error 对象;正文 message 文本不分类,
    // 正常回复谈验证码/封禁不得误停吞回复。数字码/字符串数字/
    // errors 列表/error 字符串形态一并纳入(变体不漏 429 冷却)。
    String codeStr(Object? v) =>
        v is String ? v : (v is num ? '$v' : '');
    final errParts = <String>[
      codeStr(payload['code']), codeStr(payload['error_code']),
      codeStr(payload['errorCode']), codeStr(ev['code']),
      codeStr(ev['error_code']), codeStr(nested['code']),
      codeStr(nested['type']), codeStr(payload['error']),
      codeStr(ev['error']),
    ];
    final errorsList = payload['errors'] ?? ev['errors'];
    if (errorsList is List) {
      for (final e in errorsList.take(8)) {
        if (e is Map) {
          errParts.add(codeStr(e['code'] ?? e['error_code'] ?? e['type'] ?? e['status']));
        } else {
          errParts.add(codeStr(e));
        }
      }
    }
    // pending/终态审批 status 不是账号错误码,不进分类误停。
    if (!_pendingApprovalStatus.contains(lowStatus0) &&
        !_terminalStatus.contains(lowStatus0)) {
      errParts.add(codeStr(payload['status']));
    }
    errParts.add(codeStr(nested['status']));
    final errCode = errParts.where((e) => e.isNotEmpty).join(' ');
    final isErrorEvent = nameTokens.intersection({'error', 'failed', 'failure'}).isNotEmpty ||
        nested.isNotEmpty ||
        codeStr(payload['error']).isNotEmpty ||
        codeStr(ev['error']).isNotEmpty;
    if (isErrorEvent || errCode.isNotEmpty) {
      final kind = ChannelFlow.classifyNativeError('$low $errCode');
      if (isErrorEvent || kind != ChannelErrorKind.network) {
        if (errorMsg == null || ChannelFlow.classifyNativeError(errorMsg!) == ChannelErrorKind.network) {
          errorMsg = errCode.isEmpty ? name : errCode;
        }
      }
    }
    switch (low) {
      case 'message_user':
        return;
      case 'agent_status':
        // 活动跟踪(fidelity A):waiting/running_tool/子代理
        // 未清时 message_done 不算终态;done 后 idle 才收尾。
        _activityCode = _statusNorm(payload['activity_code'] ??
            payload['status'] ??
            payload['state'] ??
            payload['phase'] ??
            payload['activity'] ??
            ev['activity_code']);
        final cnt = payload['count'] ?? payload['subagent_count'];
        _subagentCount = cnt is num ? cnt.toInt() : 0;
        const idleCodes = {
          '', 'idle', 'ready', 'done', 'completed', 'finished',
          'stopped', 'available', 'standby', 'online', 'sleeping',
          'waiting_for_user', 'waiting_input',
        };
        if (idleCodes.contains(_activityCode) &&
            _subagentCount == 0 &&
            _sawBenignDone) {
          finished = true;
        } else if (!idleCodes.contains(_activityCode) ||
            _subagentCount > 0) {
          finished = false;
        }
      case 'delta_message_start' || 'message_start':
        if (isSubagentLane) return;
        finished = false;
        _sawBenignDone = false;
        // 完成气泡入指纹集(C7),重置后重放同气泡不双计。
        if (_bubble.trim().length >= 16) _seenBubbles.add(_bubble.trim());
        _bubble = '';
        _heldReplay = '';
        _heldSeen = '';
        if (_text.trim().isNotEmpty && !_text.endsWith('\n')) _text += '\n\n';
      case 'delta_text_append' || 'text_append':
        if (isSubagentLane) return;
        if (finished) finished = false; // done 后 append 重开,旧 finished 不掩盖截断
        _sawBenignDone = false;
        final (chunk, badChunk) = _extractText(
            payload['text'] ?? payload['content'] ?? payload['delta'] ?? ev['text']);
        if (badChunk) malformedSentinel = true;
        _append(chunk);
      case 'message_assistant' || 'assistant_message':
        if (isSubagentLane) return;
        final (t, badT) = _extractText(
            payload['text'] ?? payload['content'] ?? ev['text'] ?? ev['content']);
        if (badT) malformedSentinel = true;
        // done 后改写重开(C7):迟到全文替换不冒充终态,
        // 须新 done 才 finished;与已收互非延伸标 malformed
        // 且不覆写已收 partial。done 前延伸/首全文照常采纳。
        final tt = t.trim();
        final cur = _text.trim();
        if (tt.isNotEmpty && tt != cur && !cur.startsWith(tt)) {
          if (cur.isEmpty || tt.startsWith(cur)) {
            _text = t;
            _bubble = tt;
            if (finished) finished = false;
          } else if (_bubble.trim().isNotEmpty &&
              tt.startsWith(_bubble.trim())) {
            // 多气泡:assistant 全文只延伸当前气泡,补后缀。
            _text = cur + tt.substring(_bubble.trim().length);
            _bubble = tt;
            if (finished) finished = false;
          } else {
            malformedSentinel = true;
            if (finished) finished = false;
          }
        }
      case 'delta_message_done' || 'message_done':
        if (isSubagentLane) return;
        // 未补全扣住片是重放残片,done 时丢弃不入正文(C7)。
        _heldReplay = '';
        _heldSeen = '';
        final doneErrTokens =
            _normTokens('${payload['error'] ?? ev['error'] ?? ''}').toSet();
        if (doneErrTokens
            .intersection({'approval', 'permission', 'sentinel', 'review'})
            .isNotEmpty) {
          approvalSignal = true;
          unknownApproval = true;
        }
        // finish_reason/status 截断形态(length/max_tokens/failed/
        // cancelled/incomplete/tool_calls 等)不得冒充完整终态;
        // 未知 finish_reason 同样 fail-closed 按截断。
        final finishReason = _statusNorm(payload['finish_reason'] ??
            payload['finishReason'] ??
            payload['stop_reason'] ??
            payload['stopReason'] ??
            ev['finish_reason']);
        const benignFinish = {
          '', 'stop', 'end_turn', 'complete', 'completed', 'done',
          'ok', 'success', 'finished', 'natural',
        };
        const badStatus = {
          'failed', 'error', 'cancelled', 'canceled', 'incomplete',
          'truncated', 'timeout', 'aborted',
          // 原版 muse_message_done_has_pending_work:运行中
          // 状态不是终态。
          'running', 'in_progress', 'waiting_for_subagents',
          'waiting_subagent', 'running_tool', 'executing',
        };
        // pending work(fidelity A,原版同名判定):actions/
        // 后台任务/未决 placeholders/transcript 未决 tool
        // 任一存在,done 只是阶段完成不得冒充整轮终态。
        bool pendingWork() {
          final actions = payload['actions'] ?? ev['actions'];
          if (actions is List && actions.isNotEmpty) return true;
          final bg = payload['background_job_id'] ?? ev['background_job_id'];
          if (bg is String && bg.trim().isNotEmpty) return true;
          if (payload['is_background'] == true ||
              ev['is_background'] == true) {
            return true;
          }
          final placeholders =
              payload['placeholders'] ?? ev['placeholders'];
          if (placeholders is List &&
              placeholders.any((ph) =>
                  ph is Map &&
                  (ph['resolved'] == false ||
                      const {'pending', 'running', 'in_progress',
                          'generating', 'loading'}
                          .contains(_statusNorm(ph['status']))))) {
            return true;
          }
          final transcript = payload['transcript'] ?? ev['transcript'];
          final msgs = transcript is Map
              ? transcript['messages']
              : (transcript is List ? transcript : null);
          if (msgs is List) {
            for (final m in msgs.reversed) {
              if (m is Map && '${m['role'] ?? ''}' == 'assistant') {
                final parts = m['content'];
                if (parts is List) {
                  return parts.any((part) {
                    if (part is! Map) return false;
                    final ptype = '${part['type'] ?? ''}'.toLowerCase();
                    final pstatus = _statusNorm(part['status']);
                    if (const {'approval', 'permission',
                        'egress_approval'}.contains(ptype)) {
                      return true;
                    }
                    if (const {'tool_use', 'tool_call', 'sub_agent'}
                        .contains(ptype)) {
                      final hasResult = part['result'] != null;
                      final terminal = const {
                        'completed', 'done', 'succeeded', 'success',
                        'failed', 'error', 'cancelled',
                      }.contains(pstatus);
                      return const {'running', 'pending', 'in_progress'}
                              .contains(pstatus) ||
                          (!hasResult && !terminal);
                    }
                    return false;
                  });
                }
                break;
              }
            }
          }
          return false;
        }

        final waitingWork = _subagentCount > 0 ||
            const {
              'waiting_for_subagents', 'waiting_subagent',
              'running_tool', 'executing', 'tool_use', 'tool_call',
              'subagent_running',
            }.contains(_activityCode);
        final benignDone = benignFinish.contains(finishReason) &&
            !badStatus.contains(lowStatus0) &&
            !pendingWork();
        finished = benignDone && !waitingWork;
        // 等待子代理时 done 仍记已见良性终态:idle 后据此
        // 收尾,不须服务端再发一次 done(fidelity A)。
        _sawBenignDone = benignDone;
        if (_text.trim().isEmpty) {
          final (dt, badDt) = _extractText(payload['display_text'] ??
              payload['displayText'] ??
              ev['display_text'] ??
              payload['text'] ??
              payload['content']);
          if (badDt) malformedSentinel = true;
          if (dt.trim().isNotEmpty) {
            _text = dt;
            break;
          }
          final transcript = payload['transcript'] ?? ev['transcript'];
          final msgs = transcript is Map
              ? transcript['messages']
              : (transcript is List ? transcript : null);
          if (msgs is List) {
            for (final m in msgs.reversed) {
              // transcript 角色封堵(C7):只认 assistant 标注
              // (role/sender/author 任一),tool/system/user
              // 消息文本永不作回复兜底。
              final roleToks = m is Map
                  ? _normTokens(
                          '${m['role'] ?? m['sender'] ?? m['author'] ?? ''}')
                      .toSet()
                  : const <String>{};
              if (m is Map &&
                  roleToks.contains('assistant') &&
                  roleToks
                      .intersection({'tool', 'system', 'user', 'function'})
                      .isEmpty) {
                final (t, badT) = _extractText(m['content'] ?? m['text']);
                if (badT) malformedSentinel = true;
                _text = t;
                break;
              }
            }
          }
        }
    }
  }
}

/// sentinel /approvals 原文取首个待审批 id(只读核实,不决策)。
bool museApprovalJsonMalformed(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return false;
  try {
    final v = jsonDecode(approvalJson);
    if (v is! Map && v is! List) return true;
    if ((v is Map && v.isEmpty) || (v is List && v.isEmpty)) return false;
    if (firstMuseApprovalId(approvalJson) != null) return false;
    // 嵌套空态递归认:只含空列表/空 map/0/字符串"0"/false/null/
    // 良性或终态 status(含终态审批对象 id+approved)算无待审批;
    // 其余未知形状一律畸形待人工,不假成功。终态-only 列表不再
    // 误报畸形待批(2.6.43d)。
    bool emptyish(Object? node, int depth) {
      if (depth > 6) return false;
      if (node == null) return true;
      if (node is bool) return !node;
      if (node is num) return node == 0;
      if (node is String) {
        final n = _normKey(node);
        return n.isEmpty ||
            n == '0' ||
            const {'ok', 'success', 'none', 'false'}.contains(n) ||
            _terminalStatus.contains(n);
      }
      if (node is List) return node.every((e) => emptyish(e, depth + 1));
      if (node is Map) {
        final status = _statusNorm(node['status'] ?? node['state']);
        if (_terminalStatus.contains(status)) {
          // 终态审批对象:只含 id/status 类字段算已决无待批;
          // 夹带未知字段仍畸形,不整棵放行。
          const idKeys = {
            'id', 'approval_id', 'status', 'state', 'type', 'kind',
            'created_at', 'updated_at', 'resolved_at',
          };
          return node.keys.every((k) => idKeys.contains(_normKey('$k')));
        }
        const emptyKeys = {
          'approvals', 'pending_approvals', 'pending', 'items',
          'data', 'count', 'total', 'pending_count', 'status',
          'state', 'result', 'has_pending', 'requires_approval',
          'approval_required', 'needs_approval',
        };
        return node.entries.every(
            (e) => emptyKeys.contains(_normKey('${e.key}')) && emptyish(e.value, depth + 1));
      }
      return false;
    }

    return !emptyish(v, 0);
  } catch (_) {
    return true;
  }
}

String? firstMuseApprovalId(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return null;
  try {
    final v = jsonDecode(approvalJson);
    String? walk(Object? node, int depth,
        {bool approvalContext = false, String parentKey = ''}) {
      if (depth > 6) return null;
      if (node is Map) {
        final status = _statusNorm(node['status'] ?? node['state']);
        // 终态节点整棵跳过:其嵌套子项不得复活为待审批(墓碑)。
        if (_terminalStatus.contains(status)) return null;
        // 只认 approval 上下文 id,session/user/account 等对象里
        // 的 approval_id/id 不算待审批(通用砖);generic id 须在
        // approvals/items 等审批上下文或根节点,且同节点 pending
        // 类 status 绑定;父 status 不与子 id 跨对象拼凑。
        const nonApprovalParents = {
          'session', 'user', 'account', 'profile', 'conversation',
          'message', 'transcript',
        };
        final explicitAllowed = !nonApprovalParents.contains(parentKey) &&
            (approvalContext ||
                depth <= 1 ||
                const {'data', 'result', 'approval', 'sentinel'}
                    .contains(parentKey));
        final explicit = explicitAllowed
            ? (node['approval_id'] ?? node['approvalId'] ?? node['approvalID'])
            : null;
        final generic = (approvalContext || depth == 0) &&
                (node.containsKey('status') || node.containsKey('state'))
            ? node['id']
            : null;
        final idRaw = explicit ??
            ((_pendingApprovalStatus.contains(status) || status.isEmpty)
                ? generic
                : null);
        final id = idRaw is num ? '$idRaw' : idRaw;
        if (id is String && id.trim().isNotEmpty) return id.trim();
        for (final e in node.entries) {
          final key = _normKey('${e.key}');
          final ctx = approvalContext ||
              const {
                'approvals', 'pending_approvals', 'pending', 'items',
                'approval', 'sentinel', 'approval_request',
              }.contains(key);
          final found = walk(e.value, depth + 1,
              approvalContext: ctx, parentKey: key);
          if (found != null) return found;
        }
      } else if (node is List) {
        // 根列表即审批列表,子项处审批上下文。
        final ctx = approvalContext || depth == 0;
        for (final child in node) {
          final found = walk(child, depth + 1,
              approvalContext: ctx, parentKey: parentKey);
          if (found != null) return found;
        }
      }
      return null;
    }

    return walk(v, 0);
  } catch (_) {
    return null;
  }
}

/// sentinel JSON 里的结构化错误 kind(如 {"error":{"code":429}}):
/// 只认 error/errors/code 类字段承载的错误,不把待审批列表本身
/// 误分类;429 等须进冷却停号而非误报待审批。
ChannelErrorKind? museApprovalJsonErrorKind(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return null;
  try {
    final v = jsonDecode(approvalJson);
    bool hasErrorField(Object? node, int depth) {
      if (depth > 4) return false;
      if (node is Map) {
        for (final e in node.entries) {
          final k = _normKey('${e.key}');
          if (const {'error', 'errors', 'error_code', 'code'}.contains(k) &&
              e.value != null &&
              e.value != false &&
              '${e.value}'.trim().isNotEmpty) {
            // code:0/200 良性不算错误字段。
            if (k == 'code' && (e.value == 0 || e.value == 200 || e.value == '0' || e.value == '200')) {
              continue;
            }
            return true;
          }
          if (hasErrorField(e.value, depth + 1)) return true;
        }
      } else if (node is List) {
        return node.any((e) => hasErrorField(e, depth + 1));
      }
      return false;
    }

    if (!hasErrorField(v, 0)) return null;
    final wrapped = v is Map
        ? v.cast<String, dynamic>()
        : <String, dynamic>{'items': v};
    return ChannelFlow.structuredErrorKind(wrapped);
  } catch (_) {
    return null;
  }
}

abstract final class MuseSender {
  /// 能力描述符:期4b 受理证据接线已通(见 sendOnce);
  /// registry 默认描述符 supportsOnAccepted 翻转归并行切片,
  /// 翻转前 provider 面仍 fail-closed,不提前放行。
  static const capability = ProviderCapabilityDescriptor(
    channel: AccountChannel.muse,
    approval: ApprovalCapability.none,
    quota: QuotaCapability.manual,
    proxy: ProxyCapability.bindableNotWired,
    experimental: true,
    supportsOnAccepted: true,
  );

  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    required String nodeId,
    MuseTransport? transport,
    OnAccepted? onAccepted,
  }) async {
    // 直调 sendOnce 同样守抗风控硬线,不因绕过 sendWithAntiBan
    // 选号而放行:渠道/verified/额度未知·过期·来源伪造·>=85/
    // 代理未接线/UA 注入形态/prompt 与 nodeId 畸形一律未提交拒发。
    MuseSendException refuse(String m,
            [ChannelErrorKind kind = ChannelErrorKind.unknown]) =>
        MuseSendException(m, outcome: TurnOutcome.notSubmitted, kind: kind);
    if (account.channel != AccountChannel.muse) {
      throw refuse('Muse 渠道账号不匹配,拒绝发送');
    }
    // 共享硬线:needsAuth/未启用/未确认风险/冷却/额度未知·
    // 过期·来源不符/>=100,muse >=85 加严,未提交拒发。
    final guardBlock = ChannelFlow.sendOnceGuardBlock(
        account, DateTime.now().millisecondsSinceEpoch);
    if (guardBlock != null) {
      throw refuse(guardBlock.message, guardBlock.kind);
    }
    try {
      ChannelFlow.requireVerifiedSend(account);
    } on ChannelSendException catch (e) {
      throw refuse(e.message, e.kind);
    }
    if (account.hasProxy || (account.proxyUrl != null && account.proxyUrl!.isNotEmpty)) {
      throw refuse('代理尚未接线:拒绝直连发送防出口泄漏');
    }
    final ua = account.userAgent;
    if (ua != null &&
        ua.isNotEmpty &&
        (ua.length > 512 ||
            ua != ua.trim() ||
            ua.runes.any((r) => r < 0x20 || r == 0x7F || r > 0x7E))) {
      throw refuse('Muse UA 畸形(CRLF/控制/非 ASCII/超长),拒绝注入发送');
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw refuse('Muse prompt 为空或超长,拒绝发送');
    }
    if (nodeId.isEmpty ||
        nodeId.length > 128 ||
        nodeId.runes.any((r) => r < 0x21 || r > 0x7E)) {
      throw refuse('Muse nodeId 畸形,拒绝发送');
    }
    // 门 epoch 复查(期4b,同 Hark blocker3):生产 transport
    // 与注入 transport 一律守门,无 Zone epoch 时捕获当前
    // epoch,测试缝不得成为绕门路径;开关默认关零出站拒发。
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    bool gateFlipped() =>
        !AccountChannelGate.allows(AccountChannel.muse) ||
        AccountChannelGate.epoch != epoch0;
    if (gateFlipped()) {
      throw refuse('Muse 渠道门关闭/代际翻转,未提交拒发');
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
        throw MuseSendException('Muse 已受理但 accepted 落盘失败,中止不重发: $e',
            outcome: TurnOutcome.submitted,
            kind: ChannelErrorKind.unknown,
            partialText: partialText);
      }
    }
    final t = transport ?? AccountProfileStoreBridge.museSend;
    final MuseNativeResult result;
    try {
      result = await t(account, prompt: prompt, nodeId: nodeId);
    } on MuseSendException catch (e) {
      if (e.outcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: e.partialText);
      }
      rethrow;
    } catch (e) {
      final s = e is PlatformException
          ? '${e.code} ${e.message ?? ''}'
          : '$e';
      final acc = MuseStreamAccumulator(expectedNodeId: nodeId);
      if (e is PlatformException) {
        // details 变体:String 多行 / List 行 / Map{lines:[...]}。
        void feedDetails(Object? d, int depth) {
          if (depth > 3 || d == null) return;
          if (d is String) {
            for (final line in d.split('\n')) {
              if (line.trim().isNotEmpty) acc.pushLine(line);
            }
          } else if (d is List) {
            for (final item in d) {
              feedDetails(item, depth + 1);
            }
          } else if (d is Map) {
            feedDetails(d['lines'] ?? d['events'], depth + 1);
            // B7 details:{approvals:[...]}/approvalJson 打捞:
            // 逐项作审批事件喂累加器,空队列清 unknown;
            // PRE_+审批证据不再误判 notSubmitted 重试。
            final approvals = d['approvals'] ?? d['pending_approvals'];
            if (approvals is List) {
              if (approvals.isEmpty) acc.noteApprovalQueueEmpty();
              for (final item in approvals) {
                if (item is Map) {
                  acc.pushLine(jsonEncode({
                    'event': 'approval_pending',
                    'payload': {'approvals': [item]},
                  }));
                }
              }
            }
            final approvalJson = d['approvalJson'] ?? d['approval_json'];
            if (approvalJson is String && approvalJson.trim().isNotEmpty) {
              try {
                final decoded = jsonDecode(approvalJson);
                if (decoded is List) {
                  feedDetails({'approvals': decoded}, depth + 1);
                } else if (decoded is Map) {
                  feedDetails(decoded, depth + 1);
                }
              } catch (_) {
                feedDetails(approvalJson, depth + 1);
              }
            } else if (approvalJson is Map || approvalJson is List) {
              feedDetails(
                  approvalJson is List
                      ? {'approvals': approvalJson}
                      : approvalJson,
                  depth + 1);
            }
          }
        }

        feedDetails(e.details, 0);
      }
      final partial = acc.text;
      final needsAp = acc.hasPendingApproval || acc.malformedSentinel;
      // 相位判定:POST/部分文本/审批证据即已提交;PRE 仅无证据
      // 时确认未提交;auth 字样只定 kind 不推断三态。相位词
      // 分隔符/大小写/percent/全角变体归一后判,词界防
      // XPOST/NOT_PRE_CVM 之类夹带冒充。
      final phaseNorm = _percentDecodeLoose(_fullwidthToAscii(s))
          .toUpperCase()
          .replaceAll(RegExp(r'[-./]+'), '_');
      bool phaseWord(String w) =>
          RegExp('(^|[^A-Z0-9_])${w}_[A-Z0-9]').hasMatch(phaseNorm) ||
          RegExp('(^|[^A-Z0-9_])$w([^A-Z0-9_]|\$)').hasMatch(phaseNorm);
      final hasPost = phaseWord('POST');
      final hasPre = phaseWord('PRE');
      final evidence = partial.isNotEmpty || needsAp || acc.structuredKind != null || acc.errorMsg != null;
      final phaseOutcome = hasPost || evidence
          ? TurnOutcome.submitted
          : hasPre
              ? TurnOutcome.notSubmitted
              : TurnOutcome.unknown;
      // POST/证据确认已提交才记受理;PRE/未知不触发。
      if (phaseOutcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: partial);
      }
      if (phaseNorm.contains('MUSE_NEEDS_AUTH') ||
          phaseNorm.contains('NEEDS_AUTH') ||
          phaseNorm.contains('NEEDS AUTH')) {
        throw MuseSendException('Muse 登录已失效',
            outcome: phaseOutcome,
            kind: acc.structuredKind == null ? ChannelErrorKind.auth : ChannelFlow.mergeKind(ChannelErrorKind.auth, acc.structuredKind!), partialText: partial,
            needsApproval: needsAp, approvalId: acc.approvalId);
      }
      if (RegExp(r'(^|[^A-Z0-9_])PRE_CVM(_|[^A-Z0-9_]|$)').hasMatch(phaseNorm) &&
          !hasPost &&
          !evidence) {
        throw MuseSendException('Muse CVM 机密实例需网页端证明,未提交',
            outcome: TurnOutcome.notSubmitted, cvmFallback: true, partialText: partial);
      }
      var kind = ChannelFlow.classifyNativeError(s);
      if (acc.structuredKind != null) kind = ChannelFlow.mergeKind(kind, acc.structuredKind!);
      if (acc.errorMsg != null) kind = ChannelFlow.mergeKind(kind, ChannelFlow.classifyNativeError(acc.errorMsg!));
      final outcome = phaseOutcome;
      final stage = phaseNorm.contains('PRE_MUSE_AUTH') ? '鉴权(auth/check)'
          : phaseNorm.contains('PRE_MUSE_LEASE') || phaseNorm.contains('PRE_LEASE') ? '租VM(lease-vm)'
          : phaseNorm.contains('PRE_MUSE_TOKEN') || phaseNorm.contains('PRE_TOKEN') ? '取token'
          : phaseNorm.contains('PRE_NOISE') ? 'Noise握手'
          : hasPre ? '提交前' : hasPost ? '已提交' : '未知阶段';
      throw MuseSendException('Muse 发送失败[$stage]: $s', outcome: outcome, kind: kind,
          partialText: partial, needsApproval: needsAp, approvalId: acc.approvalId);
    }
    final acc = MuseStreamAccumulator(expectedNodeId: nodeId);
    for (final line in result.lines) {
      acc.pushLine(line);
    }
    final sentinelId = firstMuseApprovalId(result.approvalJson);
    // B7 GET /approvals 明确回空/全终态(非畸形、无待批 id)
    // 且本地 pending 空:清 unknown,不永砖。
    if (result.approvalJson != null &&
        result.approvalJson!.trim().isNotEmpty &&
        sentinelId == null &&
        !museApprovalJsonMalformed(result.approvalJson)) {
      acc.noteApprovalQueueEmpty();
    }
    // 墓碑同源:哨兵 JSON 里已决 id 的陈旧 pending 不复活待审批。
    final approvalId = acc.approvalId ??
        (sentinelId != null && acc.decidedApprovalIds.contains(sentinelId) ? null : sentinelId);
    final sentinelKind = museApprovalJsonErrorKind(result.approvalJson);
    // 受理证据确认:先落盘 accepted,再判哨兵/错误/终态/返回;
    // 空结果无证据不触发(结局仍 submitted 不重发,同 Cue)。
    if (acc.text.isNotEmpty ||
        acc.finished ||
        acc.structuredKind != null ||
        acc.errorMsg != null ||
        acc.approvalSignal ||
        acc.hasPendingApproval ||
        acc.malformedSentinel ||
        sentinelKind != null ||
        approvalId != null) {
      await fireAccepted(partialText: acc.text);
    }
    if (acc.malformedSentinel ||
        (museApprovalJsonMalformed(result.approvalJson) &&
            !(sentinelKind != null &&
                approvalId == null &&
                !acc.hasPendingApproval))) {
      throw MuseSendException('Muse 审批哨兵畸形,待人工核实未自动批准',
          outcome: TurnOutcome.submitted, needsApproval: true,
          kind: sentinelKind ?? ChannelErrorKind.unknown,
          approvalId: approvalId, partialText: acc.text);
    }
    if (sentinelKind != null && approvalId == null && !acc.hasPendingApproval) {
      // sentinel 结构化错误(429/封禁等)进分类冷却,不误报待审批。
      throw MuseSendException('Muse sentinel 错误体',
          outcome: TurnOutcome.submitted, kind: sentinelKind,
          partialText: acc.text);
    }
    if (acc.structuredKind != null) {
      throw MuseSendException(acc.errorMsg ?? 'Muse 结构化错误体',
          outcome: TurnOutcome.submitted, kind: acc.structuredKind!,
          partialText: acc.text,
          needsApproval: acc.approvalSignal || approvalId != null, approvalId: approvalId);
    }
    if (acc.errorMsg != null && ChannelFlow.classifyNativeError(acc.errorMsg!) != ChannelErrorKind.network) {
      throw MuseSendException(acc.errorMsg!, outcome: TurnOutcome.submitted,
          kind: ChannelFlow.classifyNativeError(acc.errorMsg!), partialText: acc.text,
          needsApproval: acc.approvalSignal || approvalId != null, approvalId: approvalId);
    }
    if (acc.hasPendingApproval || (approvalId != null && acc.pendingApprovalIds.isEmpty && !acc.unknownApproval)) {
      // 审批 sentinel:已提交待人工审批,永不自动批准、不重发。
      throw MuseSendException(
        'Muse 待人工审批(sentinel),未自动批准',
        outcome: TurnOutcome.submitted,
        needsApproval: true,
        kind: sentinelKind ?? ChannelErrorKind.unknown,
        approvalId: approvalId,
        partialText: acc.text,
      );
    }
    if (acc.errorMsg != null) {
      throw MuseSendException(acc.errorMsg!,
          outcome: TurnOutcome.submitted,
          kind: ChannelFlow.classifyNativeError(acc.errorMsg!),
          partialText: acc.text);
    }
    if (acc.text.isEmpty) {
      throw MuseSendException('Muse 未返回有效回复(已提交,不重发)', outcome: TurnOutcome.submitted);
    }
    if (!acc.finished) {
      throw MuseSendException('Muse 流未终态(截断)', outcome: TurnOutcome.submitted, partialText: acc.text);
    }
    // 在途门翻转:受理已先落盘(不可逆),回复按未知已提交
    // 上抛停号,不当正常成功返回(同 Cue)。
    if (gateFlipped()) {
      throw MuseSendException('Muse 发送期间渠道门翻转,结果按未知已提交停号',
          outcome: TurnOutcome.unknown, partialText: acc.text);
    }
    return acc.text;
  }

  /// 完整一轮:门/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    MuseTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
    OnAccepted? onAccepted,
  }) async {
    AccountChannelGate.require(AccountChannel.muse);
    // epoch 入口冻结:选号/markUsed/相位推进期间门翻转(关后重开
    // epoch 已变)不得靠发送前重捕获新 epoch 洗白旧代际发送。
    final gateEpoch = AccountChannelGate.epoch;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.muse, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.muse,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw MuseSendException('Muse 账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw MuseSendException('Muse 登录未经 cookie 核实(用户自证),拒绝协议发送', outcome: TurnOutcome.notSubmitted);
      }
      // proxyUrl 运行时残留(含空白畸形)同样算配了代理:只查
      // hasProxy 会直连泄漏出口;同出口计数只认 vault 真代理
      // (hasProxy)为独立出口,proxyUrl-only 号本身会被拒发。
      if (account.hasProxy ||
          (account.proxyUrl != null && account.proxyUrl!.isNotEmpty)) {
        throw MuseSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      // 抗风控加严(自创,严于原版):额度 >=85 直接拒发不等 100;
      // 多个启用 Muse 号同出口无独立代理一律拒发,防关联判定。
      // 额度未知/过期/来源伪造拒发:无额度抓取渠道,未知按 0
      // 放行是假安全;须人工确认已用 <85 才可发(抗风控加严)。
      if (account.quotaUsedPercent == null ||
          account.quotaStale(now) ||
          !AntiBanPolicy.validQuotaSource(account)) {
        throw MuseSendException('Muse 额度未知/过期,加严拒发保号(先确认额度已用 <85%)',
            outcome: TurnOutcome.notSubmitted);
      }
      if (account.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
        throw MuseSendException('Muse 额度已用 >=85%,加严拒发保号', outcome: TurnOutcome.notSubmitted);
      }
      final sharedEgress = accounts
          .where((a) => a.channel == AccountChannel.muse && a.enabled && !a.hasProxy)
          .length;
      if (sharedEgress > 1) {
        throw MuseSendException('多个 Muse 号同 IP 出口无独立代理,加严拒发防关联', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw MuseSendException('Muse 启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(AccountChannel.muse, account.id);
      } catch (_) {
        throw MuseSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw MuseSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      final nodeId =
          'node-${now.toRadixString(16)}-${(account.id.hashCode & 0x7fffffff).toRadixString(16)}';
      if (AccountChannelGate.epoch != gateEpoch ||
          !AccountChannelGate.allows(AccountChannel.muse)) {
        throw MuseSendException('发送前渠道门翻转,未提交拒发',
            outcome: TurnOutcome.notSubmitted);
      }
      final result = await runZoned(() => sendOnce(account, prompt, nodeId: nodeId, transport: transport, onAccepted: onAccepted), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw MuseSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      if (AccountChannelGate.epoch != gateEpoch) {
        throw MuseSendException('额度失效期间渠道门翻转,结果按未知已提交停号',
            outcome: TurnOutcome.unknown, partialText: result);
      }
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw MuseSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on MuseSendException catch (e) {
      final eff = AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
          ? MuseSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind,
              needsApproval: e.needsApproval, approvalId: e.approvalId, partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind, originalError: eff, outcome: eff.outcome, needsApproval: eff.needsApproval);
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

/// 注册 Muse 账号执行器:只认 verified(cookie 核实)账号,
/// 用户自证账号不注册、selectable 恒 false。未联调实验性。
/// 主号永不进此工具,只用小号。
void registerMuseExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.muse || a.authSource != AuthSource.verified || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        channel: AccountChannel.muse,
        send: (prompt, {reservation}) => MuseSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
        sendWithAccepted: (prompt, {reservation, required onAccepted}) =>
            MuseSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation, onAccepted: onAccepted),
      ),
    );
  }
}
