// 编排器核心(期2):群四模式 + 路由冷却 + 全新本地审批队列。
// 蜂巢 v1 只读留痕,不写 RoomLog/不登记座位。brain_dispatch 注入防护:
// 仅用户选定 brain 本轮回复可含 dispatch,引用文本中的块不执行。
import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:shared_preferences/shared_preferences.dart';

import '../channels/channel_adapter.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart';
import '../store/anti_ban_policy.dart';

enum GroupMode { parallel, review, a2aRelay, commander }

enum ApprovalOutcome { approved, rejected, invalid }

class ApprovalRequest {
  ApprovalRequest({
    required this.id,
    required this.accountId,
    required String toolId,
    required Map<String, Object?> args,
    required this.summary,
    required this.expiryMs,
    this.autoApproveAllowed = false,
  }) : toolId = canonicalToolId(toolId),
       args = _deepFreeze(args),
       argsHash = computeArgsHash(args);
  final String id;
  final String accountId;
  final String toolId;

  /// 由原始参数规范化 JSON 计算,调用方无从伪造/填错。
  final String argsHash;

  /// 原始参数深拷贝冻结:嵌套 Map/List 一并不可变,防批 A 执行 B。
  final Map<String, Object?> args;
  final String summary;
  final int expiryMs;
  final bool autoApproveAllowed;

  /// 别名规范化:大小写/分隔符/同义名统一,防 payment 别名绕永不自动批。
  static String canonicalToolId(String raw) {
    final n = raw.trim().toLowerCase().replaceAll(RegExp(r'[\s\-./]+'), '_');
    return const {
          'pay': 'payment',
          'payments': 'payment',
          'send_message': 'send_to_recipient',
          'send': 'send_to_recipient',
          'delete_file': 'file_delete',
          'rm': 'file_delete',
          'exec': 'command_exec',
          'shell': 'command_exec',
          'run_command': 'command_exec',
          'fill_credential': 'credential_fill',
          'autofill_password': 'credential_fill',
          'transfer': 'payment',
          'wire': 'payment',
          'send_email': 'send_to_recipient',
          'message': 'send_to_recipient',
          'unlink': 'file_delete',
          'bash': 'command_exec',
          'terminal': 'command_exec',
        }[n] ??
        n;
  }

  bool get neverAutoApprove =>
      const {'payment', 'send_to_recipient', 'file_delete', 'command_exec', 'credential_fill'}.contains(toolId);

  static Object? _freeze(Object? v) => switch (v) {
    Map m => Map<String, Object?>.unmodifiable({for (final e in m.entries) '${e.key}': _freeze(e.value)}),
    List l => List<Object?>.unmodifiable([for (final e in l) _freeze(e)]),
    _ => v,
  };

  static Map<String, Object?> _deepFreeze(Map<String, Object?> args) =>
      Map<String, Object?>.unmodifiable({for (final e in args.entries) e.key: _freeze(e.value)});

  static String _canonicalKey(String k) =>
      const {
        'pwd': 'password',
        'passwd': 'password',
        'api_key': 'apikey',
        'apiKey': 'apikey',
        'auth_token': 'token',
      }[k] ??
      k;
  static Object? _canonical(Object? v) => switch (v) {
    Map m => {
      for (final k in (m.keys.map((e) => _canonicalKey('$e')).toList()..sort()))
        k: _canonical(m.entries.firstWhere((e) => _canonicalKey('${e.key}') == k).value),
    },
    List l => [for (final e in l) _canonical(e)],
    _ => v,
  };

  static String computeArgsHash(Map<String, Object?> args) =>
      sha256.convert(utf8.encode(jsonEncode(_canonical(args)))).toString();
}

class ApprovalQueue {
  ApprovalQueue({SharedPreferences? prefs, this.auditOptIn = false}) : _prefsOverride = prefs {
    if (!kDebugMode && prefs != null) throw StateError('DI_SEALED');
  }
  final SharedPreferences? _prefsOverride;

  /// 审计持久化 opt-in,默认关:关时决策只在内存。
  final bool auditOptIn;
  static const _auditKey = 'account_agents.approval_audit.v1';
  static const _pendingKey = 'account_agents.approval_pending.v1';
  static const _consentKey = 'account_agents.approval_audit.opt_in';
  static Future<void> setAuditConsent(bool enabled) async {
    final p = await SharedPreferences.getInstance();
    if (!await p.setBool(_consentKey, enabled) || p.getBool(_consentKey) != enabled) {
      throw StateError('APPROVAL_CONSENT_PERSIST_FAILED');
    }
  }

  Future<bool> _consentOk() async {
    if (!auditOptIn) return false;
    if (kDebugMode && _prefsOverride != null) return true;
    final p = _prefsOverride ?? await SharedPreferences.getInstance();
    return p.getBool(_consentKey) == true;
  }

  // 跨实例单例状态:多队列实例共享 pending/decided/audit。
  static final _pending = <String, ApprovalRequest>{};
  static final _decided = <String, ApprovalOutcome>{};
  static final _audit = <Map<String, Object?>>[];
  static Future<void> _lock = Future<void>.value();
  Future<void> _pendingPersist = Future<void>.value();
  Future<void> flushPersistence() => _pendingPersist;

  /// 审计条目深拷贝回出,调用方改返回 map 不污染内部别名。
  List<Map<String, Object?>> get audit => List.unmodifiable([for (final e in _audit) Map<String, Object?>.of(e)]);

  Future<void> _persistAudit(ApprovalRequest r, ApprovalOutcome outcome, int nowMs) async {
    if (!await _consentOk()) return;
    final entry = {
      'id': r.id,
      'accountId': r.accountId,
      'toolId': r.toolId,
      'argsHash': r.argsHash,
      'outcome': outcome.name,
      'decidedMs': nowMs,
    };
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    // 追加语义:先读盘合并既有审计,不得以本实例内存覆盖历史。
    final raw = prefs.getString(_auditKey);
    final onDisk = raw == null || raw.isEmpty
        ? <Map<String, Object?>>[]
        : [for (final e in jsonDecode(raw) as List) Map<String, Object?>.of((e as Map).cast())];
    final merged = [...onDisk];
    bool same(Map<String, Object?> e) =>
        e['id'] == entry['id'] && e['outcome'] == entry['outcome'] && e['decidedMs'] == entry['decidedMs'];
    if (!merged.any(same)) merged.add(entry);
    if (!await prefs.setString(_auditKey, jsonEncode(merged)) || prefs.getString(_auditKey) != jsonEncode(merged)) {
      throw StateError('APPROVAL_AUDIT_PERSIST_FAILED');
    }
    _audit
      ..clear()
      ..addAll(merged);
    await _persistPending();
  }

  Future<void> loadAudit() async {
    if (!await _consentOk()) return;
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    try {
      await _loadAuditInner(prefs);
    } catch (_) {
      // 损坏恢复:隔离损坏键、pending 不供数、已决策不重放(fail-closed)。
      await prefs.remove(_pendingKey);
      await prefs.remove(_auditKey);
      _pending.clear();
    }
  }

  Future<void> _loadAuditInner(SharedPreferences prefs) async {
    final pendingRaw = prefs.getString(_pendingKey);
    if (pendingRaw != null && pendingRaw.isNotEmpty) {
      for (final e in jsonDecode(pendingRaw) as List) {
        final m = (e as Map).cast<String, dynamic>();
        final r = ApprovalRequest(
          id: m['id'] as String,
          accountId: m['accountId'] as String,
          toolId: m['toolId'] as String,
          args: (m['args'] as Map).cast<String, Object?>(),
          summary: m['summary'] as String,
          expiryMs: m['expiryMs'] as int,
          autoApproveAllowed: m['autoApproveAllowed'] as bool? ?? false,
        );
        if (!_decided.containsKey(r.id)) _pending[r.id] = r;
      }
    }
    final raw = prefs.getString(_auditKey);
    if (raw == null || raw.isEmpty) return;
    final entries = [for (final e in jsonDecode(raw) as List) Map<String, Object?>.of((e as Map).cast())];
    _audit
      ..clear()
      ..addAll(entries);
    // 已决策集随审计持久恢复:重启后同 id 不得重放再批。
    for (final e in entries) {
      final id = e['id'];
      final outcome = ApprovalOutcome.values.where((o) => o.name == e['outcome']).firstOrNull;
      if (id is String && outcome != null) {
        _decided[id] = outcome;
        _pending.remove(id);
      }
    }
  }

  static Object? _redactValue(String key, Object? v) {
    final k = key.toLowerCase();
    if (RegExp(r'password|passwd|pwd|token|cookie|secret|apikey|api_key|credential|authorization').hasMatch(k)) {
      return '***redacted***';
    }
    if (v is Map) return {for (final e in v.entries) '${e.key}': _redactValue('${e.key}', e.value)};
    if (v is List) return [for (final e in v) _redactValue(key, e)];
    return v;
  }

  static Map<String, Object?> _redact(Map<String, Object?> args) => {
    for (final e in args.entries) e.key: _redactValue(e.key, e.value),
  };

  Future<void> _persistPending() async {
    if (!await _consentOk()) return;
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final encoded = jsonEncode([
      for (final r in _pending.values)
        {
          'id': r.id,
          'accountId': r.accountId,
          'toolId': r.toolId,
          'args': _redact(r.args),
          'argsHash': r.argsHash,
          'summary': r.summary.replaceAll(RegExp(r'(password|token|cookie|secret)\\S*', caseSensitive: false), '***'),
          'expiryMs': r.expiryMs,
          'autoApproveAllowed': r.autoApproveAllowed,
        },
    ]);
    if (!await prefs.setString(_pendingKey, encoded) || prefs.getString(_pendingKey) != encoded) {
      throw StateError('APPROVAL_PENDING_PERSIST_FAILED');
    }
  }

  /// 入队不覆盖:同 id 已 pending 或已决策一律拒绝,返回 false。
  bool enqueue(ApprovalRequest r) {
    if (r.id.isEmpty || r.accountId.isEmpty || r.toolId.isEmpty || r.expiryMs <= 0) return false;
    if (_pending.containsKey(r.id) || _decided.containsKey(r.id)) return false;
    if (auditOptIn) {
      try {
        jsonEncode(r.args);
      } catch (_) {
        return false;
      }
    }
    _pending[r.id] = r;
    if (auditOptIn) {
      _pendingPersist = _lock.then((_) => _persistPending());
      _lock = _pendingPersist.then((_) {}, onError: (_) {});
    }
    return true;
  }

  /// 人工决策,可批准可拒绝。绑定 accountId+toolId+argsHash+expiry,
  /// 任一不符返回 invalid 且不消费 pending(防串批/重放)。
  /// 过期请求移除并返回 invalid。
  Future<ApprovalOutcome> decide(
    String id, {
    required String accountId,
    required String toolId,
    required String argsHash,
    required int nowMs,
    required bool approved,
  }) {
    final run = _lock.then(
      (_) =>
          _decideLocked(id, accountId: accountId, toolId: toolId, argsHash: argsHash, nowMs: nowMs, approved: approved),
    );
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<ApprovalOutcome> _decideLocked(
    String id, {
    required String accountId,
    required String toolId,
    required String argsHash,
    required int nowMs,
    required bool approved,
  }) async {
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.expiryMs <= nowMs) {
      _pending.remove(id);
      return ApprovalOutcome.invalid;
    }
    if (r.accountId != accountId || r.toolId != ApprovalRequest.canonicalToolId(toolId) || r.argsHash != argsHash) {
      return ApprovalOutcome.invalid;
    }
    final outcome = approved ? ApprovalOutcome.approved : ApprovalOutcome.rejected;
    // 先消费后 await:并发 decide 第二个必见已决策,防双批。
    // 审计落盘失败抛错且决策已消费(fail-closed,不重放)。
    _decided[id] = outcome;
    _pending.remove(id);
    await _persistAudit(r, outcome, nowMs);
    return outcome;
  }

  /// 自动批准:neverAutoApprove/未声明可自动/过期一律 invalid,
  /// 且不消费 pending,留给人工决策。
  Future<ApprovalOutcome> tryAutoApprove(String id, {required int nowMs}) {
    final run = _lock.then((_) => _tryAutoLocked(id, nowMs: nowMs));
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<ApprovalOutcome> _tryAutoLocked(String id, {required int nowMs}) async {
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.neverAutoApprove || !r.autoApproveAllowed || r.expiryMs <= nowMs) {
      return ApprovalOutcome.invalid;
    }
    _decided[id] = ApprovalOutcome.approved;
    _pending.remove(id);
    await _persistAudit(r, ApprovalOutcome.approved, nowMs);
    return ApprovalOutcome.approved;
  }

  ApprovalOutcome? outcomeOf(String id) => _decided[id];
  List<ApprovalRequest> get pending => List.unmodifiable(_pending.values);
}

abstract final class Orchestrator {
  /// 轮次目标解析:账号成员按渠道经 AntiBanPolicy.pick 选号
  /// (渠道门关/同渠道冷却整轮停选、粘性 <85、五元排序),
  /// 每渠道至多一个自动目标;门关不改道未授权目标。
  static List<RegistryMember> resolveTargets(
    List<RegistryMember> members,
    int nowMs, {
    Map<AccountChannel, String> stickyByChannel = const {},
  }) {
    // 去重:同 id 冲突成员整组排除,相同只留一份。
    final byId = <String, List<RegistryMember>>{};
    for (final m in members) {
      if (m.kind == MemberKind.accountChannel && m.channel != null && m.account != null) {
        byId.putIfAbsent(m.id, () => []).add(m);
      }
    }
    final deduped = <RegistryMember>[];
    for (final group in byId.values) {
      final f = group.first;
      if (group.every(
        (m) =>
            m.channel == f.channel &&
            m.label == f.label &&
            m.account!.toJson().toString() == f.account!.toJson().toString(),
      )) {
        deduped.add(f);
      }
    }
    final byChannel = <AccountChannel, List<RegistryMember>>{};
    for (final m in deduped) {
      byChannel.putIfAbsent(m.channel!, () => []).add(m);
    }
    final out = <RegistryMember>[];
    for (final entry in byChannel.entries) {
      final accounts = [for (final m in entry.value) m.account!];
      // 过 selectable 全查(执行器/门/渠道/抗封),不只看 executorReady。
      // 粘性耗尽成员 selectable=false,但 pick 排序仍可另选他人。
      final eligible = {
        for (final m in entry.value)
          if (m.selectable(nowMs) ||
              (m.executorReady &&
                  m.account!.id == m.id &&
                  m.account!.channel == entry.key &&
                  AntiBanPolicy.health(m.account!, nowMs) == AccountHealth.exhausted))
            m.id,
      };
      // 间隔预留:pick 内含最小间隔,选后立即预留防并发同号。
      final picked = AntiBanPolicy.pickAndReserve(
        accounts,
        nowMs,
        channel: entry.key,
        stickyId: stickyByChannel[entry.key],
        eligibleIds: eligible,
        excludedIds: {
          for (final m in entry.value)
            if (!eligible.contains(m.id)) m.id,
        },
      );
      if (picked == null) continue;
      out.add(entry.value.firstWhere((m) => m.id == picked.$1.id));
    }
    return out;
  }

  /// 分渠道回退判定转发(编排器一处收口)。
  static bool fallbackAllowed(AccountChannel channel, TurnOutcome outcome, {String reason = ''}) =>
      ChannelFlow.fallbackAllowed(channel, outcome, reason: reason);

  /// 按模式排执行顺序:parallel 全并行,review/a2aRelay/commander 顺序。
  static bool isParallel(GroupMode mode) => mode == GroupMode.parallel;

  /// brain_dispatch 解析:只认本轮 nonce 标记块,引用转发文本不执行。
  static const maxDispatchTargets = 4;
  static final _dispatchTargetPattern = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

  /// 上限+allowlist:nonce 须足够长,目标须成员 id 形态、去重、
  /// 至多 16 个,块未闭合整块丢弃,只认第一块。
  static List<String> parseDispatch(String brainReply, String turnNonce, {required Set<String> allowedTargets}) {
    if (turnNonce.length < 16) return const [];
    final marker = 'brain_dispatch:$turnNonce';
    final out = <String>[];
    var inside = false;
    var closed = false;
    for (final line in brainReply.split('\n')) {
      final t = line.trim();
      if (!inside && !closed && t == marker) {
        inside = true;
      } else if (inside && t == 'end_dispatch') {
        inside = false;
        closed = true;
        break;
      } else if (inside && t.isNotEmpty) {
        if (!_dispatchTargetPattern.hasMatch(t) || !allowedTargets.contains(t)) return const [];
        if (!out.contains(t)) out.add(t);
        if (out.length > maxDispatchTargets) return const [];
      }
    }
    return closed ? out : const [];
  }

  /// 风控命中:停号冷却,不换号继续撞。
  static int onRiskHit(int nowMs) => AntiBanPolicy.cooldownAfterRiskHit(nowMs);

  static void requireChannel(AccountChannel channel) => AccountChannelGate.require(channel);
}
