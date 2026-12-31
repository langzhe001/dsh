// 编排器核心(期2):群四模式 + 路由冷却 + 全新本地审批队列。
// 蜂巢 v1 只读留痕,不写 RoomLog/不登记座位。brain_dispatch 注入防护:
// 仅用户选定 brain 本轮回复可含 dispatch,引用文本中的块不执行。
import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:shared_preferences/shared_preferences.dart';

import '../channels/channel_adapter.dart';
import '../channels/cue_sender.dart' show CueSendException;
import '../channels/dom_sender.dart' show DomSendException;
import '../channels/dot_sender.dart' show DotSendException;
import '../channels/hark_sender.dart' show HarkSendException;
import '../channels/muse_sender.dart' show MuseSendException;
import '../channels/xiaodou_sender.dart' show XiaodouSendException;
import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart';
import '../store/account_store.dart';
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
    bool autoApproveAllowed = false,
    this.source = 'local',
  }) : toolId = canonicalToolId(toolId),
       // 永不自动批工具构造即剥自动标志(salvage 同判),
       // 不留可自动形态等 tryAutoApprove 才拦。
       autoApproveAllowed = autoApproveAllowed &&
           !isNeverAutoToolId(toolId),
       args = _deepFreeze(args),
       argsHash = computeArgsHash(args),
       argsRedacted = false;

  ApprovalRequest._restored({
    required this.id,
    required this.accountId,
    required String toolId,
    required Map<String, Object?> args,
    required this.summary,
    required this.expiryMs,
    required this.argsHash,
    bool autoApproveAllowed = false,
    this.source = 'local',
  }) : toolId = canonicalToolId(toolId),
       autoApproveAllowed = autoApproveAllowed &&
           !isNeverAutoToolId(toolId),
       args = _deepFreeze(args),
       argsRedacted = true;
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
  /// 来源标签(host/session/channel),decide 须同标签。
  /// 诚实标注:标签由调用方自报、未经认证,不是同源证明;
  /// 本队列为本地骨架,无生产 UI 接线,不得冒充来源隔离。
  final String source;

  /// 重启恢复的 pending 参数已脱敏:哈希绑存储值,参数不可执行。
  final bool argsRedacted;
  Map<String, Object?>? get executableArgs => argsRedacted ? null : args;

  /// 同形字折叠:西里尔/希腊形近字、数学字母、圈字母、重音
  /// 拉丁与控制/组合字符一律归拉丁基字,防 pаyment(西里尔 а)/
  /// 𝐩𝐚𝐲/ⓟⓐⓨ/páyment 绕永不自动批(salvage 恢复同判)。
  static String _foldConfusables(String raw) {
    const lookalike = {
      'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
      'у': 'y', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h',
      'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
      'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
      'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'μ': 'u', 'ν': 'v',
      'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
      'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
      'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X',
      'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'ã': 'a', 'å': 'a',
      'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i',
      'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o',
      'õ': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ý': 'y',
      'ÿ': 'y', 'ñ': 'n', 'ç': 'c', 'ß': 'ss', 'æ': 'ae', 'œ': 'oe',
      'Ａ': 'A', 'ａ': 'a',
      'ā': 'a', 'ē': 'e', 'ī': 'i', 'ō': 'o', 'ū': 'u',
      'ă': 'a', 'ĕ': 'e', 'ĭ': 'i', 'ŏ': 'o', 'ŭ': 'u',
      'ą': 'a', 'ę': 'e', 'ć': 'c', 'ń': 'n', 'ś': 's', 'ź': 'z', 'ż': 'z',
      'č': 'c', 'š': 's', 'ž': 'z', 'ő': 'o', 'ű': 'u', 'ğ': 'g', 'ş': 's',
      'ı': 'i', 'ſ': 's', 'ø': 'o', 'ł': 'l', 'đ': 'd', 'ħ': 'h', 'ŋ': 'n',
      'ƒ': 'f', 'ɑ': 'a', 'ɡ': 'g', 'ɩ': 'i', 'ʃ': 's', 'ʒ': 'z', 'ʋ': 'v',
      'Ā': 'A', 'Ē': 'E', 'Ī': 'I', 'Ō': 'O', 'Ū': 'U', 'Ø': 'O', 'Ł': 'L',
    };
    final out = StringBuffer();
    for (final rune in raw.runes) {
      // 控制/零宽/双向/软连字符与组合重音直接剥。
      if ((rune >= 0x0300 && rune <= 0x036F) ||
          rune == 0x00AD || rune == 0x061C || rune == 0x180E ||
          (rune >= 0x200B && rune <= 0x200F) ||
          (rune >= 0x202A && rune <= 0x202E) ||
          (rune >= 0x2060 && rune <= 0x206F) ||
          (rune >= 0xFE00 && rune <= 0xFE0F) ||
          (rune >= 0xFFF9 && rune <= 0xFFFB) ||
          (rune >= 0xE0000 && rune <= 0xE007F) ||
          rune <= 0x001F || (rune >= 0x007F && rune <= 0x009F) ||
          rune == 0xFEFF) {
        continue;
      }
      var ch = String.fromCharCode(rune);
      // 数学字母区(粗/斜/花/双线等)与圈字母归 ASCII。
      if (rune >= 0x1D400 && rune <= 0x1D7CB) {
        final idx = (rune - 0x1D400) % 52;
        ch = String.fromCharCode(idx < 26 ? 0x41 + idx : 0x61 + idx - 26);
      } else if (rune >= 0x24B6 && rune <= 0x24CF) {
        ch = String.fromCharCode(0x41 + rune - 0x24B6);
      } else if (rune >= 0x24D0 && rune <= 0x24E9) {
        ch = String.fromCharCode(0x61 + rune - 0x24D0);
      } else if (rune >= 0xFF01 && rune <= 0xFF5E) {
        ch = String.fromCharCode(rune - 0xFEE0);
      }
      out.write(lookalike[ch] ?? lookalike[ch.toLowerCase()] ?? ch);
    }
    return out.toString();
  }

  /// 自动批 allowlist(反转旧黑名单):只有已知只读动词工具可
  /// 自动批,未知/变更类工具一律 never-auto。危险类规范化
  /// (payment/send/delete/exec/credential)先行,allowlist 再兜底。
  static bool isAutoApprovableToolId(String raw) {
    final id = canonicalToolId(raw);
    if (id.isEmpty ||
        const {
          'payment', 'send_to_recipient', 'file_delete',
          'command_exec', 'credential_fill',
        }.contains(id)) {
      return false;
    }
    final segments = id.split('_').where((x) => x.isNotEmpty).toList();
    const mutating = {
      'create', 'update', 'write', 'edit', 'modify', 'set', 'add',
      'insert', 'move', 'copy', 'rename', 'download', 'import',
      'export', 'submit', 'approve', 'reject', 'grant', 'revoke',
      'enable', 'disable', 'start', 'stop', 'restart', 'install',
      'uninstall', 'deploy', 'merge', 'push', 'pull', 'commit',
    };
    if (segments.any(mutating.contains)) return false;
    const readVerbs = {
      'read', 'get', 'list', 'search', 'view', 'show', 'check',
      'query', 'lookup', 'inspect', 'describe', 'count',
      'find', 'preview', 'status', 'health',
    };
    // 动词段命中,或 read2634 形动词+数字后缀命中。
    return segments.any((seg) =>
        readVerbs.contains(seg) ||
        readVerbs.any((v) =>
            seg.startsWith(v) &&
            seg.length > v.length &&
            RegExp(r'^[0-9]+$').hasMatch(seg.substring(v.length))));
  }

  static bool isNeverAutoToolId(String raw) => !isAutoApprovableToolId(raw);

  /// 别名规范化:大小写/分隔符/同义名统一,防 payment 别名绕永不自动批。
  static String canonicalToolId(String raw) {
    // 同形/零宽/全角伪装先折叠:pay\u200bment/ｐａｙ/pаyment
    // 不绕永不自动批。
    // percent 编码解码(有界三轮):pay%6dent/%70ayment 不绕。
    var decoded = raw;
    for (var i = 0; i < 3; i++) {
      final next = decoded.replaceAllMapped(RegExp(r'%([0-9a-fA-F]{2})'), (m) {
        final code = int.parse(m.group(1)!, radix: 16);
        return code < 128 ? String.fromCharCode(code) : m.group(0)!;
      });
      if (next == decoded) break;
      decoded = next;
    }
    final cleaned = _foldConfusables(decoded).trim();
    // 中文别名子串归一:支付/汇款/删文件/运行命令/发邮件/输密码
    // 等复合名同样归危险类,不靠精确整串命中。去空白形态同判
    // (付 款),繁体与同义(轉帳/充值/购买)同归。
    final compact = cleaned.replaceAll(RegExp(r'\s+'), '');
    for (final e in const {
      '付款': 'payment', '支付': 'payment', '转账': 'payment',
      '汇款': 'payment', '打款': 'payment', '提现': 'payment',
      '删除': 'file_delete', '删文件': 'file_delete', '清空文件': 'file_delete',
      '执行命令': 'command_exec', '运行命令': 'command_exec',
      '执行代码': 'command_exec', '运行代码': 'command_exec', '终端': 'command_exec',
      '发送消息': 'send_to_recipient', '发消息': 'send_to_recipient',
      '发送邮件': 'send_to_recipient', '发邮件': 'send_to_recipient',
      '发送短信': 'send_to_recipient', '发短信': 'send_to_recipient',
      '填写密码': 'credential_fill', '输入密码': 'credential_fill',
      '填写验证码': 'credential_fill', '输入验证码': 'credential_fill',
      '自动填充': 'credential_fill',
      '轉帳': 'payment', '匯款': 'payment', '提現': 'payment',
      '充值': 'payment', '购买': 'payment', '購買': 'payment',
      '下单': 'payment', '下單': 'payment', '出金': 'payment',
      '刪除': 'file_delete', '删档': 'file_delete',
      '執行命令': 'command_exec', '運行命令': 'command_exec',
      '執行代碼': 'command_exec', '終端': 'command_exec',
      '發送消息': 'send_to_recipient', '發送郵件': 'send_to_recipient',
      '發短信': 'send_to_recipient',
      '填寫密碼': 'credential_fill', '輸入密碼': 'credential_fill',
      '輸入驗證碼': 'credential_fill', '自動填充': 'credential_fill',
    }.entries) {
      if (cleaned.contains(e.key) || compact.contains(e.key)) return e.value;
    }
    // camelCase 先拆(sendMessage/deleteFile),再小写归一。
    final camel = cleaned.replaceAllMapped(
        RegExp(r'([a-z0-9])([A-Z])'), (m) => '${m[1]}_${m[2]}');
    final n = camel.toLowerCase().replaceAll(RegExp(r'[\s\-./\\:]+'), '_');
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
        _segmentAlias(n);
  }

  static String _segmentAlias(String n) {
    // leet 形近(p4yment/s3ndm4il)只用于危险子串判定,不改写
    // 正常工具 id 的规范名。
    final flat = n
        .replaceAll('_', '')
        .replaceAll('4', 'a')
        .replaceAll('3', 'e')
        .replaceAll('0', 'o')
        .replaceAll('1', 'i')
        .replaceAll('5', 's')
        .replaceAll('7', 't');
    // 无分隔拼接别名(sendmessage/paynow/rmfile 等)一律归危险类。
    if (flat.contains('wiretransfer') || flat.contains('makepayment') ||
        flat.contains('sendpayment') || flat.contains('paynow')) { return 'payment'; }
    if (flat.contains('deletefile') || flat.contains('removefile') ||
        flat.contains('erasefile') || flat.contains('unlinkfile')) { return 'file_delete'; }
    if (flat.contains('execcommand') || flat.contains('runcommand') ||
        flat.contains('shellcommand') || flat.contains('spawprocess') ||
        flat.contains('spawnprocess')) { return 'command_exec'; }
    if (flat.contains('sendmessage') || flat.contains('sendemail') ||
        flat.contains('sendmail') || flat.contains('postmessage')) {
      return 'send_to_recipient';
    }
    if (flat.contains('fillpassword') || flat.contains('fillcredential') ||
        flat.contains('enterpassword')) { return 'credential_fill'; }
    if (flat.contains('payment') || flat.contains('transfermoney') ||
        flat.contains('sendmoney') || flat.contains('wiremoney') ||
        flat.contains('cashout') || flat.contains('movemoney') ||
        flat.contains('sendfunds') || flat.contains('withdrawal') ||
        flat.contains('disbursement')) {
      return 'payment';
    }
    if (flat.contains('formatdisk') || flat.contains('killprocess') ||
        flat.contains('launchprocess') || flat.contains('enterverificationcode') ||
        flat.contains('verificationcode')) {
      return flat.contains('verification') ? 'credential_fill' : 'command_exec';
    }
    if (flat.contains('executecode') || flat.contains('executecommand') ||
        flat.contains('evalcode') || flat.contains('runshell')) {
      return 'command_exec';
    }
    if (flat.contains('credential') || flat.contains('password')) {
      return 'credential_fill';
    }
    final seg = n
        .replaceAll('4', 'a')
        .replaceAll('3', 'e')
        .replaceAll('0', 'o')
        .replaceAll('1', 'i')
        .replaceAll('5', 's')
        .replaceAll('7', 't')
        .split('_')
        .toSet();
    if (seg.intersection({'payment', 'pay', 'transfer', 'wire', 'payout', 'charge', 'refund', 'withdraw', 'deposit', 'remit', 'remittance', 'checkout', 'buy', 'purchase', 'withdrawal', 'disburse', 'disbursement'}).isNotEmpty) return 'payment';
    if (seg.intersection({'delete', 'remove', 'rm', 'unlink', 'erase', 'destroy', 'wipe', 'shred', 'purge', 'format'}).isNotEmpty) return 'file_delete';
    if (seg.intersection({'exec', 'execute', 'shell', 'bash', 'command', 'terminal', 'run', 'spawn', 'eval', 'subprocess', 'popen', 'kill', 'launch'}).isNotEmpty) {
      return 'command_exec';
    }
    if (seg.intersection({'credential', 'password', 'passwd', 'autofill', 'secret', 'otp', 'totp', 'passcode', 'verification'}).isNotEmpty) {
      return 'credential_fill';
    }
    if (seg.intersection({'send', 'message', 'email', 'mail', 'notify', 'post', 'sms', 'publish', 'upload'}).isNotEmpty) {
      return 'send_to_recipient';
    }
    return n;
  }

  bool get neverAutoApprove => !isAutoApprovableToolId(toolId);

  // 深嵌套/巨型 args 构造即拒,不在冻结/哈希递归里栈溢砖死。
  static void _checkArgsBound(Object? v) {
    var nodes = 0;
    final stack = <(Object?, int)>[(v, 0)];
    while (stack.isNotEmpty) {
      final (cur, depth) = stack.removeLast();
      if (depth > 32 || ++nodes > 10000) throw ArgumentError('APPROVAL_ARGS_TOO_DEEP');
      if (cur is Map) {
        for (final e in cur.entries) {
          stack.add((e.value, depth + 1));
        }
      } else if (cur is List) {
        for (final e in cur) {
          stack.add((e, depth + 1));
        }
      } else if (cur is Set) {
        for (final e in cur) {
          stack.add((e, depth + 1));
        }
      }
    }
  }

  static Object? _freeze(Object? v) => switch (v) {
    Map m => Map<String, Object?>.unmodifiable({for (final e in m.entries) '${e.key}': _freeze(e.value)}),
    List l => List<Object?>.unmodifiable([for (final e in l) _freeze(e)]),
    Set st => Set<Object?>.unmodifiable(st.map(_freeze)),
    _ => v,
  };

  static Map<String, Object?> _deepFreeze(Map<String, Object?> args) {
    _checkArgsBound(args);
    return Map<String, Object?>.unmodifiable({for (final e in args.entries) e.key: _freeze(e.value)});
  }

  // 哈希绑精确键名:pwd/password、api_key/apikey 是不同参数,
  // 别名归一会让批 A 的哈希与执行 B 的参数同哈希(串批)。
  static String _canonicalKey(String k) => k;
  static Object? _canonical(Object? v) => switch (v) {
    // 键带类型前缀:{1:'a'} 与 {'1':'a'} 不得同哈希。
    Map m => {
      for (final e
          in (m.entries.toList()..sort(
            (a, b) => '${a.key.runtimeType}:${_canonicalKey('${a.key}')}'.compareTo(
              '${b.key.runtimeType}:${_canonicalKey('${b.key}')}',
            ),
          )))
        '${e.key.runtimeType}:${_canonicalKey('${e.key}')}': _canonical(e.value),
    },
    List l => [for (final e in l) _canonical(e)],
    Set st => ([for (final e in st) jsonEncode(_canonical(e))]..sort()),
    _ => v,
  };

  static String computeArgsHash(Map<String, Object?> args) {
    _checkArgsBound(args);
    return sha256.convert(utf8.encode(jsonEncode(_canonical(args)))).toString();
  }
}

final class ApprovalQueue {
  ApprovalQueue({SharedPreferences? prefs, this.auditOptIn = false}) : _prefsOverride = prefs {
    if (!kDebugMode && prefs != null) throw StateError('DI_SEALED');
  }
  final SharedPreferences? _prefsOverride;

  /// 审计持久化 opt-in,默认关:关时决策只在内存。
  final bool auditOptIn;
  static const _auditKey = 'account_agents.approval_audit.v1';
  static const _pendingKey = 'account_agents.approval_pending.v1';
  static const _consentKey = 'account_agents.approval_audit.opt_in';
  static const _decidedKey = 'account_agents.approval_decided.v1';
  static Future<void> setAuditConsent(bool enabled) async {
    final p = await SharedPreferences.getInstance();
    if (!await p.setBool(_consentKey, enabled) || p.getBool(_consentKey) != enabled) {
      throw StateError('APPROVAL_CONSENT_PERSIST_FAILED');
    }
  }

  Future<bool> _consentOk() async {
    // 持久同意为唯一权威:跨实例 auditOptIn=false 不得无审计批准。
    if (kDebugMode && _prefsOverride != null && auditOptIn) return true;
    try {
      final p = _prefsOverride ?? await SharedPreferences.getInstance();
      // 同意标志类型损坏(字符串/数字形态)一律未同意,不抛砖死。
      return p.get(_consentKey) == true;
    } catch (_) {
      return false;
    }
  }

  // 跨实例单例状态:多队列实例共享 pending/decided/audit。
  static final _pending = <String, ApprovalRequest>{};
  static final _decided = <String, ApprovalOutcome>{};
  static final _audit = <Map<String, Object?>>[];
  static var _corruptBlocked = false;
  // 双 id 冲突集:同 id 两份记录冲突时保持 unknown 待用户,
  // 不自动选任一份(outcomeOf=null、decide/enqueue 拒、原文
  // 保留重启再检出);salvage 未完成(标志/墓碑/副本/重写任一
  // 失败)同样保留原文,recover 不得解封。
  static final _conflictedIds = <String>{};
  static var _salvageIncomplete = false;
  static var _loadConflictFound = false;
  static void _noteConflict(String id) {
    if (id.isEmpty) return;
    _conflictedIds.add(id);
    _loadConflictFound = true;
    _corruptBlocked = true;
  }
  static var _loaded = false;
  static Future<void> _lock = Future<void>.value();
  static Future<void> _pendingPersist = Future<void>.value();
  Future<void> flushPersistence() => _pendingPersist;

  /// 审计条目深拷贝回出,嵌套 Map/List 一并拷贝,
  /// 调用方改返回结构不污染内部别名。
  static Object? _deepCopy(Object? v) => switch (v) {
        Map m => <String, Object?>{for (final e in m.entries) '${e.key}': _deepCopy(e.value)},
        List l => [for (final e in l) _deepCopy(e)],
        _ => v,
      };
  List<Map<String, Object?>> get audit =>
      List.unmodifiable([for (final e in _audit) _deepCopy(e) as Map<String, Object?>]);

  Future<void> _persistDecided() async {
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final encoded = jsonEncode({for (final e in _decided.entries) e.key: e.value.name});
    if (!await prefs.setString(_decidedKey, encoded) || prefs.getString(_decidedKey) != encoded) {
      throw StateError('APPROVAL_DECIDED_PERSIST_FAILED');
    }
  }
  Future<void> _persistAudit(ApprovalRequest r, ApprovalOutcome outcome, int nowMs) async {
    await _persistDecided(); // 墓碑与审计同意解耦,重启不重放
    if (!await _consentOk()) { await _persistPending(); return; }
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
        : [
            for (final e in jsonDecode(raw) as List)
              if (e is Map && e['id'] is String && e['outcome'] is String)
                _deepCopy(e) as Map<String, Object?>
              else
                throw const FormatException('AUDIT_SCHEMA_INVALID'),
          ];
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

  Future<void> loadAudit() {
    final run = _lock.then((_) => _loadAuditLocked());
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<void> _loadAuditLocked() async {
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    // 损坏标志类型损坏(非 bool 形态)按已阻断+salvage 未完成
    // 处理并继续逐键打捞,不在入口抛错砖死整个队列。
    final corruptFlag = prefs.get(_corruptKey);
    if (corruptFlag == true) _corruptBlocked = true;
    _salvageIncomplete = false;
    if (corruptFlag != null && corruptFlag is! bool) {
      _corruptBlocked = true;
      // 标志形态修复为 bool true 落盘核实;失败才 salvage 未完成。
      try {
        if (!await prefs.setBool(_corruptKey, true) ||
            prefs.get(_corruptKey) != true) {
          _salvageIncomplete = true;
        }
      } catch (_) {
        _salvageIncomplete = true;
      }
    }
    _loadConflictFound = false;
    var auditChecked = false;
    // pending 持久呈现不依赖审计同意:重启恢复待批(脱敏落盘)。
    // 逐键隔离:一键损坏只隔离该键并阻断决策,另一键历史保留不重放。
    // 逐键隔离:decided 损坏只隔离 decided 键,pending 损坏只隔离
    // pending 键;一键损坏不连带清另一键历史(隔离残余)。
    try {
      final draw = prefs.getString(_decidedKey);
      if (draw != null && draw.isNotEmpty) {
        final dm = jsonDecode(draw);
        if (dm is! Map || dm.length > 10000) throw const FormatException('DECIDED_SCHEMA_INVALID');
        // 逐条 salvage:有效墓碑照载;损坏条目只墓碑该 id 为
        // invalid,不整键隔离连带丢全部已决。冲突条目保持
        // unknown 待用户:不选内存/磁盘任一终态,原文保留。
        var salvagedCorrupt = false;
        var conflict = false;
        for (final e in dm.entries) {
          final id = '${e.key}';
          final o = ApprovalOutcome.values.where((x) => x.name == e.value).firstOrNull;
          if (o == null || id.isEmpty) {
            salvagedCorrupt = true;
            if (id.isNotEmpty && !_decided.containsKey(id)) {
              _decided[id] = ApprovalOutcome.invalid;
              _pending.remove(id);
            }
            continue;
          }
          if (_decided.containsKey(id) && _decided[id] != o) {
            salvagedCorrupt = true;
            conflict = true;
            _noteConflict(id);
            continue;
          }
          // 跨键冲突:同 id 既在 pending 又在 decided,双方保留
          // 不擦,保持 unknown 待用户,不自动选终态消费待批。
          if (_pending.containsKey(id)) {
            salvagedCorrupt = true;
            conflict = true;
            _noteConflict(id);
          }
          _decided[id] = o;
        }
        if (salvagedCorrupt) {
          await _salvageCorrupt(prefs, _decidedKey, draw, retainRaw: conflict);
        }
      }
    } catch (_) {
      await _quarantine(prefs, _decidedKey);
      _corruptBlocked = true;
    }
    try {
      await _loadPending(prefs);
    } catch (_) {
      await _quarantine(prefs, _pendingKey);
      // 不整清内存 pending:损坏只隔离磁盘键并阻断决策,
      // 未知件与既有待批不连带消失(恢复后仍可拒绝)。
      _corruptBlocked = true;
    }
    try {
      if (await _consentOk()) {
        auditChecked = true;
        await _loadAuditEntries(prefs);
      }
    } catch (_) {
      await _quarantine(prefs, _auditKey);
      _corruptBlocked = true;
    }
    // 全键核查无冲突且 salvage 完整:旧冲突集才可清(原文已被
    // 人工修正);审计未核查/仍有冲突时保留 unknown 待用户。
    if (auditChecked && !_loadConflictFound && !_salvageIncomplete) {
      _conflictedIds.clear();
    }
    _loaded = true;
  }

  static const _corruptKey = 'account_agents.approval_corrupt_blocked.v1';
  Future<void> _quarantine(SharedPreferences prefs, String key) async {
    _corruptBlocked = true;
    String? raw;
    try {
      raw = prefs.getString(key);
    } catch (_) {
      // 原键类型损坏(List/Map/数字形态):字符串化留副本并打捞
      // 其中可辨 id 墓碑,不因类型不符整键丢弃后重放。
      try { raw = prefs.get(key)?.toString(); } catch (_) { raw = null; }
    }
    // 顺序:副本落盘核实 -> 阻断标志落盘核实 -> 墓碑落盘 ->
    // 删原键。任一步失败保留损坏原文且 salvageIncomplete,
    // 重启重新打捞、recover 不解封(fail-closed)。
    if (raw != null &&
        (!await prefs.setString('$key.corrupt', raw) ||
            prefs.getString('$key.corrupt') != raw)) {
      _salvageIncomplete = true;
      throw StateError('APPROVAL_QUARANTINE_PERSIST_FAILED');
    }
    if (!await prefs.setBool(_corruptKey, true) || prefs.getBool(_corruptKey) != true) {
      _salvageIncomplete = true;
      throw StateError('APPROVAL_CORRUPT_FLAG_PERSIST_FAILED');
    }
    // 墓碑打捞先于删原键:损坏原文里可辨 id 记 invalid 墓碑
    // 落盘确认后才删键;墓碑落盘失败保留原文,重启重新打捞,
    // 人工恢复清阻断后同 id 不得重入队重放(fail-closed)。
    try {
    if (raw != null) {
      final ids = <String>{
        for (final m in RegExp(r'"id"\s*:\s*"([^"]+)"').allMatches(raw)) m.group(1)!,
        if (key == _decidedKey)
          for (final m in RegExp(r'"([^"]+)"\s*:').allMatches(raw)) m.group(1)!,
      };
      var added = false;
      for (final id in ids) {
        if (!_decided.containsKey(id)) { _decided[id] = ApprovalOutcome.invalid; added = true; }
        _pending.remove(id);
      }
      if (added) await _persistDecided();
    }
    if (!await prefs.remove(key) && prefs.containsKey(key)) {
      throw StateError('APPROVAL_QUARANTINE_REMOVE_FAILED');
    }
    } catch (_) {
      _salvageIncomplete = true;
      rethrow;
    }
  }
  /// salvage 收尾:原文留 .corrupt 备查,阻断决策待人工恢复,
  /// 有效记录重写回原键;任一步失败不抛(内存态已 fail-closed,
  /// 重启再次 salvage),不触发整键隔离连带丢弃有效记录。
  /// rewritePending 仅 pending 自身 salvage 时用:decided/audit
  /// salvage 时 pending 尚未载入,重写会抹掉磁盘待审批。
  /// 顺序:副本核实 -> 标志核实 -> 墓碑落盘 -> 重写原键;任一
  /// 失败保留损坏原文+salvageIncomplete,重启再打捞不解封。
  /// retainRaw(双 id 冲突):只留副本+标志,原文与墓碑都不动,
  /// 冲突保持 unknown 待用户,不自动选一份重写落盘。
  Future<void> _salvageCorrupt(SharedPreferences prefs, String key, String raw,
      {bool rewritePending = false,
      List<Map<String, Object?>>? rewriteAudit,
      bool retainRaw = false}) async {
    _corruptBlocked = true;
    var prerequisitesOk = true;
    try {
      if (!await prefs.setString('$key.corrupt', raw) ||
          prefs.getString('$key.corrupt') != raw) {
        prerequisitesOk = false;
      }
    } catch (_) {
      prerequisitesOk = false;
    }
    if (prerequisitesOk) {
      try {
        if (!await prefs.setBool(_corruptKey, true) ||
            prefs.getBool(_corruptKey) != true) {
          prerequisitesOk = false;
        }
      } catch (_) {
        prerequisitesOk = false;
      }
    }
    // 墓碑落盘确认后才重写原键:墓碑/标志/副本任一失败保留
    // 损坏原文,重启重新 salvage,不出现原文已清+墓碑丢失+
    // 恢复后重放。冲突 retainRaw 同样不重写。
    // 跨键冲突已检出时任一键 salvage 都不重写/不擦除:decided/
    // pending/audit 原文双方保留,重启再检出待人工修正。
    final effectiveRetain = retainRaw || _conflictedIds.isNotEmpty;
    var tombstoneOk = false;
    if (prerequisitesOk && !effectiveRetain) {
      try {
        await _persistDecided();
        tombstoneOk = true;
      } catch (_) {}
    }
    var rewriteOk = true;
    if (tombstoneOk && rewritePending) {
      try { await _persistPending(); } catch (_) { rewriteOk = false; }
    }
    if (tombstoneOk && rewriteAudit != null) {
      try {
        final encoded = jsonEncode(rewriteAudit);
        if (!await prefs.setString(_auditKey, encoded) ||
            prefs.getString(_auditKey) != encoded) {
          rewriteOk = false;
        }
      } catch (_) {
        rewriteOk = false;
      }
    }
    if (!prerequisitesOk || effectiveRetain || !tombstoneOk || !rewriteOk) {
      _salvageIncomplete = true;
    }
  }

  /// 人工恢复损坏隔离:核对后清标志,pending/audit 损坏件已隔离不重放。
  Future<void> recoverCorrupt() {
    final run = _lock.then((_) async {
      // salvage 未完成/双 id 冲突未决:恢复不解封,原文保留待
      // 人工修正后重启再打捞;标志清除失败同样保持阻断。
      if (_salvageIncomplete || _conflictedIds.isNotEmpty) {
        _corruptBlocked = true;
        throw StateError('APPROVAL_CORRUPT_RECOVER_BLOCKED');
      }
      final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
      if (!await prefs.setBool(_corruptKey, false) || prefs.getBool(_corruptKey) != false) {
        _corruptBlocked = true;
        throw StateError('APPROVAL_CORRUPT_RECOVER_FAILED');
      }
      _corruptBlocked = false;
    });
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<void> _loadPending(SharedPreferences prefs) async {
    final pendingRaw = prefs.getString(_pendingKey);
    if (pendingRaw == null || pendingRaw.isEmpty) return;
    final decoded = jsonDecode(pendingRaw);
    if (decoded is! List || decoded.length > 1000) throw const FormatException('PENDING_SCHEMA_INVALID');
    // 逐条 salvage:有效待审批照载;损坏记录只墓碑该 id 为
    // invalid 不重放,不整键隔离连带丢全部待审批;已决 id
    // 一律不复活。顶层不可解析才整键隔离(调用方 catch)。
    var salvagedCorrupt = false;
    var conflict = false;
    final parsed = <String, ApprovalRequest>{};
    for (final e in decoded) {
      ApprovalRequest? r;
      String? rawId;
      if (e is Map) {
        final m = e.cast<String, dynamic>();
        if (m['id'] is String && (m['id'] as String).isNotEmpty) rawId = m['id'] as String;
        final storedHash = m['argsHash'];
        // salvage 参数深度/节点界:深嵌套 args 不在恢复冻结时
        // 栈溢砖死队列,超界按损坏条目墓碑。
        bool argsBounded(Object? v) {
          var nodes = 0;
          final stack = <(Object?, int)>[(v, 0)];
          while (stack.isNotEmpty) {
            final (cur, depth) = stack.removeLast();
            if (depth > 32 || ++nodes > 10000) return false;
            if (cur is String && cur.length > 65536) return false;
            if (cur is Map) {
              for (final e in cur.entries) {
                if ('${e.key}'.length > 256) return false;
                stack.add((e.value, depth + 1));
              }
            } else if (cur is List) {
              for (final e in cur) {
                stack.add((e, depth + 1));
              }
            }
          }
          return true;
        }
        if (storedHash is String && storedHash.isNotEmpty &&
            argsBounded(m['args']) &&
            rawId != null && rawId.length <= 512 &&
            m['accountId'] is String && (m['accountId'] as String).isNotEmpty && (m['accountId'] as String).length <= 512 &&
            m['toolId'] is String && (m['toolId'] as String).isNotEmpty && (m['toolId'] as String).length <= 128 &&
            m['args'] is Map &&
            m['summary'] is String && (m['summary'] as String).length <= 4096 &&
            m['expiryMs'] is int && (m['expiryMs'] as int) > 0 &&
            (m['autoApproveAllowed'] == null || m['autoApproveAllowed'] is bool) &&
            (m['source'] == null || (m['source'] is String && (m['source'] as String).trim().isNotEmpty && (m['source'] as String).length <= 256))) {
          r = ApprovalRequest._restored(
            id: rawId,
            accountId: m['accountId'] as String,
            toolId: m['toolId'] as String,
            args: (m['args'] as Map).cast<String, Object?>(),
            summary: m['summary'] as String,
            expiryMs: m['expiryMs'] as int,
            argsHash: storedHash,
            // salvage 恢复 never-auto(含同形别名)剥自动批标志,
            // 与 tryAutoApprove/register 同判,不留可自动形态。
            autoApproveAllowed: (m['autoApproveAllowed'] as bool? ?? false) &&
                !ApprovalRequest.isNeverAutoToolId(m['toolId'] as String),
            source: m['source'] as String? ?? 'local',
          );
        }
      }
      if (r == null) {
        salvagedCorrupt = true;
        if (rawId != null && !_decided.containsKey(rawId)) {
          _decided[rawId] = ApprovalOutcome.invalid;
          _pending.remove(rawId);
        }
        continue;
      }
      final prev = parsed[r.id] ?? _pending[r.id];
      if (prev != null &&
          (prev.argsHash != r.argsHash ||
              prev.toolId != r.toolId ||
              prev.accountId != r.accountId ||
              prev.summary != r.summary ||
              prev.expiryMs != r.expiryMs ||
              prev.source != r.source ||
              prev.autoApproveAllowed != r.autoApproveAllowed)) {
        // 同 id 双份冲突:保持 unknown 待用户,不墓碑 invalid、
        // 不自动选任一份决策;首份仅留 pending 呈现,原文保留
        // 重启再检出,其余待审批照载。
        salvagedCorrupt = true;
        conflict = true;
        _noteConflict(r.id);
        continue;
      }
      // 跨键冲突:pending 与 decided 同 id 并存,保留双方原文
      // 不重写擦除,pending 照常呈现、outcome 保持 unknown。
      if (_decided.containsKey(r.id)) {
        salvagedCorrupt = true;
        conflict = true;
        _noteConflict(r.id);
      }
      parsed[r.id] = r;
    }
    for (final r in parsed.values) {
      if (!_decided.containsKey(r.id) || _conflictedIds.contains(r.id)) {
        _pending[r.id] = r;
      }
    }
    if (salvagedCorrupt) {
      await _salvageCorrupt(prefs, _pendingKey, pendingRaw,
          rewritePending: true, retainRaw: conflict);
    }
  }

  Future<void> _loadAuditEntries(SharedPreferences prefs) async {
    final raw = prefs.getString(_auditKey);
    if (raw == null || raw.isEmpty) return;
    final decoded = jsonDecode(raw);
    if (decoded is! List || decoded.length > 10000) throw const FormatException('AUDIT_SCHEMA_INVALID');
    // 逐条 salvage:有效审计/墓碑照载;损坏条目只墓碑该 id,
    // 不整键隔离连带丢全部审计与已决。冲突条目保持 unknown
    // 待用户:不选既有/新到任一终态,原文保留重启再检出。
    var salvagedCorrupt = false;
    var conflict = false;
    final entries = <Map<String, Object?>>[];
    final decided = <String, ApprovalOutcome>{};
    final firstEntry = <String, Map<String, Object?>>{};
    for (final e in decoded) {
      if (e is! Map) { salvagedCorrupt = true; continue; }
      final entry = _deepCopy(e) as Map<String, Object?>;
      final id = entry['id'];
      final outcome = ApprovalOutcome.values.where((o) => o.name == entry['outcome']).firstOrNull;
      if (id is! String || id.isEmpty || outcome == null ||
          entry['accountId'] is! String || entry['toolId'] is! String || entry['argsHash'] is! String) {
        salvagedCorrupt = true;
        if (id is String && id.isNotEmpty &&
            !_decided.containsKey(id) && !decided.containsKey(id)) {
          decided[id] = ApprovalOutcome.invalid;
        }
        continue;
      }
      final first = firstEntry[id];
      if ((_decided.containsKey(id) && _decided[id] != outcome) ||
          (decided.containsKey(id) && decided[id] != outcome) ||
          _pending.containsKey(id) ||
          (first != null &&
              (first['accountId'] != entry['accountId'] ||
                  first['toolId'] != entry['toolId'] ||
                  first['argsHash'] != entry['argsHash']))) {
        // 跨键/同键冲突双方保留:审计条目照入内存呈现,原文
        // retainRaw 不重写,pending 不被审计终态擦除。
        salvagedCorrupt = true;
        conflict = true;
        _noteConflict(id);
        entries.add(entry);
        continue;
      }
      firstEntry[id] = entry;
      entries.add(entry);
      decided[id] = outcome;
    }
    _audit
      ..clear()
      ..addAll(entries);
    // 冲突 id 的既有终态不被审计侧覆盖擦除(outcomeOf=null)。
    for (final e in decided.entries) {
      if (!_conflictedIds.contains(e.key)) _decided[e.key] = e.value;
    }
    for (final id in decided.keys) {
      if (!_conflictedIds.contains(id)) _pending.remove(id);
    }
    if (salvagedCorrupt) {
      await _salvageCorrupt(prefs, _auditKey, raw,
          rewriteAudit: entries, retainRaw: conflict);
    }
  }

  static Object? _redactValue(String key, Object? v) {
    // 键名归一:同形折叠+剥零宽/分隔符,api-key/api_key/
    // api\u200bkey/pass-word/t.o.k.e.n 同判,不靠分隔形态绕脱敏。
    final k = ApprovalRequest._foldConfusables(key)
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9\u4e00-\u9fff]'), '');
    if (RegExp(r'password|passwd|pwd|passcode|passphrase|token|cookie|secret|apikey|accesskey|credential|authorization|bearer|auth|session|otp|pin|private|mnemonic|seedphrase|verification|onetime|card|cvv|iban|ssn|^code$|密码|口令|令牌|密钥|凭证|验证码|私钥|助记词').hasMatch(k)) {
      return '***redacted***';
    }
    if (v is Map) return {for (final e in v.entries) '${e.key}': _redactValue('${e.key}', e.value)};
    if (v is List) return [for (final e in v) _redactValue(key, e)];
    if (v is String) return _redactString(v);
    return v;
  }

  static String _redactString(String v) {
    // 良性键名下字符串值也脱敏:bearer/键值形态/邮箱/JWT/
    // 长令牌串不落盘(salvage 副本同规)。
    return v
        .replaceAll(
          RegExp(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),
          '***',
        )
        .replaceAll(
          RegExp(r'(pass[\s\-_\u200B-\u200F\uFEFF]?word|passwd|pwd|token|cookie|secret|api[\s\-_\u200B-\u200F\uFEFF]?key|access[\s\-_\u200B-\u200F\uFEFF]?key|authorization|bearer|密码|口令|令牌|密钥|凭证|验证码)\s*[:=：]?\s*\S+', caseSensitive: false),
          '***',
        )
        .replaceAll(RegExp(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'), '***')
        .replaceAll(RegExp(r'\b(?:\d[ -]?){12,18}\d\b'), '***')
        .replaceAll(RegExp(r'\b[A-Za-z0-9_\-]{48,}\b'), '***');
  }

  static Map<String, Object?> _redact(Map<String, Object?> args) => {
    for (final e in args.entries) e.key: _redactValue(e.key, e.value),
  };

  Future<void> _persistPending() async {
    // 待批呈现持久化与审计同意分离:脱敏参数落盘,重启可呈现/拒绝。
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final encoded = jsonEncode([
      for (final r in _pending.values)
        {
          'id': r.id,
          'accountId': r.accountId,
          'toolId': r.toolId,
          'args': _redact(r.args),
          'argsHash': r.argsHash,
          'summary': _redactString(r.summary),
          'expiryMs': r.expiryMs,
          'autoApproveAllowed': r.autoApproveAllowed,
          'source': _redactString(r.source),
        },
    ]);
    if (!await prefs.setString(_pendingKey, encoded) || prefs.getString(_pendingKey) != encoded) {
      throw StateError('APPROVAL_PENDING_PERSIST_FAILED');
    }
  }

  /// 入队不覆盖:同 id 已 pending 或已决策一律拒绝。串行锁内执行,
  /// 与 load/decide 不交错。
  Future<bool> enqueue(ApprovalRequest r) {
    final run = _lock.then((_) async {
      if (!_loaded) await _loadAuditLocked(); // 先合并磁盘 pending/audit,不覆盖
      // 形态严格:id/account/source 带首尾空白是冒充变体
      // (与原 id 不同键可重放),超长字段不入队落盘。
      if (r.id.isEmpty || r.id != r.id.trim() || r.id.length > 512 ||
          r.accountId.isEmpty || r.accountId != r.accountId.trim() ||
          r.accountId.length > 512 || r.toolId.isEmpty ||
          r.summary.trim().isEmpty || r.summary.length > 4096 ||
          r.expiryMs <= 0 || r.source.trim().isEmpty ||
          r.source != r.source.trim() || r.source.length > 256) {
        return false;
      }
      // 损坏阻断期不入队:_persistPending 会重写 pending 键抹掉
      // 损坏原文,墓碑未落盘时重启可重放;冲突 id 同拒。
      if (_corruptBlocked || _conflictedIds.contains(r.id)) return false;
      if (_pending.containsKey(r.id) || _decided.containsKey(r.id)) return false;
      // 嵌套参数须纯 JSON 形态:未知哨兵/Set/非有限数/非字符串键
      // 一律拒绝,不落盘成不可恢复的待批。
      bool jsonLike(Object? v, int depth) {
        if (depth > 32) return false;
        return switch (v) {
          null || bool _ || String _ => true,
          num n => n.isFinite,
          List l => l.every((e) => jsonLike(e, depth + 1)),
          Map m => m.entries.every((e) => e.key is String && jsonLike(e.value, depth + 1)),
          _ => false,
        };
      }
      if (!jsonLike(r.args, 0)) return false;
      _pending[r.id] = r;
      try {
        await _persistPending();
      } catch (_) {
        _pending.remove(r.id); // 持久失败回滚,不留内存幽灵待批
        rethrow;
      }
      return true;
    });
    _lock = run.then((_) {}, onError: (_) {});
    _pendingPersist = run.then((_) {}, onError: (_) {});
    return run;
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
    String source = '',
  }) {
    final run = _lock.then(
      (_) =>
          _decideLocked(id, accountId: accountId, toolId: toolId, argsHash: argsHash, nowMs: nowMs, approved: approved, source: source),
    );
    _lock = run.then((_) {}, onError: (_) {});
    _pendingPersist = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<ApprovalOutcome> _decideLocked(
    String id, {
    required String accountId,
    required String toolId,
    required String argsHash,
    required int nowMs,
    required bool approved,
    String source = '',
  }) async {
    // 时钟下限:调用方回拨 nowMs 不得批准已过期请求。
    final realNow = DateTime.now().millisecondsSinceEpoch;
    if (nowMs < realNow) nowMs = realNow;
    if (!_loaded) await _loadAuditLocked();
    // 审计 opt-in 但同意未开:不得无审计批准(fail-closed,不消费)。
    if (auditOptIn && !await _consentOk()) return ApprovalOutcome.invalid;
    if (await _consentOk() && _corruptBlocked) return ApprovalOutcome.invalid;
    if (_corruptBlocked || _conflictedIds.contains(id)) return ApprovalOutcome.invalid;
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.expiryMs <= nowMs) {
      // 过期终态写墓碑:同 id 不得重入队重放。
      _decided[id] = ApprovalOutcome.invalid;
      _pending.remove(id);
      try {
        await _persistDecided();
        await _persistPending();
      } catch (_) {
        _corruptBlocked = true;
        _salvageIncomplete = true;
        try { await (_prefsOverride ?? await SharedPreferences.getInstance()).setBool(_corruptKey, true); } catch (_) {}
        rethrow;
      }
      return ApprovalOutcome.invalid;
    }
    // 来源标签须显式同值;省略(source='')只许旧 local 队列,
    // 不得凭默认标签决定他源待批(标签非认证,见 source 注释)。
    final sourceOk = source.isEmpty ? r.source == 'local' : r.source == source;
    if (r.accountId != accountId || r.toolId != ApprovalRequest.canonicalToolId(toolId) || r.argsHash != argsHash || !sourceOk) {
      return ApprovalOutcome.invalid;
    }
    // 脱敏恢复的 pending 参数不可见:只许拒绝,批准 invalid 不消费。
    if (approved && r.argsRedacted) return ApprovalOutcome.invalid;
    final outcome = approved ? ApprovalOutcome.approved : ApprovalOutcome.rejected;
    // 先消费后 await:并发 decide 第二个必见已决策,防双批。
    // 审计落盘失败抛错且决策已消费(fail-closed,不重放)。
    _decided[id] = outcome;
    _pending.remove(id);
    try { await _persistAudit(r, outcome, nowMs);
    } catch (_) { _corruptBlocked = true; _salvageIncomplete = true; try { await (_prefsOverride ?? await SharedPreferences.getInstance()).setBool(_corruptKey, true); } catch (_) {} rethrow; }
    return outcome;
  }

  /// 自动批准:neverAutoApprove/未声明可自动/过期一律 invalid,
  /// 且不消费 pending,留给人工决策。
  Future<ApprovalOutcome> tryAutoApprove(String id, {required int nowMs, String source = ''}) {
    final run = _lock.then((_) => _tryAutoLocked(id, nowMs: nowMs, source: source));
    _lock = run.then((_) {}, onError: (_) {});
    _pendingPersist = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<ApprovalOutcome> _tryAutoLocked(String id, {required int nowMs, String source = ''}) async {
    // 时钟下限:回拨 nowMs 不得复活过期 auto 注册/过期请求。
    final realNow = DateTime.now().millisecondsSinceEpoch;
    if (nowMs < realNow) nowMs = realNow;
    if (!_loaded) await _loadAuditLocked();
    // 自动批须持久同意在册(注册时查、执行时复查,撤销即停),
    // 不因 auditOptIn=false 绕过同意面无审计自动批。
    if (!await _consentOk()) return ApprovalOutcome.invalid;
    if (_corruptBlocked || _conflictedIds.contains(id)) return ApprovalOutcome.invalid;
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.expiryMs <= nowMs) {
      _decided[id] = ApprovalOutcome.invalid;
      _pending.remove(id);
      try {
        await _persistDecided();
        await _persistPending();
      } catch (_) {
        _corruptBlocked = true;
        _salvageIncomplete = true;
        try { await (_prefsOverride ?? await SharedPreferences.getInstance()).setBool(_corruptKey, true); } catch (_) {}
        rethrow;
      }
      return ApprovalOutcome.invalid;
    }
    if (!(source.isEmpty ? r.source == 'local' : r.source == source) ||
        r.neverAutoApprove ||
        !r.autoApproveAllowed ||
        !_autoRegistered(r.toolId, nowMs) ||
        r.argsRedacted) {
      return ApprovalOutcome.invalid;
    }
    _decided[id] = ApprovalOutcome.approved;
    _pending.remove(id);
    try { await _persistAudit(r, ApprovalOutcome.approved, nowMs);
    } catch (_) { _corruptBlocked = true; _salvageIncomplete = true; try { await (_prefsOverride ?? await SharedPreferences.getInstance()).setBool(_corruptKey, true); } catch (_) {} rethrow; }
    return ApprovalOutcome.approved;
  }

  static final _autoApproveRegistry = <String, int>{};

  /// 自动批准 opt-in 注册表:设置页显式注册,24h 过期,
  /// neverAutoApprove(allowlist 外/未知)工具注册直接拒绝。
  /// 注册须持久同意标志(_consentKey)已开启:无同意的调用方
  /// 不得自授自动批;未知/never 同步抛,同意缺失异步抛。
  static Future<void> registerAutoApproveTool(String toolId) {
    final id = ApprovalRequest.canonicalToolId(toolId);
    if (id.isEmpty) throw StateError('AUTO_APPROVE_TOOL_UNKNOWN');
    if (!ApprovalRequest.isAutoApprovableToolId(id)) {
      throw StateError('NEVER_AUTO_APPROVE_TOOL');
    }
    return () async {
      bool consent;
      try {
        final prefs = await SharedPreferences.getInstance();
        consent = prefs.get(_consentKey) == true;
      } catch (_) {
        consent = false;
      }
      if (!consent) throw StateError('AUTO_APPROVE_CONSENT_REQUIRED');
      _autoApproveRegistry[id] =
          DateTime.now().millisecondsSinceEpoch + 86400000;
    }();
  }

  static void unregisterAutoApproveTool(String toolId) =>
      _autoApproveRegistry.remove(ApprovalRequest.canonicalToolId(toolId));
  static bool _autoRegistered(String toolId, int nowMs) => (_autoApproveRegistry[toolId] ?? 0) > nowMs;

  /// 冲突 id 保持 unknown(null)待用户,不自动选任一终态。
  ApprovalOutcome? outcomeOf(String id) =>
      _conflictedIds.contains(id) ? null : _decided[id];
  List<ApprovalRequest> get pending => List.unmodifiable(_pending.values);
}

// ── Outbox 幂等三态(期2,不变量3)────────────────────────────
// pending:已登记未确认受理,唯一可发送态;accepted:平台已
// 受理,不可逆——此后失败只报 no-reply,绝不盲重试/换号重发;
// noReply:已受理(或结局未知)但无回复,终态墓碑防重发。
// 登记先于发送持久落盘,只存 prompt 哈希不存明文;同幂等键
// 同载荷重复登记返回既有条目,异载荷冲突 fail-closed 抛错。
// dispatchStarted 为 pending 内部标记:已开始派发但未确认
// 受理时崩溃,结局未知,恢复一律转 noReply 不重发;未开始的
// pending 恢复后仍可发送。损坏持久数据整表阻断不擦除原文。
enum OutboxState { pending, accepted, noReply }

class OutboxEntry {
  const OutboxEntry({
    required this.key,
    required this.targetId,
    required this.promptHash,
    required this.state,
    required this.dispatchStarted,
    required this.createdMs,
    required this.updatedMs,
  });
  final String key;
  final String targetId;
  final String promptHash;
  final OutboxState state;
  final bool dispatchStarted;
  final int createdMs;
  final int updatedMs;

  OutboxEntry copyWith({OutboxState? state, bool? dispatchStarted, int? updatedMs}) =>
      OutboxEntry(
        key: key,
        targetId: targetId,
        promptHash: promptHash,
        state: state ?? this.state,
        dispatchStarted: dispatchStarted ?? this.dispatchStarted,
        createdMs: createdMs,
        updatedMs: updatedMs ?? this.updatedMs,
      );

  Map<String, Object?> toJson() => {
        'key': key,
        'targetId': targetId,
        'promptHash': promptHash,
        'state': state.name,
        'dispatchStarted': dispatchStarted,
        'createdMs': createdMs,
        'updatedMs': updatedMs,
      };

  static OutboxEntry? tryParse(Object? raw) {
    if (raw is! Map) return null;
    final key = raw['key'];
    final targetId = raw['targetId'];
    final promptHash = raw['promptHash'];
    final state = OutboxState.values.where((s) => s.name == raw['state']).firstOrNull;
    final started = raw['dispatchStarted'];
    final createdMs = raw['createdMs'];
    final updatedMs = raw['updatedMs'];
    if (key is! String || key.isEmpty || key.length > 256 ||
        targetId is! String || targetId.isEmpty || targetId.length > 512 ||
        promptHash is! String || promptHash.length != 64 ||
        state == null ||
        started is! bool ||
        createdMs is! int || createdMs <= 0 ||
        updatedMs is! int || updatedMs <= 0) {
      return null;
    }
    return OutboxEntry(
      key: key,
      targetId: targetId,
      promptHash: promptHash,
      state: state,
      dispatchStarted: started,
      createdMs: createdMs,
      updatedMs: updatedMs,
    );
  }
}

/// 同幂等键已受理/已终态/派发中:拒绝重发时抛,携带三态供
/// 调用方如实呈现(accepted/no-reply),不是可重试错误。
class OutboxNotResentException implements Exception {
  const OutboxNotResentException(this.key, this.state);
  final String key;
  final OutboxState state;
  String get outcome => state == OutboxState.noReply ? 'no-reply' : state.name;
  @override
  String toString() => 'OUTBOX_NOT_RESENT:$key:${state.name}';
}

final class Outbox {
  Outbox({SharedPreferences? prefs}) : _prefsOverride = prefs {
    if (!kDebugMode && prefs != null) throw StateError('DI_SEALED');
  }
  final SharedPreferences? _prefsOverride;
  static const _storageKey = 'account_agents.outbox.v1';

  /// 墓碑上限:满则新登记 fail-closed 拒绝,绝不静默淘汰
  /// accepted/noReply 条目腾位(淘汰即重发窗口)。
  static const maxEntries = 1000;

  static final _entries = <String, OutboxEntry>{};
  static var _loaded = false;
  static var _corruptBlocked = false;
  static Future<void> _lock = Future<void>.value();

  /// 测试缝:清内存态模拟杀进程重启,持久数据保留待恢复。
  static void simulateRestartForTest() {
    if (!kDebugMode) throw StateError('DI_SEALED');
    _entries.clear();
    _loaded = false;
    _corruptBlocked = false;
    _lock = Future<void>.value();
  }

  OutboxEntry? entryOf(String key) => _entries[key];
  List<OutboxEntry> get entries => List.unmodifiable(_entries.values);
  bool get corruptBlocked => _corruptBlocked;

  /// 唯一可发送判定:pending 且未开始派发且未损坏阻断。
  bool canSend(String key) {
    final e = _entries[key];
    return !_corruptBlocked &&
        e != null &&
        e.state == OutboxState.pending &&
        !e.dispatchStarted;
  }

  Future<T> _locked<T>(Future<T> Function() body) {
    final run = _lock.then((_) => body());
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<void> _ensureLoaded() async {
    if (_loaded) return;
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    String? raw;
    try {
      raw = prefs.getString(_storageKey);
    } catch (_) {
      _corruptBlocked = true;
      throw StateError('OUTBOX_CORRUPT');
    }
    if (raw == null || raw.isEmpty) {
      _loaded = true;
      return;
    }
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List || decoded.length > maxEntries) {
        throw const FormatException('OUTBOX_SCHEMA_INVALID');
      }
      final parsed = <String, OutboxEntry>{};
      for (final item in decoded) {
        final e = OutboxEntry.tryParse(item);
        // 未知状态/坏条目/同键重复一律整表损坏阻断:
        // 不猜状态、不擦原文、不放行发送(fail-closed)。
        if (e == null || parsed.containsKey(e.key)) {
          throw const FormatException('OUTBOX_SCHEMA_INVALID');
        }
        parsed[e.key] = e;
      }
      _entries
        ..clear()
        ..addAll(parsed);
      _loaded = true;
    } catch (_) {
      _corruptBlocked = true;
      throw StateError('OUTBOX_CORRUPT');
    }
  }

  Future<void> _persist() async {
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final encoded = jsonEncode([for (final e in _entries.values) e.toJson()]);
    if (!await prefs.setString(_storageKey, encoded) ||
        prefs.getString(_storageKey) != encoded) {
      throw StateError('OUTBOX_PERSIST_FAILED');
    }
  }

  /// 变更+落盘原子语义:落盘失败回滚内存,不留幽灵状态
  /// (尤其 accepted 未落盘不得对外宣称已受理)。
  Future<T> _mutate<T>(T Function() apply) async {
    final snapshot = Map<String, OutboxEntry>.of(_entries);
    final result = apply();
    try {
      await _persist();
    } catch (_) {
      _entries
        ..clear()
        ..addAll(snapshot);
      rethrow;
    }
    return result;
  }

  void _requireUsable() {
    if (_corruptBlocked) throw StateError('OUTBOX_CORRUPT');
  }

  OutboxEntry _requireEntry(String key) {
    final e = _entries[key];
    if (e == null) throw StateError('OUTBOX_UNKNOWN_KEY:$key');
    return e;
  }

  static int _now(int? nowMs) => nowMs ?? DateTime.now().millisecondsSinceEpoch;

  /// 登记(发送前调用):新键落 pending;同键同 target+prompt
  /// 返回既有条目(幂等,不产生第二份);同键异载荷抛冲突。
  Future<OutboxEntry> enqueue({
    required String key,
    required String targetId,
    required String prompt,
    int? nowMs,
  }) =>
      _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        if (key.trim().isEmpty || key != key.trim() || key.length > 256 ||
            targetId.trim().isEmpty || targetId != targetId.trim() ||
            targetId.length > 512) {
          throw ArgumentError('OUTBOX_KEY_INVALID');
        }
        final promptHash = sha256.convert(utf8.encode(prompt)).toString();
        final existing = _entries[key];
        if (existing != null) {
          if (existing.targetId != targetId || existing.promptHash != promptHash) {
            throw StateError('OUTBOX_KEY_CONFLICT:$key');
          }
          return existing;
        }
        if (_entries.length >= maxEntries) throw StateError('OUTBOX_FULL');
        final now = _now(nowMs);
        return _mutate(() {
          final e = OutboxEntry(
            key: key,
            targetId: targetId,
            promptHash: promptHash,
            state: OutboxState.pending,
            dispatchStarted: false,
            createdMs: now,
            updatedMs: now,
          );
          _entries[key] = e;
          return e;
        });
      });

  /// 派发开始标记(调用发送前落盘):仅 pending 未开始者可
  /// 开始,返回 false 表示已受理/终态/派发中,不得发送。
  Future<bool> beginDispatch(String key, {int? nowMs}) => _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        final e = _requireEntry(key);
        if (e.state != OutboxState.pending || e.dispatchStarted) return false;
        return _mutate(() {
          _entries[key] =
              e.copyWith(dispatchStarted: true, updatedMs: _now(nowMs));
          return true;
        });
      });

  /// 平台已受理(onAccepted 落点):pending→accepted 先落盘
  /// 后返回;accepted 重复调用幂等;noReply 后受理不可逆转。
  Future<OutboxEntry> markAccepted(String key, {int? nowMs}) =>
      _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        final e = _requireEntry(key);
        if (e.state == OutboxState.accepted) return e;
        if (e.state == OutboxState.noReply) {
          throw StateError('OUTBOX_ACCEPTED_AFTER_NO_REPLY:$key');
        }
        // 未派发不得伪报已受理(与 markNoReply 前置同规)。
        if (!e.dispatchStarted) {
          throw StateError('OUTBOX_ACCEPTED_BEFORE_DISPATCH:$key');
        }
        return _mutate(() {
          final next = e.copyWith(
            state: OutboxState.accepted,
            dispatchStarted: true,
            updatedMs: _now(nowMs),
          );
          _entries[key] = next;
          return next;
        });
      });

  /// 受理后无回复/结局未知:accepted 或已派发 pending →
  /// noReply 终态;未派发 pending 不得伪报 no-reply。
  Future<OutboxEntry> markNoReply(String key, {int? nowMs}) =>
      _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        final e = _requireEntry(key);
        if (e.state == OutboxState.noReply) return e;
        if (e.state == OutboxState.pending && !e.dispatchStarted) {
          throw StateError('OUTBOX_NO_REPLY_BEFORE_DISPATCH:$key');
        }
        return _mutate(() {
          final next = e.copyWith(
            state: OutboxState.noReply,
            updatedMs: _now(nowMs),
          );
          _entries[key] = next;
          return next;
        });
      });

  /// 确知未受理的失败(发送前被拒):pending 回到可重试;
  /// accepted/noReply 后调用即违不可逆,抛错不回退。
  Future<OutboxEntry> markFailedBeforeAccepted(String key, {int? nowMs}) =>
      _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        final e = _requireEntry(key);
        if (e.state != OutboxState.pending) {
          throw StateError('OUTBOX_ACCEPTED_IRREVERSIBLE:$key');
        }
        if (!e.dispatchStarted) return e;
        return _mutate(() {
          final next =
              e.copyWith(dispatchStarted: false, updatedMs: _now(nowMs));
          _entries[key] = next;
          return next;
        });
      });

  /// 崩溃恢复:载入持久条目,accepted(受理后未见回复)与
  /// 已派发 pending(结局未知)一律转 noReply 不重发;未派发
  /// pending 保留可发送。重复恢复幂等;损坏整表抛错阻断。
  Future<List<OutboxEntry>> recover({int? nowMs}) => _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        final now = _now(nowMs);
        final changed = _entries.values.any((e) =>
            e.state == OutboxState.accepted ||
            (e.state == OutboxState.pending && e.dispatchStarted));
        if (changed) {
          await _mutate(() {
            for (final e in _entries.values.toList()) {
              if (e.state == OutboxState.accepted ||
                  (e.state == OutboxState.pending && e.dispatchStarted)) {
                _entries[e.key] =
                    e.copyWith(state: OutboxState.noReply, updatedMs: now);
              }
            }
            return null;
          });
        }
        return entries;
      });

  /// 仅载入不做恢复转换(呈现/核查用)。
  Future<List<OutboxEntry>> load() => _locked(() async {
        await _ensureLoaded();
        _requireUsable();
        return entries;
      });
}

class ResolvedTarget {
  // gateEpoch 缺省在构造时捕获当前 epoch:额度/健康快照与
  // epoch 绑定,epoch 变化后快照失效,派发拒发不沿用旧快照。
  ResolvedTarget(this.member, this.reservation, {this.channel, int? gateEpoch})
      : gateEpoch = gateEpoch ?? AccountChannelGate.epoch;
  final RegistryMember member;
  /// 账号渠道(缺省取 member.channel);dispatch 每目标据此复查门 epoch。
  final AccountChannel? channel;
  /// resolve 时捕获的门 epoch;dispatch 前翻转即拒发该目标。
  final int? gateEpoch;
  AccountChannel? get effectiveChannel => channel ?? member.channel;

  /// 账号成员的抗封预留;externalApi/dshBackend 无账号预留为 null。
  final AccountReservation? reservation;
  String get id => member.id;
  bool release() => reservation == null || AntiBanPolicy.releaseReservation(reservation!.token);
}

/// 确知未发送的类型化派发前拒绝(extends StateError 保稳定码
/// 文案映射):outbox 只认本类型与渠道三态类型,不认文案前缀。
class DispatchNotSentException extends StateError {
  DispatchNotSentException(super.message);
}

abstract final class Orchestrator {
  /// 轮次目标解析:账号成员按渠道经 AntiBanPolicy.pick 选号
  /// (渠道门关/同渠道冷却整轮停选、粘性 <85、五元排序),
  /// 每渠道至多一个自动目标;门关不改道未授权目标。
  /// 外部成员不静默丢弃:报告明示未接执行器而排除。
  static ({List<ResolvedTarget> targets, List<String> dropped}) resolveTargetsReport(
    List<RegistryMember> members,
    int nowMs, {
    Map<AccountChannel, String> stickyByChannel = const {},
    int? snapshotEpoch,
  }) {
    final dropped = [
      for (final m in members)
        if (m.kind != MemberKind.accountChannel && !m.selectable(nowMs))
          '${m.id}:${m.kind.name}:executor_not_wired',
    ];
    return (
      targets: resolveTargets(members, nowMs,
          stickyByChannel: stickyByChannel, snapshotEpoch: snapshotEpoch),
      dropped: dropped
    );
  }

  static List<ResolvedTarget> resolveTargets(
    List<RegistryMember> members,
    int nowMs, {
    Map<AccountChannel, String> stickyByChannel = const {},
    int? snapshotEpoch,
  }) {
    // 额度快照 epoch 已变:成员快照失效,不选号沿用旧额度,
    // 调用方须以新 epoch 重新快照后再 resolve。
    if (snapshotEpoch != null && snapshotEpoch != AccountChannelGate.epoch) {
      return const [];
    }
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
    final out = <ResolvedTarget>[];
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
        claim: false, // 编排预留不 claim,sender adopt 成功才 claim
      );
      if (picked == null) continue;
      out.add(ResolvedTarget(entry.value.firstWhere((m) => m.id == picked.$1.id), picked.$2, channel: entry.key, gateEpoch: AccountChannelGate.epoch));
    }
    // externalApi/dshBackend:执行器就绪即可选,无抗封预留;
    // 同 id 跨 kind/账号目标只派一份,不重复投递同一成员。
    final seenExternal = {for (final t in out) t.id};
    for (final m in members) {
      if ((m.kind == MemberKind.externalApi || m.kind == MemberKind.dshBackend) &&
          m.selectable(nowMs) &&
          seenExternal.add(m.id)) {
        out.add(ResolvedTarget(m, null));
      }
    }
    return out;
  }

  /// 生产派发路径:resolveTargets 已预留的目标在此派发,
  /// 预留透传渠道层复用(不二次 pickAndReserve 双重占号),
  /// 派发结束统一释放。parallel 并行,其余顺序;单目标失败
  /// 不静默改道其他账号(抗封停轮),结果逐目标如实回。
  static Future<List<({String id, String? text, Object? error, String partialText, bool needsApproval, String? approvalId, String? outcome, String? kind, bool cvmFallback})>> dispatchTargets(
    List<ResolvedTarget> targets,
    String prompt, {
    GroupMode mode = GroupMode.parallel,
    Outbox? outbox,
    String? outboxKeyPrefix,
  }) async {
    // outbox 幂等派发须 outbox+键前缀成对给出:只给其一
    // 是调用方错误,不得静默退回无幂等保证的普通派发。
    if ((outbox == null) != (outboxKeyPrefix == null) ||
        (outboxKeyPrefix != null && outboxKeyPrefix.trim().isEmpty)) {
      for (final t in targets) {
        t.release();
      }
      throw ArgumentError('OUTBOX_KEY_PREFIX_REQUIRED');
    }
    final failedChannels = <AccountChannel>{};
    Future<({String id, String? text, Object? error, String partialText, bool needsApproval, String? approvalId, String? outcome, String? kind, bool cvmFallback})> one(ResolvedTarget t) async {
      try {
        // 同渠道停轮:本轮同渠道已有目标失败(风控/未知等),
        // 后续兄账号目标不再发送,不轮换续打。
        final stopCh = t.member.kind == MemberKind.accountChannel ? t.effectiveChannel : null;
        if (stopCh != null && failedChannels.contains(stopCh)) {
          throw DispatchNotSentException('DISPATCH_STOP_ROUND:${stopCh.name}');
        }
        // 每目标 requireEpoch:resolve 后门翻转/关闭,该目标拒发
        // (顺序模式下前一目标发送期间翻转同样拦后一目标)。
        final ch = t.effectiveChannel;
        if (t.member.kind == MemberKind.accountChannel && ch != null) {
          // epoch 变化额度快照失效:gateEpoch 与当前 epoch 不符
          // 即拒发;额度快照本身过期(>24h/未来戳)同样拒发,
          // 不沿用 resolve 时的旧额度判定。
          AccountChannelGate.requireEpoch(ch, t.gateEpoch ?? -1,
              targetOrigin: ch == AccountChannel.custom ? t.member.account?.customSiteOrigin : null);
          final acct = t.member.account;
          if (acct != null &&
              acct.quotaUsedPercent != null &&
              acct.quotaStale(DateTime.now().millisecondsSinceEpoch)) {
            throw DispatchNotSentException('DISPATCH_QUOTA_SNAPSHOT_STALE:${ch.name}');
          }
          if (ch == AccountChannel.custom) {
            AccountChannelGate.requireCustomOrigin(t.member.account?.customSiteOrigin);
          }
          // 兄占位:同渠道额度抓取/未决发送相位/隔离在飞拒发,
          // 不与抓取或未知提交并发撞同渠道。
          if (AntiBanPolicy.isQuotaBusyChannel(ch) ||
              AntiBanPolicy.hasUnresolvedSendPhase(ch) ||
              AntiBanPolicy.isQuarantined(ch)) {
            throw DispatchNotSentException('DISPATCH_CHANNEL_PLACEHOLDER_BUSY:${ch.name}');
          }
        }
        final text = outbox != null
            ? await _sendViaOutbox(
                outbox: outbox,
                key: '$outboxKeyPrefix:${t.id}',
                target: t,
                prompt: prompt,
              )
            : await MemberExecutorRegistry.dispatch(
                t.id,
                t.member.kind,
                prompt,
                reservation: t.reservation,
                channel: t.member.kind == MemberKind.accountChannel ? ch : null,
              );
        // outcome 如实:outbox 态以落盘条目为准,accepted
        // 落盘失败时是 pending,不冒充 accepted 成功。
        return (id: t.id, text: text, error: null, partialText: '', needsApproval: false, approvalId: null, outcome: outbox != null ? (outbox.entryOf('$outboxKeyPrefix:${t.id}')?.state.name ?? 'pending') : 'submitted', kind: null, cvmFallback: false);
      } catch (e) {
        final failCh = t.member.kind == MemberKind.accountChannel ? t.effectiveChannel : null;
        if (failCh != null) failedChannels.add(failCh);
        // 部分文本随结果回 UI 展示,不随异常吞掉。
        var partial = '';
        var needsApproval = false;
        String? approvalId;
        try {
          final v = (e as dynamic).partialText;
          if (v is String) partial = v;
          needsApproval = (e as dynamic).needsApproval == true;
          final aid = (e as dynamic).approvalId;
          if (aid is String && aid.isNotEmpty) approvalId = aid;
        } catch (_) {}
        String? outcome; String? kind; var cvm = false;
        try { final v = (e as dynamic).outcome; if (v != null) outcome = '$v'.split('.').last; } catch (_) {}
        try { final v = (e as dynamic).kind; if (v != null) kind = '$v'.split('.').last; } catch (_) {}
        try { cvm = (e as dynamic).cvmFallback == true; } catch (_) {}
        return (id: t.id, text: null, error: e, partialText: partial, needsApproval: needsApproval, approvalId: approvalId, outcome: outcome, kind: kind, cvmFallback: cvm);
      } finally {
        t.release();
      }
    }

    // 目标去重:同 id 重复只派一份(跨 kind 同 id 亦然),防双发;
    // 被去重目标的预留必须 release(与保留目标同 token 时不误放)。
    final seen = <String>{};
    final kept = <ResolvedTarget>[];
    final droppedTargets = <ResolvedTarget>[];
    for (final t in targets) {
      (seen.add(t.id) ? kept : droppedTargets).add(t);
    }
    final keptTokens = {for (final t in kept) if (t.reservation != null) t.reservation!.token};
    for (final t in droppedTargets) {
      if (t.reservation == null || !keptTokens.contains(t.reservation!.token)) t.release();
    }
    targets = kept;
    if (isParallel(mode)) {
      // 渠道级锁:同渠道多目标串行派发,异渠道/external 并行。
      final chains = <AccountChannel, Future<void>>{};
      Future<({String id, String? text, Object? error, String partialText, bool needsApproval, String? approvalId, String? outcome, String? kind, bool cvmFallback})> chained(ResolvedTarget t) {
        final ch = t.member.kind == MemberKind.accountChannel ? t.effectiveChannel : null;
        if (ch == null) return one(t);
        final prev = chains[ch] ?? Future<void>.value();
        final run = prev.then((_) => one(t));
        chains[ch] = run.then((_) {}, onError: (_) {});
        return run;
      }
      return Future.wait([for (final t in targets) chained(t)]);
    }
    final out = <({String id, String? text, Object? error, String partialText, bool needsApproval, String? approvalId, String? outcome, String? kind, bool cvmFallback})>[];
    for (final t in targets) {
      out.add(await one(t));
    }
    return out;
  }

  /// 确知未发送的派发前拒绝:可回 pending 重试;其余错误
  /// 结局未知,一律按 no-reply 终态处理不重发(fail-closed)。
  static bool _knownNotSent(Object e) {
    // 只认类型化三态/派发前拒绝:dynamic outcome 与文案前缀
    // 均可被已发送执行器冒充,回 pending 重发即双发,一律不认。
    // 执行器/注册表 StateError 码同理不认(结局未知转 noReply),
    // 待其改抛 DispatchNotSentException 后才可重试。
    return switch (e) {
      DispatchNotSentException() => true,
      AccountGateClosedException() => true,
      HarkSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      CueSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      XiaodouSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      MuseSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      DomSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      DotSendException(:final outcome) =>
        outcome == TurnOutcome.notSubmitted,
      _ => false,
    };
  }

  static Future<void> _bestEffort(Future<void> Function() f) async {
    try {
      await f();
    } catch (_) {
      // 终态落盘失败时内存仍为 pending+已派发,canSend=false,
      // 恢复转 noReply;不掩盖原始发送结果/错误。
    }
  }

  /// outbox 幂等单目标发送:登记→派发标记→带 onAccepted
  /// 发送。已受理/终态/派发中的同键抛 [OutboxNotResentException]
  /// 绝不重发;受理后失败转 noReply;未知结局转 noReply;
  /// 确知未发送的拒绝回 pending 可重试。不释放预留(归调用方)。
  static Future<String> _sendViaOutbox({
    required Outbox outbox,
    required String key,
    required ResolvedTarget target,
    required String prompt,
  }) async {
    // 账号目标门 epoch 先查:门已翻转在登记前拒发,不烧幂等键。
    final ch = target.effectiveChannel;
    if (target.member.kind == MemberKind.accountChannel && ch != null) {
      AccountChannelGate.requireEpoch(ch, target.gateEpoch ?? -1,
          targetOrigin: ch == AccountChannel.custom ? target.member.account?.customSiteOrigin : null);
    }
    final entry = await outbox.enqueue(key: key, targetId: target.id, prompt: prompt);
    if (entry.state != OutboxState.pending || entry.dispatchStarted) {
      throw OutboxNotResentException(key, entry.state);
    }
    if (!await outbox.beginDispatch(key)) {
      throw OutboxNotResentException(
          key, outbox.entryOf(key)?.state ?? OutboxState.noReply);
    }
    // 登记/标记 await 期间门翻转:派发(出站)前 epoch 复查,
    // 确知未发送回 pending 可重试,不烧幂等键、不出站。
    if (target.member.kind == MemberKind.accountChannel && ch != null) {
      try {
        AccountChannelGate.requireEpoch(ch, target.gateEpoch ?? -1,
          targetOrigin: ch == AccountChannel.custom ? target.member.account?.customSiteOrigin : null);
      } catch (_) {
        await _bestEffort(() async {
          await outbox.markFailedBeforeAccepted(key);
        });
        rethrow;
      }
    }
    // onAccepted 恰一次守卫:渠道重复触发不重复落盘;
    // 首次落盘失败上抛,渠道须中止(见 OnAccepted 契约)。
    var acceptedFired = false;
    try {
      final text = await MemberExecutorRegistry.dispatch(
        target.id,
        target.member.kind,
        prompt,
        reservation: target.reservation,
        channel: target.member.kind == MemberKind.accountChannel ? ch : null,
        onAccepted: () async {
          if (acceptedFired) return;
          acceptedFired = true;
          await outbox.markAccepted(key);
        },
      );
      // 回复已回但渠道未报受理:回复本身证明受理,补记
      // accepted 墓碑防同键重发;补记失败不吞回复(见上)。
      if (outbox.entryOf(key)?.state == OutboxState.pending) {
        await _bestEffort(() async {
          await outbox.markAccepted(key);
        });
      }
      return text;
    } catch (e) {
      final state = outbox.entryOf(key)?.state;
      if (state == OutboxState.accepted ||
          (state == OutboxState.pending && !_knownNotSent(e))) {
        await _bestEffort(() async {
          await outbox.markNoReply(key);
        });
      } else if (state == OutboxState.pending) {
        await _bestEffort(() async {
          await outbox.markFailedBeforeAccepted(key);
        });
      }
      rethrow;
    }
  }

  /// 单目标幂等派发(期2 首渠道直聊路径):同 idempotencyKey
  /// 只发送一次,重复调用回既有三态不重发;结果 state 如实
  /// 呈现 pending(可重试)/accepted/noReply。预留在此释放。
  static Future<({String id, String? text, Object? error, OutboxState? state})>
      dispatchOnce({
    required Outbox outbox,
    required String idempotencyKey,
    required ResolvedTarget target,
    required String prompt,
  }) async {
    try {
      final text = await _sendViaOutbox(
        outbox: outbox,
        key: idempotencyKey,
        target: target,
        prompt: prompt,
      );
      return (
        id: target.id,
        text: text,
        error: null,
        state: outbox.entryOf(idempotencyKey)?.state,
      );
    } catch (e) {
      return (
        id: target.id,
        text: null,
        error: e,
        state: outbox.entryOf(idempotencyKey)?.state,
      );
    } finally {
      target.release();
    }
  }

  /// 分渠道回退步转发:带门+健康全查,无无门判定面。
  static ChannelFlowStep? fallbackStep(
    AccountChannel channel,
    TurnOutcome outcome, {
    required AccountRecord account,
    required int nowMs,
    String reason = '',
  }) => ChannelFlow.fallbackStep(channel, outcome, account: account, nowMs: nowMs, reason: reason);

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
