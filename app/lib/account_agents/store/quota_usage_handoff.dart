// 上游三选一裁决(2026-12-31)后从 muse-switcher 借方法、新写的三件
// 纯 Dart 逻辑(无 Flutter/IO 依赖,不联网、不落盘、调用方持久化):
//
// 1. UsageLedger:官方额度百分比增量账本。muse-switcher 的
//    UsageTracker 只记 plan 正增量、按天重置 lastSeen 丢跨午夜增量、
//    不记 extra;此处修正:plan/extra 分开记、重置(百分比回落)
//    显式记 reset 事件且不把回落当负用量、跨天增量归入观测日、
//    未知观测(null)不臆造、百分比越界抛错不静默修正。
// 2. HandoffPack:跨号 Continue 上下文包。沿用其上限(最近 8 条、
//    每条 900 字、总 3600 字),但明确 manualOnly:本类型没有
//    autoSubmit 字段、没有发送方法——muse-switcher 自动接力链
//    (共享目录 pending/*.md 无签名 autoSubmit)是注入通道,不借。
//    包头带来源账号与生成时刻,目标号用户手动确认后才发送。
// 3. SafetyHygiene:同出口/同代理等价写法/时区-出口国不一致/
//    同出口预热超限的纯提醒判定。muse-switcher 的 proxy key 只
//    小写化,等价写法可绕过预热上限;此处先规范化(去凭据、
//    默认端口、host 小写、socks5h=socks5)再分组。只产出警告,
//    不拦截、不联网查 IP(出口 IP 由调用方已测得后传入)。

/// 一次额度观测:已用百分比(0..100),未知传 null 不臆造。
class QuotaObservation {
  const QuotaObservation({
    required this.accountId,
    required this.atMs,
    this.planUsedPercent,
    this.extraUsedPercent,
  });
  final String accountId;
  final int atMs;
  final double? planUsedPercent;
  final double? extraUsedPercent;
}

/// 账本事件种类。
enum UsageEventKind { delta, reset, firstSeen }

class UsageEvent {
  const UsageEvent({
    required this.accountId,
    required this.atMs,
    required this.kind,
    required this.planDeltaPercent,
    required this.extraDeltaPercent,
  });
  final String accountId;
  final int atMs;
  final UsageEventKind kind;

  /// 本次观测相对上次的正增量;reset/firstSeen 时为 0。
  final double planDeltaPercent;
  final double extraDeltaPercent;
}

/// 按账号记官方额度百分比增量。纯内存,调用方负责持久化事件。
class UsageLedger {
  final _lastPlan = <String, double>{};
  final _lastExtra = <String, double>{};
  final _events = <UsageEvent>[];

  List<UsageEvent> get events => List.unmodifiable(_events);

  static void _check(double? v, String name) {
    if (v != null && (v.isNaN || v < 0 || v > 100)) {
      throw ArgumentError.value(v, name, 'percent out of range 0..100');
    }
  }

  /// 记录一次观测,返回产生的事件;plan 与 extra 都未知时返回 null
  /// 且不改状态。任一维度回落即视为该维度重置:该维度增量记 0,
  /// 事件 kind=reset(另一维度增量照记,不掩盖)。
  UsageEvent? record(QuotaObservation o) {
    _check(o.planUsedPercent, 'planUsedPercent');
    _check(o.extraUsedPercent, 'extraUsedPercent');
    if (o.planUsedPercent == null && o.extraUsedPercent == null) {
      return null;
    }
    var kind = UsageEventKind.delta;
    var planDelta = 0.0;
    var extraDelta = 0.0;
    final seenBefore =
        _lastPlan.containsKey(o.accountId) || _lastExtra.containsKey(o.accountId);
    if (!seenBefore) kind = UsageEventKind.firstSeen;
    if (o.planUsedPercent != null) {
      final last = _lastPlan[o.accountId];
      if (last != null) {
        if (o.planUsedPercent! < last) {
          kind = UsageEventKind.reset;
        } else {
          planDelta = o.planUsedPercent! - last;
        }
      }
      _lastPlan[o.accountId] = o.planUsedPercent!;
    }
    if (o.extraUsedPercent != null) {
      final last = _lastExtra[o.accountId];
      if (last != null) {
        if (o.extraUsedPercent! < last) {
          kind = UsageEventKind.reset;
        } else {
          extraDelta = o.extraUsedPercent! - last;
        }
      }
      _lastExtra[o.accountId] = o.extraUsedPercent!;
    }
    final e = UsageEvent(
      accountId: o.accountId,
      atMs: o.atMs,
      kind: kind,
      planDeltaPercent: planDelta,
      extraDeltaPercent: extraDelta,
    );
    _events.add(e);
    return e;
  }

  /// 某账号在 [fromMs, toMs) 内的 plan/extra 增量合计。
  ({double plan, double extra}) sumBetween(
      String accountId, int fromMs, int toMs) {
    var plan = 0.0;
    var extra = 0.0;
    for (final e in _events) {
      if (e.accountId != accountId || e.atMs < fromMs || e.atMs >= toMs) {
        continue;
      }
      plan += e.planDeltaPercent;
      extra += e.extraDeltaPercent;
    }
    return (plan: plan, extra: extra);
  }
}

/// 一条待接力消息(调用方已从来源账号刮取/读出)。
class HandoffMessage {
  const HandoffMessage({required this.role, required this.text});
  final String role; // 'user' | 'assistant'(其余 role 在 build 时丢弃)
  final String text;
}

/// 跨号 Continue 上下文包:只生成文本,不发送。
/// 没有 autoSubmit 概念——目标账号必须由用户手动确认发送。
/// 构造私有,只能经 [HandoffPack.build] 生成,保证上限/围栏/
/// 中和不变量不被绕过(现有测试本就只用 build)。
class HandoffPack {
  const HandoffPack._({
    required this.sourceAccountId,
    required this.targetAccountId,
    required this.createdAtMs,
    required this.text,
    required this.messageCount,
    required this.truncated,
  });

  static const maxMessages = 8;
  static const maxPerMessageChars = 900;
  static const maxTotalChars = 3600;

  final String sourceAccountId;
  final String targetAccountId;
  final int createdAtMs;
  final String text;
  final int messageCount;

  /// 任一上限触发截断/丢弃时为 true,不静默丢弃。
  final bool truncated;

  /// 恒为 true:接力包只能填入 composer 由用户手动发送。
  bool get manualOnly => true;

  static const _allowedRoles = {'user', 'assistant'};
  static const _footer = '[摘录已截断]';

  static void _checkAccountId(String id, String name) {
    if (id.isEmpty ||
        id.length > 128 ||
        id.contains(RegExp(r'[\s\x00-\x1f\x7f]'))) {
      throw ArgumentError.value(id, name, 'invalid account id');
    }
  }

  /// 中和摘录内的触发标记:围栏突破、[FINAL]、@mention 都失效,
  /// 未配对代理字符替换为 U+FFFD。插入零宽空格断开标记,
  /// 原文仍可读。
  static String _neutralize(String text) {
    final buf = StringBuffer();
    final units = text.codeUnits;
    for (var i = 0; i < units.length; i++) {
      final u = units[i];
      if (u >= 0xD800 && u <= 0xDBFF) {
        if (i + 1 < units.length &&
            units[i + 1] >= 0xDC00 &&
            units[i + 1] <= 0xDFFF) {
          buf.writeCharCode(u);
          buf.writeCharCode(units[++i]);
        } else {
          buf.write('\uFFFD');
        }
      } else if (u >= 0xDC00 && u <= 0xDFFF) {
        buf.write('\uFFFD');
      } else {
        buf.writeCharCode(u);
      }
    }
    return buf
        .toString()
        .replaceAll('```', '``\u200B`')
        .replaceAll('~~~', '~~\u200B~')
        .replaceAll('[FINAL]', '[FINAL\u200B]')
        .replaceAllMapped(RegExp(r'@(?=[A-Za-z0-9_])'), (_) => '@\u200B');
  }

  /// 按 UTF-16 长度截断但不切开代理对。
  static String _truncateSurrogateSafe(String text, int maxChars) {
    if (text.length <= maxChars) return text;
    var cut = maxChars;
    final last = text.codeUnitAt(cut - 1);
    if (last >= 0xD800 && last <= 0xDBFF) cut--;
    return text.substring(0, cut);
  }

  /// 打包最近消息:先过滤空消息与非白名单 role(system/tool 等
  /// 一律丢弃并标记 truncated,不冒充 user/assistant 透传),
  /// 取最近 [maxMessages] 条,再从最新往旧装箱(保证保留的是
  /// 连续后缀,最新一条优先),渲染时恢复时间顺序。
  /// 包头、围栏、截断脚注都计入 [maxTotalChars];每条摘录
  /// 独立围栏包裹且内部触发标记已中和。
  static HandoffPack build({
    required String sourceAccountId,
    required String targetAccountId,
    required int createdAtMs,
    required List<HandoffMessage> messages,
  }) {
    _checkAccountId(sourceAccountId, 'sourceAccountId');
    _checkAccountId(targetAccountId, 'targetAccountId');
    if (sourceAccountId == targetAccountId) {
      throw ArgumentError('handoff source and target must differ');
    }
    var truncated = false;
    final usable = <({String role, String text})>[];
    for (final m in messages) {
      final t = m.text.trim();
      if (t.isEmpty) continue;
      final role = m.role.trim().toLowerCase();
      if (!_allowedRoles.contains(role)) {
        truncated = true;
        continue;
      }
      usable.add((role: role, text: t));
    }
    if (usable.length > maxMessages) truncated = true;
    final recent = usable.length > maxMessages
        ? usable.sublist(usable.length - maxMessages)
        : usable;

    final header =
        '[跨号接力上下文 · 来源账号 $sourceAccountId · '
        '目标账号 $targetAccountId · '
        '以下为此前对话摘录,请在此基础上继续,不要复述摘录本身]';
    // 预留脚注空间:截断与否在装箱后才完全确定,先占位保证总长不超。
    var budget = maxTotalChars - header.length - 1 - (_footer.length + 1);

    String render(({String role, String text}) m) {
      var t = _neutralize(m.text);
      if (t.length > maxPerMessageChars) {
        t = _truncateSurrogateSafe(t, maxPerMessageChars);
        truncated = true;
      }
      return '${m.role}:\n```text\n$t\n```';
    }

    // 最新优先装箱:从最新往旧,装不下即停(保留连续后缀)。
    final blocks = <String>[];
    for (final m in recent.reversed) {
      final block = render(m);
      final cost = block.length + 1; // 块间换行
      if (cost > budget) {
        truncated = true;
        break;
      }
      budget -= cost;
      blocks.add(block);
    }
    final ordered = blocks.reversed.toList();
    final buf = StringBuffer()..writeln(header);
    for (final block in ordered) {
      buf.writeln(block);
    }
    if (truncated) buf.writeln(_footer);
    return HandoffPack._(
      sourceAccountId: sourceAccountId,
      targetAccountId: targetAccountId,
      createdAtMs: createdAtMs,
      text: buf.toString().trimRight(),
      messageCount: ordered.length,
      truncated: truncated,
    );
  }
}

/// 卫生警告种类(纯提醒,不拦截)。
enum HygieneWarningKind {
  sameEgressIp,
  sameProxy,
  unproxiedWarmPool,
  timezoneEgressMismatch,
  warmCapExceeded,
}

class HygieneWarning {
  const HygieneWarning(this.kind, this.accountIds, this.detail);
  final HygieneWarningKind kind;
  final List<String> accountIds;

  /// 出口 IP / 规范化代理键(无凭据)/ 时区等说明。
  final String detail;
}

/// 一个账号的卫生判定输入:出口 IP 与出口国由调用方已测得后传入,
/// 本模块不联网。proxyUrl 可含凭据,规范化时剥离且永不回显。
class HygieneAccount {
  const HygieneAccount({
    required this.accountId,
    this.proxyUrl,
    this.egressIp,
    this.egressCountry,
    this.timezone,
    this.warm = false,
  });
  final String accountId;
  final String? proxyUrl;
  final String? egressIp;
  final String? egressCountry;
  final String? timezone;
  final bool warm;
}

abstract final class SafetyHygiene {
  /// 同一出口最多预热账号数(muse-switcher 默认 2)。
  static const maxWarmPerEgress = 2;

  /// 规范化代理键:剥凭据、host 小写、补默认端口、socks5h→socks5、
  /// shorthand host:port:user:pass 归一为 socks5。无法解析返回 null
  /// (调用方应按 fail-closed 处理,此处不猜)。
  static String? normalizeProxyKey(String? raw) {
    if (raw == null) return null;
    var s = raw.trim();
    if (s.isEmpty) return null;
    // shorthand host:port:user:pass(无 scheme)
    if (!s.contains('://')) {
      final parts = s.split(':');
      if (parts.length == 4 && int.tryParse(parts[1]) != null) {
        return 'socks5://${parts[0].toLowerCase()}:${parts[1]}';
      }
      if (parts.length == 2 && int.tryParse(parts[1]) != null) {
        return 'socks5://${parts[0].toLowerCase()}:${parts[1]}';
      }
      return null;
    }
    final uri = Uri.tryParse(s);
    if (uri == null || uri.host.isEmpty) return null;
    var scheme = uri.scheme.toLowerCase();
    if (scheme == 'socks5h') scheme = 'socks5';
    if (!{'http', 'https', 'socks5'}.contains(scheme)) return null;
    final port = uri.hasPort
        ? uri.port
        : (scheme == 'https' ? 443 : scheme == 'socks5' ? 1080 : 80);
    return '$scheme://${uri.host.toLowerCase()}:$port';
  }

  /// 时区 → 期望出口国(仅覆盖常见映射,未知时区不判定不臆造)。
  static const _tzCountry = <String, String>{
    'Asia/Shanghai': 'CN',
    'Asia/Hong_Kong': 'HK',
    'Asia/Taipei': 'TW',
    'Asia/Tokyo': 'JP',
    'Asia/Singapore': 'SG',
    'America/New_York': 'US',
    'America/Los_Angeles': 'US',
    'America/Chicago': 'US',
    'Europe/London': 'GB',
    'Europe/Berlin': 'DE',
    'Europe/Paris': 'FR',
    'Australia/Sydney': 'AU',
  };

  static List<HygieneWarning> audit(List<HygieneAccount> accounts) {
    final warnings = <HygieneWarning>[];
    void groupBy(
      String? Function(HygieneAccount) keyOf,
      HygieneWarningKind kind,
    ) {
      final groups = <String, List<String>>{};
      for (final a in accounts) {
        final k = keyOf(a);
        if (k == null || k.isEmpty) continue;
        groups.putIfAbsent(k, () => []).add(a.accountId);
      }
      for (final e in groups.entries) {
        if (e.value.length > 1) {
          warnings.add(HygieneWarning(kind, e.value, e.key));
        }
      }
    }

    groupBy((a) => a.egressIp, HygieneWarningKind.sameEgressIp);
    groupBy((a) => normalizeProxyKey(a.proxyUrl),
        HygieneWarningKind.sameProxy);

    final warmUnproxied = accounts
        .where((a) => a.warm && normalizeProxyKey(a.proxyUrl) == null)
        .map((a) => a.accountId)
        .toList();
    if (warmUnproxied.length > 1) {
      warnings.add(HygieneWarning(HygieneWarningKind.unproxiedWarmPool,
          warmUnproxied, 'direct'));
    }

    // 同出口预热超限:按 egressIp(优先)或规范化代理键分组数 warm。
    final warmGroups = <String, List<String>>{};
    for (final a in accounts.where((a) => a.warm)) {
      final k = a.egressIp ?? normalizeProxyKey(a.proxyUrl) ?? 'direct';
      warmGroups.putIfAbsent(k, () => []).add(a.accountId);
    }
    for (final e in warmGroups.entries) {
      if (e.value.length > maxWarmPerEgress) {
        warnings.add(
            HygieneWarning(HygieneWarningKind.warmCapExceeded, e.value, e.key));
      }
    }

    for (final a in accounts) {
      final expected = a.timezone == null ? null : _tzCountry[a.timezone];
      if (expected != null &&
          a.egressCountry != null &&
          a.egressCountry!.toUpperCase() != expected) {
        warnings.add(HygieneWarning(
          HygieneWarningKind.timezoneEgressMismatch,
          [a.accountId],
          '${a.timezone} vs egress ${a.egressCountry}',
        ));
      }
    }
    return warnings;
  }
}
