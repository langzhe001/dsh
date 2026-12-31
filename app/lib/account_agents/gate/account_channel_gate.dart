// 账号通道独立网络门(规格 §11.5.2):默认阻断,总开关+逐渠道 opt-in,
// 全部默认关。关=零请求且不读缓存供数(2.6.0 缓存形态的反面)。
// epoch(代际)在任一开关翻转时递增并持久化,缓存条目带 epoch,
// 翻转/重启后旧缓存一律失效。持久化失败 fail-closed 回滚(见 _save)。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart' show kDebugMode, visibleForTesting;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// 账号通道种类。gemini 仅手动浏览(D-4 默认),不自动化。
enum AccountChannel { muse, hark, cue, xiaodou, dot, custom, gemini, instinct, grok }

class AccountGateClosedException extends StateError {
  AccountGateClosedException(this.channel)
      : super('账号通道未开启${channel == null ? '' : '(${channel!.name})'},请到设置打开对应开关');
  final AccountChannel? channel;
}

class AccountChannelSwitches {
  static const maxEpoch = 9007199254740990;
  const AccountChannelSwitches({
    this.master = false,
    this.channels = const {},
    this.customOrigins = const {},
    this.loaded = false,
    this.epoch = 0,
  });
  final bool master;
  final Set<AccountChannel> channels;

  /// custom 逐 origin opt-in:渠道开不等于任意站点开。
  final Set<String> customOrigins;
  final bool loaded;
  final int epoch;

  bool allows(AccountChannel channel) => loaded && master && channels.contains(channel);

  AccountChannelSwitches copyWith({
    bool? master,
    Set<AccountChannel>? channels,
    Set<String>? customOrigins,
    bool? loaded,
    int? epoch,
  }) {
    final nextMaster = master ?? this.master;
    final nextChannels = channels ?? this.channels;
    final nextOrigins = customOrigins ?? this.customOrigins;
    final flipped =
        nextMaster != this.master ||
        nextChannels.length != this.channels.length ||
        !nextChannels.containsAll(this.channels) ||
        nextOrigins.length != this.customOrigins.length ||
        !nextOrigins.containsAll(this.customOrigins);
    // epoch 耗尽(上限)时翻转无法再递增代际:只许更关(关渠道/
    // 撤销 origin),开/重开一律强制全关,防同 epoch 旧缓存复活。
    final moreClosed =
        (!nextMaster || this.master) &&
        nextChannels.every(this.channels.contains) &&
        nextOrigins.every(this.customOrigins.contains);
    if (flipped && this.epoch >= maxEpoch && !moreClosed) {
      return AccountChannelSwitches(
        loaded: loaded ?? this.loaded,
        epoch: this.epoch,
      );
    }
    return AccountChannelSwitches(
      master: nextMaster,
      channels: nextChannels,
      customOrigins: nextOrigins,
      loaded: loaded ?? this.loaded,
      // 代际单调:显式传小 epoch 也不得回退,防旧缓存复活。
      epoch: flipped
          ? (epoch == null || epoch <= this.epoch
                ? (this.epoch >= maxEpoch ? this.epoch : this.epoch + 1)
                : (epoch > maxEpoch ? maxEpoch : epoch))
          : (epoch == null || epoch < this.epoch
                ? this.epoch
                : (epoch > maxEpoch ? maxEpoch : epoch)),
    );
  }
}

/// 账号/profile id 单源校验:拒点段(.. / .)、斜杠/反斜杠、NUL 与
/// 路径穿越形态;id 会进媒体目录路径与原生 profile 名,全入口共用。
bool isValidAccountId(String? id) =>
    id != null &&
    id.length <= 128 &&
    !id.contains('..') &&
    !id.endsWith('.') &&
    RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$').hasMatch(id);

/// custom origin 规范化校验(单源):https 精确 origin,拒私网/回环/
/// 本地名/数字 IP 伪装(foo.localhost、127.1、0177.0.0.1、localhost.)。
bool isValidCustomOrigin(String? origin) {
  if (origin == null) return false;
  final uri = Uri.tryParse(origin);
  if (uri == null) return false;
  final host = uri.host.toLowerCase();
  if (uri.scheme != 'https' ||
      uri.userInfo.isNotEmpty ||
      (uri.path.isNotEmpty && uri.path != '/') ||
      uri.query.isNotEmpty ||
      uri.fragment.isNotEmpty ||
      origin != 'https://$host${uri.hasPort ? ':${uri.port}' : ''}' ||
      (uri.hasPort && (uri.port == 443 || uri.port < 1 || uri.port > 65535))) {
    return false;
  }
  if (host.endsWith('.') || !host.contains('.') || host.length > 253) return false;
  if (host == 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.lan') ||
      host.endsWith('.home') ||
      host.endsWith('.corp') ||
      host.endsWith('.invalid') ||
      host.endsWith('.test') ||
      host.endsWith('.home.arpa') ||
      host.endsWith('.arpa') ||
      host.endsWith('.localdomain') ||
      host.endsWith('.example') ||
      host.endsWith('.onion') ||
      host.endsWith('.alt') ||
      host.contains('xn--')) {
    return false;
  }
  final labels = host.split('.');
  if (labels.any((l) => !RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?$').hasMatch(l) || l.length > 63)) return false;
  if (!RegExp(r'^[a-z]{2,}$').hasMatch(labels.last)) return false;
  // 全数字/八进制/十六进制标签=IP 伪装形态,一律拒绝(含 127.1 短式)。
  bool numericLabel(String l) => RegExp(r'^(0x[0-9a-f]+|\d+)$').hasMatch(l);
  if (labels.every(numericLabel)) return false;
  // 通配 DNS 私网伪装:127.0.0.1.nip.io/127-0-0-1.sslip.io/
  // 10.0.0.1.example.com/lvh.me 等解析回私网/回环,一律拒绝。
  const wildcardPrivateSuffixes = [
    '.nip.io', '.sslip.io', '.xip.io', '.traefik.me', '.local.gd',
  ];
  if (wildcardPrivateSuffixes.any(host.endsWith) ||
      host == 'lvh.me' || host.endsWith('.lvh.me') ||
      host == 'localtest.me' || host.endsWith('.localtest.me')) {
    return false;
  }
  // 任意位置四连数字/十六进制标签=嵌入 IPv4;虚线四段标签同理;
  // 单个 0x 标签=十六进制 IP 伪装。
  for (var i = 0; i < labels.length; i++) {
    if (labels[i].startsWith('0x')) return false;
    if (RegExp(r'^\d+-\d+-\d+-\d+$').hasMatch(labels[i])) return false;
    if (i + 3 < labels.length && labels.sublist(i, i + 4).every(numericLabel)) return false;
  }
  if (host.contains(':')) return false;
  return true;
}

class AccountChannelGateController extends Notifier<AccountChannelSwitches> {
  Future<void>? _loaded;
  Future<void> get ready => _loaded ?? Future<void>.value();
  // 原子单键:master/channels/epoch 同一 JSON 一次 setString 落盘,
  // 不存在多键半写(关了 master 没写 epoch 之类)。旧多键只作迁移读。
  static const _stateKey = 'account_agents.gate.v2';
  static const _masterKey = 'account_agents_master';
  static const _epochKey = 'account_agents_epoch';
  static String _key(AccountChannel c) => 'account_agents_${c.name}';
  static List<String> get _legacyKeys =>
      [_masterKey, _epochKey, for (final c in AccountChannel.values) _key(c)];
  // 关闭墓碑 epoch 递增封顶上限:超界写盘会被 _decode 判损坏
  // 循环清盘;封顶后重开由 copyWith 上限守卫强制全关。
  static int _closedEpoch(int a, [int b = 0, int c = 0]) {
    final m = [a, b, c].reduce((x, y) => x > y ? x : y);
    return m >= AccountChannelSwitches.maxEpoch
        ? AccountChannelSwitches.maxEpoch
        : m + 1;
  }
  // 串行锁:并发 setMaster/setChannel 排队,防读-改-写互相覆盖。
  // 跨控制器实例单例锁:多实例读-改-写也串行。
  static Future<void> _lock = Future<void>.value();
  Future<T> _serialized<T>(Future<T> Function() op) {
    final run = _lock.then((_) => op());
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  @override
  AccountChannelSwitches build() {
    AccountChannelGate._resetToUnloaded();
    _loaded = _load();
    return const AccountChannelSwitches();
  }

  static String _encode(AccountChannelSwitches s, {bool confirmed = true}) => jsonEncode({
    'confirmed': confirmed,
    'master': s.master,
    'channels': [for (final c in s.channels) c.name],
    'customOrigins': s.customOrigins.toList()..sort(),
    'epoch': s.epoch,
  });

  static AccountChannelSwitches? _decode(String? raw) {
    if (raw == null || raw.isEmpty) return null;
    final j = jsonDecode(raw);
    if (j is! Map ||
        j['master'] is! bool ||
        j['channels'] is! List ||
        j['epoch'] is! int ||
        (j['epoch'] as int) < 0 ||
        (j['epoch'] as int) > AccountChannelSwitches.maxEpoch) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    final names = j['channels'] as List;
    final origins = j['customOrigins'] ?? const [];
    if (origins is! List || origins.any((o) => o is! String || !isValidCustomOrigin(o))) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    if (names.any((n) => n is! String || !AccountChannel.values.any((c) => c.name == n))) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    // 未确认写(两阶段提交中断):按全关供数,防回滚失败后重启复活开态。
    if (j.containsKey('confirmed') && j['confirmed'] is! bool) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    if (j['confirmed'] == false) {
      return AccountChannelSwitches(loaded: true, epoch: j['epoch'] as int);
    }
    return AccountChannelSwitches(
      master: j['master'] as bool,
      channels: {for (final n in names) AccountChannel.values.byName(n as String)},
      customOrigins: {for (final o in origins) o as String},
      loaded: true,
      epoch: j['epoch'] as int,
    );
  }

  Future<void> _load() => _serialized(_loadLocked);

  Future<void> _loadLocked() async {
    final legacyKeys = [_masterKey, _epochKey, for (final c in AccountChannel.values) _key(c)];
    try {
      final prefs = await SharedPreferences.getInstance();
      AccountChannelSwitches? loaded;
      var corrupt = false;
      var legacyNoConfirmed = false;
      try {
        final rawState = prefs.getString(_stateKey);
        loaded = _decode(rawState);
        // 旧 v2 无 confirmed 字段:原生严格门只认 confirmed==true,
        // Dart 认开态而原生全拦=死路;加载时回写 confirmed 迁移。
        if (loaded != null && rawState != null) {
          final j = jsonDecode(rawState);
          legacyNoConfirmed = j is Map && !j.containsKey('confirmed');
        }
      } catch (_) {
        corrupt = true;
      }
      if (corrupt) {
        // 损坏 v2:先清旧键再写全关态,绝不让旧开态在清除前被供出/复活。
        final legacyEpoch = prefs.getInt(_epochKey) ?? 0;
        for (final k in legacyKeys) {
          await prefs.remove(k);
        }
        final closed = AccountChannelSwitches(loaded: true, epoch: _closedEpoch(legacyEpoch, state.epoch, AccountChannelGate._memory?.epoch ?? 0));
        if (!await prefs.setString(_stateKey, _encode(closed)) ||
            prefs.getString(_stateKey) != _encode(closed) ||
            legacyKeys.any(prefs.containsKey)) {
          throw StateError('GATE_CORRUPT_PURGE_FAILED');
        }
        AccountChannelGate._remember(closed, authoritative: true);
        if (ref.mounted) state = closed;
        return;
      }
      if (loaded == null) {
        final legacyEpochRaw = prefs.getInt(_epochKey);
        if (legacyEpochRaw != null && (legacyEpochRaw < 0 || legacyEpochRaw > AccountChannelSwitches.maxEpoch)) {
          // 旧 epoch 畸形(负/超界):整态按损坏全关,不迁移开态。
          throw StateError('GATE_LEGACY_EPOCH_CORRUPT');
        }
        final legacy = AccountChannelSwitches(
          master: prefs.getBool(_masterKey) ?? false,
          channels: {
            for (final c in AccountChannel.values)
              if (prefs.getBool(_key(c)) ?? false) c,
          },
          loaded: true,
          epoch: prefs.getInt(_epochKey) ?? 0,
        );
        if (!await prefs.setString(_stateKey, _encode(legacy)) ||
            prefs.getString(_stateKey) != _encode(legacy)) {
          throw StateError('GATE_PERSIST_FAILED');
        }
        loaded = legacy;
      }
      if (legacyNoConfirmed) {
        final migrated = _encode(loaded);
        if (!await prefs.setString(_stateKey, migrated) || prefs.getString(_stateKey) != migrated) {
          throw StateError('GATE_CONFIRMED_MIGRATE_FAILED');
        }
      }
      for (final k in legacyKeys) {
        if (!await prefs.remove(k)) throw StateError('GATE_LEGACY_KEY_REMOVE_FAILED');
      }
      if (legacyKeys.any(prefs.containsKey)) {
        throw StateError('GATE_LEGACY_KEY_RESIDUAL');
      }
      // 双控制器:本实例态与全局记忆交集,过期开态不得覆盖已关。
      // 未加载记忆不算权威关闭,不交集不落盘。
      final memRaw = AccountChannelGate._mergeMemory ?? AccountChannelGate._memory;
      AccountChannelGate._mergeMemory = null;
      final mem = (memRaw?.loaded ?? false) ? memRaw : null;
      final merged = mem == null
          ? loaded
          : AccountChannelSwitches(
              master: loaded.master && mem.master,
              channels: loaded.channels.intersection(mem.channels),
              customOrigins: loaded.customOrigins.intersection(mem.customOrigins),
              loaded: loaded.loaded && mem.loaded,
              epoch: loaded.epoch > mem.epoch ? loaded.epoch : mem.epoch,
            );
      // 交集比磁盘更关/代际更高时必须落盘:只关内存不写盘,
      // 重启会按磁盘旧开态复活(墓碑写失败后的二次加载同理)。
      if (merged.master != loaded.master ||
          merged.channels.length != loaded.channels.length ||
          merged.customOrigins.length != loaded.customOrigins.length ||
          merged.epoch != loaded.epoch) {
        final enc = _encode(merged);
        if (!await prefs.setString(_stateKey, enc) ||
            prefs.getString(_stateKey) != enc) {
          throw StateError('GATE_MERGED_PERSIST_FAILED');
        }
      }
      if (ref.mounted) state = merged;
      AccountChannelGate._remember(merged, authoritative: true);
    } catch (_) {
      // 失败一律全关并写全关墓碑核实,磁盘开态不得重启复活。
      final closed = AccountChannelSwitches(loaded: true, epoch: _closedEpoch(state.epoch, AccountChannelGate._memory?.epoch ?? 0));
      try {
        final prefs = await SharedPreferences.getInstance();
        for (final k in legacyKeys) {
          await prefs.remove(k);
        }
        final enc = _encode(closed);
        if (!await prefs.setString(_stateKey, enc) ||
            prefs.getString(_stateKey) != enc) {
          if (!legacyKeys.any(prefs.containsKey)) {
            await prefs.remove(_stateKey);
          }
        }
      } catch (_) {}
      AccountChannelGate._remember(closed, authoritative: true);
      if (ref.mounted) state = closed;
    }
  }

  /// 锁内双合并:先读磁盘态与本实例态交集为基(双控制器过期开态
  /// 不得覆盖另一实例已落盘的关闭),意图 mutator 作用于合并基。
  /// 两阶段提交:先写未确认态再写确认态;任一步失败回滚交集,
  /// 磁盘残留未确认态时加载按全关供数(耐久回滚)。
  Future<void> _save(AccountChannelSwitches Function(AccountChannelSwitches) next) => _serialized(() async {
    await ready;
    if (!ref.mounted) throw StateError('GATE_UNMOUNTED');
    final prefs = await SharedPreferences.getInstance();
    AccountChannelSwitches? disk;
    try {
      disk = _decode(prefs.getString(_stateKey));
    } catch (_) {
      // 磁盘损坏:写全关墓碑并抛错,绝不用过期内存开态继续供数。
      final closed = AccountChannelSwitches(loaded: true, epoch: _closedEpoch(state.epoch, AccountChannelGate._memory?.epoch ?? 0));
      try {
        await prefs.setString(_stateKey, _encode(closed));
      } catch (_) {}
      if (ref.mounted) state = closed;
      AccountChannelGate._remember(closed, authoritative: true);
      throw StateError('GATE_STATE_CORRUPT');
    }
    // 基态三方交集(本实例/磁盘/全局记忆):记忆已关(墓碑写
    // 失败等)时不得按磁盘旧开态写回确认开态重启复活;
    // epoch 取三方最大,新写代际不低于记忆代际。
    final memRaw = AccountChannelGate._memory;
    final mem = (memRaw?.loaded ?? false) ? memRaw : null;
    var prev = disk == null
        ? state
        : AccountChannelSwitches(
            master: state.master && disk.master,
            channels: state.channels.intersection(disk.channels),
            customOrigins: state.customOrigins.intersection(disk.customOrigins),
            loaded: state.loaded && disk.loaded,
            epoch: state.epoch > disk.epoch ? state.epoch : disk.epoch,
          );
    if (mem != null) {
      prev = AccountChannelSwitches(
        master: prev.master && mem.master,
        channels: prev.channels.intersection(mem.channels),
        customOrigins: prev.customOrigins.intersection(mem.customOrigins),
        loaded: prev.loaded && mem.loaded,
        epoch: prev.epoch > mem.epoch ? prev.epoch : mem.epoch,
      );
    }
    final target = next(prev);
    try {
      final unconfirmed = _encode(target, confirmed: false);
      if (!await prefs.setString(_stateKey, unconfirmed) || prefs.getString(_stateKey) != unconfirmed) {
        throw StateError('GATE_PERSIST_FAILED');
      }
      final confirmed = _encode(target);
      if (!await prefs.setString(_stateKey, confirmed) || prefs.getString(_stateKey) != confirmed) {
        throw StateError('GATE_PERSIST_FAILED');
      }
    } catch (e) {
      AccountChannelSwitches? diskNow;
      try {
        diskNow = _decode(prefs.getString(_stateKey));
      } catch (_) {}
      final rolledBack = AccountChannelSwitches(
        master: prev.master && target.master && (diskNow?.master ?? false),
        channels: prev.channels.intersection(target.channels).intersection(diskNow?.channels ?? const {}),
        customOrigins: prev.customOrigins
            .intersection(target.customOrigins)
            .intersection(diskNow?.customOrigins ?? const {}),
        loaded: true,
        epoch: [prev.epoch, target.epoch, diskNow?.epoch ?? 0].reduce((a, b) => a > b ? a : b),
      );
      var rollbackPersisted = false;
      try {
        rollbackPersisted =
            await prefs.setString(_stateKey, _encode(rolledBack)) && prefs.getString(_stateKey) == _encode(rolledBack);
        if (!rollbackPersisted) {
          // 回滚写失败:退而写未确认全关(加载按全关)或删键,防重启复活开态。
          final tomb = _encode(AccountChannelSwitches(loaded: true, epoch: rolledBack.epoch), confirmed: false);
          rollbackPersisted = await prefs.setString(_stateKey, tomb) && prefs.getString(_stateKey) == tomb;
          if (!rollbackPersisted && !_legacyKeys.any(prefs.containsKey)) {
            rollbackPersisted = await prefs.remove(_stateKey) && !prefs.containsKey(_stateKey);
          }
        }
      } catch (_) {}
      final effective = rollbackPersisted ? rolledBack : AccountChannelSwitches(loaded: true, epoch: rolledBack.epoch);
      if (ref.mounted) state = effective;
      AccountChannelGate._remember(effective, authoritative: true);
      throw StateError('GATE_PERSIST_FAILED: $e');
    }
    if (ref.mounted) state = target;
    AccountChannelGate._remember(target, authoritative: true);
    // 翻转销毁诚实 await:门态已落盘(关态 fail-closed 不回滚),
    // 但旧 scope 原生销毁未确认时如实抛,不谎报翻转已干净收尾。
    if (!await AccountChannelGate._settleFlips()) {
      throw StateError('GATE_FLIP_DESTROY_UNCONFIRMED');
    }
  });

  Future<void> setMaster(bool v) => _save((s) => s.copyWith(master: v));
  Future<void> setChannel(AccountChannel c, bool v) =>
      _save((s) => s.copyWith(channels: v ? {...s.channels, c} : ({...s.channels}..remove(c))));
  Future<void> setCustomOrigin(String origin, bool v) {
    if (!isValidCustomOrigin(origin)) throw ArgumentError('CUSTOM_ORIGIN_INVALID');
    return _save(
      (s) => s.copyWith(customOrigins: v ? {...s.customOrigins, origin} : ({...s.customOrigins}..remove(origin))),
    );
  }
}

final accountChannelGateProvider = NotifierProvider<AccountChannelGateController, AccountChannelSwitches>(
  AccountChannelGateController.new,
);

/// 无 Riverpod 上下文处的门控判定;未加载/无记录一律关(fail-closed)。
/// 门翻转监听:epoch 变化或渠道由开转关时通知(供 WebView scope
/// 销毁等生命周期清理)。监听者异常不影响门本身。
typedef AccountGateFlipListener = void Function(AccountChannel channel, int oldEpoch, int newEpoch, bool stillAllowed);

abstract final class AccountChannelGate {
  static AccountChannelSwitches? _memory;

  static AccountChannelSwitches? _mergeMemory;
  static void _resetToUnloaded() {
    final old = _memory;
    if (old != null && old.loaded) _mergeMemory = old;
    _memory = AccountChannelSwitches(epoch: old?.epoch ?? 0);
    _notifyFlip(old, _memory!);
  }
  static final _flipListeners = <AccountGateFlipListener>{};
  static void addFlipListener(AccountGateFlipListener l) => _flipListeners.add(l);
  static void removeFlipListener(AccountGateFlipListener l) => _flipListeners.remove(l);
  // 翻转销毁 settle 钩子(WebView 桥注册):_save 落盘后 await,
  // 原生销毁未确认回 false,调用方如实报错不吞。
  static final _flipSettlers = <Future<bool> Function()>{};
  static void addFlipSettler(Future<bool> Function() s) => _flipSettlers.add(s);
  static Future<bool> _settleFlips() async {
    var ok = true;
    for (final s in List.of(_flipSettlers)) {
      try {
        if (!await s()) ok = false;
      } catch (_) {
        ok = false;
      }
    }
    return ok;
  }

  /// 测试/页面 dispose 用:等翻转触发的销毁全部落定,回是否全确认。
  static Future<bool> settleFlipsForTest() => _settleFlips();

  static void _notifyFlip(AccountChannelSwitches? old, AccountChannelSwitches next) {
    if (old == null || _flipListeners.isEmpty) return;
    // 同 epoch custom origin 撤销(交集合并/回滚)渠道仍开、epoch
    // 不变,旧判据早退漏通知,活 scope 不销毁——origin 撤销单列。
    final originRevoked = old.customOrigins.difference(next.customOrigins).isNotEmpty;
    if (old.epoch == next.epoch &&
        !originRevoked &&
        AccountChannel.values.every((c) => old.allows(c) == next.allows(c))) {
      return;
    }
    for (final c in AccountChannel.values) {
      // epoch 变(关后重开也算)或该渠道转关:旧代际 scope 必须销毁。
      // custom origin 撤销:该渠道 scope 按转关销毁(stillAllowed
      // 传 false),不因渠道开关仍开而放行已撤销站点活面。
      final revoked = c == AccountChannel.custom && originRevoked;
      if (old.epoch != next.epoch || (old.allows(c) && !next.allows(c)) || revoked) {
        for (final l in List.of(_flipListeners)) {
          try { l(c, old.epoch, next.epoch, revoked ? false : next.allows(c)); } catch (_) {}
        }
      }
    }
  }

  /// 仅控制器可写内存态;代际单调合并,旧态不得覆盖新代际。
  static void _remember(AccountChannelSwitches s, {bool authoritative = false}) {
    final old = _memory;
    if (authoritative) {
      final cur = _memory;
      _memory = (cur != null && s.epoch < cur.epoch)
          ? AccountChannelSwitches(master: s.master && cur.master, channels: s.channels.intersection(cur.channels), customOrigins: s.customOrigins.intersection(cur.customOrigins), loaded: s.loaded && cur.loaded, epoch: cur.epoch)
          : s;
      _notifyFlip(old, _memory!);
      return;
    }
    final cur = _memory;
    // 等代际也交集:同 epoch 两份不同开态不得后写覆盖先写。
    _memory = (cur != null && s.epoch <= cur.epoch)
        ? AccountChannelSwitches(
            master: cur.master && s.master,
            channels: cur.channels.intersection(s.channels),
            customOrigins: cur.customOrigins.intersection(s.customOrigins),
            loaded: cur.loaded && s.loaded,
            epoch: cur.epoch,
          )
        : s;
    _notifyFlip(old, _memory!);
  }

  @visibleForTesting
  static void rememberForTest(AccountChannelSwitches s) {
    if (!kDebugMode) return; // 测试工厂封死:release 不可注入开态。
    final old = _memory;
    _memory = s;
    _notifyFlip(old, s);
  }

  static int get epoch => _memory?.epoch ?? 0;

  /// 总开关面:无 AccountChannel 枚举位的渠道(api/cli)用此判总门;
  /// 未加载/总关一律 false,逐渠道 opt-in 由其描述符 enabled 承担。
  static bool get masterAllows =>
      (_memory?.loaded ?? false) && (_memory?.master ?? false);

  static bool allows(AccountChannel channel) => _memory?.allows(channel) ?? false;
  static bool allowsCustomOrigin(String? origin) =>
      origin != null && allows(AccountChannel.custom) && (_memory?.customOrigins.contains(origin) ?? false);
  static void requireCustomOrigin(String? origin) {
    if (!allowsCustomOrigin(origin)) throw AccountGateClosedException(AccountChannel.custom);
  }

  /// 发起任何账号通道请求/读缓存前调用;关时抛类型化异常(不靠文案判门)。
  static void require(AccountChannel channel) {
    if (!allows(channel)) throw AccountGateClosedException(channel);
  }

  /// 缓存条目是否仍有效:epoch 变了(开关翻过)或门关着,缓存不供数。
  /// custom 须带 targetOrigin 逐 origin 复验:渠道开不等于该
  /// 站点缓存可供数,origin 已撤销/未传一律不可用。
  static bool cacheUsable(AccountChannel channel, int entryEpoch,
          {String? targetOrigin}) =>
      entryEpoch >= 0 &&
      allows(channel) &&
      entryEpoch == epoch &&
      (channel != AccountChannel.custom || allowsCustomOrigin(targetOrigin));
  /// 发送捕获 epoch 后逐阶段复查:关门/翻转即停,不续下一阶段。
  /// custom 同 cacheUsable 须带 targetOrigin 复验。
  static void requireEpoch(AccountChannel channel, int capturedEpoch,
      {String? targetOrigin}) {
    if (!cacheUsable(channel, capturedEpoch, targetOrigin: targetOrigin)) {
      throw AccountGateClosedException(channel);
    }
  }

  // ---- 期0/1 四处拦截定版(计划 §3/§7):请求/重定向/WebView 导航/
  // 后台轮询共用同一 fail-closed 判定,任一处不得自开后门。默认全关:
  // 未加载/master 关/渠道未 opt-in 时四处全拦。重定向与导航额外复验
  // 目标 origin(custom 逐 origin opt-in;非 custom 传 origin 亦须 https
  // 精确 origin 形态,防重定向跳私网/明文)。capturedEpoch 非空时
  // 代际已翻转(关后重开也算)同样拦截,旧代际在途不得续跑。
  static bool allowsAt(
    GateInterceptionPoint point,
    AccountChannel channel, {
    int? capturedEpoch,
    String? targetOrigin,
  }) {
    if (!allows(channel)) return false;
    if (capturedEpoch != null && capturedEpoch != epoch) return false;
    // 传了目标 origin 四处全验:request/backgroundPoll 带私网/
    // 明文/畸形 origin 不得因拦截点不同放行。
    if (targetOrigin != null && !isValidCustomOrigin(targetOrigin)) {
      return false;
    }
    if (channel == AccountChannel.custom) {
      return allowsCustomOrigin(targetOrigin);
    }
    if (point == GateInterceptionPoint.redirect ||
        point == GateInterceptionPoint.webviewNavigation) {
      // 重定向/导航必须携带可复验目标:null=无目标可验,拒绝
      // (防调用方漏传 origin 绕过逐跳复验)。渠道认证域精确
      // 白名单由 WebView 导航判定/原生逐跳执行,本层封私网明文。
      if (targetOrigin == null) return false;
    }
    return true;
  }

  static void requireAt(
    GateInterceptionPoint point,
    AccountChannel channel, {
    int? capturedEpoch,
    String? targetOrigin,
  }) {
    if (!allowsAt(point, channel, capturedEpoch: capturedEpoch, targetOrigin: targetOrigin)) {
      throw AccountGateClosedException(channel);
    }
  }

  /// 在途取消令牌:门关/代际翻转即取消(关开关取消在途)。
  /// 门本就关时返回已取消令牌,调用方不得先跑后查。
  static GateCancellationToken trackInFlight(AccountChannel channel,
          {String? targetOrigin}) =>
      GateCancellationToken._(channel, targetOrigin: targetOrigin);
}

/// 四处拦截点(计划 §3 gate 行):新出站面必须归入其一并经 requireAt。
enum GateInterceptionPoint { request, redirect, webviewNavigation, backgroundPoll }

/// 在途工作取消令牌:创建时捕获 epoch;该渠道任一翻转通知
/// (转关或代际变化,含关后重开)即取消。dispose 后不再监听,
/// 已取消状态不回退。长任务逐阶段 throwIfCancelled 复查。
class GateCancellationToken {
  GateCancellationToken._(this.channel, {this.targetOrigin})
      : capturedEpoch = AccountChannelGate.epoch {
    // custom 无 opt-in origin 创建即取消:渠道开不等于站点开,
    // 不得先跑后查才发现 throwIfCancelled 恒抛。
    if (!AccountChannelGate.allowsAt(
        GateInterceptionPoint.request, channel,
        targetOrigin: targetOrigin)) {
      _cancelled = true;
      _completer.complete();
      return;
    }
    AccountChannelGate.addFlipListener(_onFlip);
  }
  final AccountChannel channel;
  final String? targetOrigin;
  final int capturedEpoch;
  bool _cancelled = false;
  bool _disposed = false;
  final _completer = Completer<void>();

  bool get isCancelled => _cancelled;
  Future<void> get onCancel => _completer.future;

  void _onFlip(AccountChannel c, int oldEpoch, int newEpoch, bool _) {
    if (c != channel) return;
    // 代际变或本渠道/本 origin 转关:旧代际在途一律取消,
    // 不因重开续跑;custom 异 origin 撤销不误杀本 origin 在途。
    if (newEpoch != capturedEpoch ||
        !AccountChannelGate.allowsAt(GateInterceptionPoint.request, channel,
            capturedEpoch: capturedEpoch, targetOrigin: targetOrigin)) {
      cancel();
    }
  }

  void cancel() {
    if (_cancelled) return;
    _cancelled = true;
    if (!_completer.isCompleted) _completer.complete();
    dispose();
  }

  void throwIfCancelled() {
    if (_cancelled || !AccountChannelGate.allowsAt(
      GateInterceptionPoint.request,
      channel,
      capturedEpoch: capturedEpoch,
      targetOrigin: targetOrigin,
    )) {
      cancel();
      throw AccountGateClosedException(channel);
    }
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    AccountChannelGate.removeFlipListener(_onFlip);
  }
}

/// 后台轮询器(拦截点 backgroundPoll):门关 start 返回 false 且
/// 不建 timer(零轮询);运行中门翻转/转关立即停 timer,不等下一拍;
/// 每拍执行前 requireAt 复查,上一拍未完跳过本拍防叠加。
class AccountGatePoller {
  AccountGatePoller(this.channel, {this.targetOrigin});
  final AccountChannel channel;

  /// custom 轮询须绑定 opt-in origin:无 origin 不启动,
  /// 本 origin 撤销即停,异 origin 撤销不误停。
  final String? targetOrigin;
  Timer? _timer;
  bool _tickRunning = false;
  int _ticks = 0;
  int? _capturedEpoch;

  bool get isRunning => _timer?.isActive ?? false;
  int get ticks => _ticks;

  bool start(Duration interval, FutureOr<void> Function() tick) {
    stop();
    if (interval <= Duration.zero) throw ArgumentError('POLL_INTERVAL_INVALID');
    if (!AccountChannelGate.allowsAt(GateInterceptionPoint.backgroundPoll,
        channel,
        targetOrigin: targetOrigin)) {
      return false;
    }
    final capturedEpoch = AccountChannelGate.epoch;
    _capturedEpoch = capturedEpoch;
    AccountChannelGate.addFlipListener(_onFlip);
    _timer = Timer.periodic(interval, (_) async {
      if (_tickRunning) return;
      if (!AccountChannelGate.allowsAt(
        GateInterceptionPoint.backgroundPoll,
        channel,
        capturedEpoch: capturedEpoch,
        targetOrigin: targetOrigin,
      )) {
        stop();
        return;
      }
      _tickRunning = true;
      _ticks++;
      try {
        await tick();
      } catch (_) {
        // 单拍失败不杀轮询;门态问题由下一拍复查/翻转监听收口。
      } finally {
        _tickRunning = false;
      }
    });
    return true;
  }

  void _onFlip(AccountChannel c, int oldEpoch, int newEpoch, bool _) {
    if (c != channel) return;
    // 代际变/本渠道/本 origin 转关立即停 timer,不等下一拍;
    // custom 异 origin 同 epoch 撤销不误停本 origin 轮询。
    // 在途一拍无法取消 Future,tick 内须自查 token/epoch。
    if (!AccountChannelGate.allowsAt(GateInterceptionPoint.backgroundPoll,
        channel,
        capturedEpoch: _capturedEpoch, targetOrigin: targetOrigin)) {
      stop();
    }
  }

  void stop() {
    _timer?.cancel();
    _timer = null;
    _capturedEpoch = null;
    AccountChannelGate.removeFlipListener(_onFlip);
  }
}
