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

class AccountGateClosedException implements Exception {
  const AccountGateClosedException(this.channel);
  final AccountChannel? channel;
  @override
  String toString() => '账号通道未开启${channel == null ? '' : '(${channel!.name})'},请到设置打开对应开关';
}

class AccountChannelSwitches {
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
    return AccountChannelSwitches(
      master: nextMaster,
      channels: nextChannels,
      customOrigins: nextOrigins,
      loaded: loaded ?? this.loaded,
      // 代际单调:显式传小 epoch 也不得回退,防旧缓存复活。
      epoch: flipped
          ? (epoch == null || epoch <= this.epoch ? this.epoch + 1 : epoch)
          : (epoch == null || epoch < this.epoch ? this.epoch : epoch),
    );
  }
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
    _loaded = _load();
    return const AccountChannelSwitches();
  }

  static String _encode(AccountChannelSwitches s) => jsonEncode({
    'master': s.master,
    'channels': [for (final c in s.channels) c.name],
    'customOrigins': s.customOrigins.toList()..sort(),
    'epoch': s.epoch,
  });

  static AccountChannelSwitches? _decode(String? raw) {
    if (raw == null || raw.isEmpty) return null;
    final j = jsonDecode(raw);
    if (j is! Map || j['master'] is! bool || j['channels'] is! List || j['epoch'] is! int || (j['epoch'] as int) < 0) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    final names = j['channels'] as List;
    final origins = j['customOrigins'] ?? const [];
    if (origins is! List || origins.any((o) => o is! String || !o.startsWith('https://'))) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    if (names.any((n) => n is! String || !AccountChannel.values.any((c) => c.name == n))) {
      throw const FormatException('GATE_STATE_CORRUPT');
    }
    return AccountChannelSwitches(
      master: j['master'] as bool,
      channels: {for (final n in names) AccountChannel.values.byName(n as String)},
      customOrigins: {for (final o in origins) o as String},
      loaded: true,
      epoch: j['epoch'] as int,
    );
  }

  Future<void> _load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      var loaded = _decode(prefs.getString(_stateKey));
      if (loaded == null) {
        // 旧多键迁移读;迁移写失败不供开态(fail-closed)。
        final legacy = AccountChannelSwitches(
          master: prefs.getBool(_masterKey) ?? false,
          channels: {
            for (final c in AccountChannel.values)
              if (prefs.getBool(_key(c)) ?? false) c,
          },
          loaded: true,
          epoch: prefs.getInt(_epochKey) ?? 0,
        );
        if (!await prefs.setString(_stateKey, _encode(legacy))) {
          throw StateError('GATE_PERSIST_FAILED');
        }
        loaded = legacy;
      }
      // 旧多键一律删除:留着会在 v2 键丢失时复活旧开态。
      final legacyKeys = [_masterKey, _epochKey, for (final c in AccountChannel.values) _key(c)];
      for (final k in legacyKeys) {
        if (!await prefs.remove(k)) throw StateError('GATE_LEGACY_KEY_REMOVE_FAILED');
      }
      if (legacyKeys.any(prefs.containsKey)) {
        throw StateError('GATE_LEGACY_KEY_RESIDUAL');
      }
      AccountChannelGate._remember(loaded);
      if (ref.mounted) state = loaded;
    } catch (_) {
      final closed = AccountChannelSwitches(loaded: true, epoch: state.epoch);
      AccountChannelGate._remember(closed);
      if (ref.mounted) state = closed;
    }
  }

  /// 锁内先落盘(单键原子写)后生效;写失败回滚内存到
  /// 「旧态 ∩ 新态」并抛错,落盘仍是旧值,重启与内存一致偏关。
  Future<void> _save(AccountChannelSwitches Function(AccountChannelSwitches) next) => _serialized(() async {
    await ready;
    if (!ref.mounted) throw StateError('GATE_UNMOUNTED');
    final prev = state;
    final target = next(prev);
    try {
      final prefs = await SharedPreferences.getInstance();
      if (!await prefs.setString(_stateKey, _encode(target)) || prefs.getString(_stateKey) != _encode(target)) {
        throw StateError('GATE_PERSIST_FAILED');
      }
    } catch (e) {
      // 回滚态=旧∩新(偏关)+目标代际,并尝试把回滚态落盘,
      // 使磁盘与内存一致;落盘再失败内存仍偏关且代际不回退。
      // 磁盘态也并入交集:写可能已落盘只是核实失败,三方交集偏关。
      AccountChannelSwitches? disk;
      try {
        disk = _decode((await SharedPreferences.getInstance()).getString(_stateKey));
      } catch (_) {}
      final rolledBack = AccountChannelSwitches(
        master: prev.master && target.master && (disk?.master ?? false),
        channels: prev.channels.intersection(target.channels).intersection(disk?.channels ?? const {}),
        customOrigins: prev.customOrigins
            .intersection(target.customOrigins)
            .intersection(disk?.customOrigins ?? const {}),
        loaded: true,
        epoch: [prev.epoch, target.epoch, disk?.epoch ?? 0].reduce((a, b) => a > b ? a : b),
      );
      var rollbackPersisted = false;
      try {
        final prefs = await SharedPreferences.getInstance();
        rollbackPersisted =
            await prefs.setString(_stateKey, _encode(rolledBack)) && prefs.getString(_stateKey) == _encode(rolledBack);
      } catch (_) {}
      // 回滚落盘未核实:内存全关,不供任何开态。
      final effective = rollbackPersisted ? rolledBack : AccountChannelSwitches(loaded: true, epoch: rolledBack.epoch);
      if (ref.mounted) state = effective;
      AccountChannelGate._remember(effective);
      throw StateError('GATE_PERSIST_FAILED: $e');
    }
    if (ref.mounted) state = target;
    AccountChannelGate._remember(target);
  });

  Future<void> setMaster(bool v) => _save((s) => s.copyWith(master: v));
  Future<void> setChannel(AccountChannel c, bool v) =>
      _save((s) => s.copyWith(channels: v ? {...s.channels, c} : ({...s.channels}..remove(c))));
  Future<void> setCustomOrigin(String origin, bool v) => _save(
    (s) => s.copyWith(customOrigins: v ? {...s.customOrigins, origin} : ({...s.customOrigins}..remove(origin))),
  );
}

final accountChannelGateProvider = NotifierProvider<AccountChannelGateController, AccountChannelSwitches>(
  AccountChannelGateController.new,
);

/// 无 Riverpod 上下文处的门控判定;未加载/无记录一律关(fail-closed)。
abstract final class AccountChannelGate {
  static AccountChannelSwitches? _memory;

  /// 仅控制器可写内存态;代际单调合并,旧态不得覆盖新代际。
  static void _remember(AccountChannelSwitches s) {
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
  }

  @visibleForTesting
  static void rememberForTest(AccountChannelSwitches s) {
    if (!kDebugMode) return; // 测试工厂封死:release 不可注入开态。
    _memory = s;
  }

  static int get epoch => _memory?.epoch ?? 0;
  static bool allows(AccountChannel channel) => _memory?.allows(channel) ?? false;
  static bool allowsCustomOrigin(String? origin) =>
      origin != null && allows(AccountChannel.custom) && (_memory?.customOrigins.contains(origin) ?? false);
  static void requireCustomOrigin(String? origin) {
    if (!allowsCustomOrigin(origin)) throw const AccountGateClosedException(AccountChannel.custom);
  }

  /// 发起任何账号通道请求/读缓存前调用;关时抛类型化异常(不靠文案判门)。
  static void require(AccountChannel channel) {
    if (!allows(channel)) throw AccountGateClosedException(channel);
  }

  /// 缓存条目是否仍有效:epoch 变了(开关翻过)或门关着,缓存不供数。
  static bool cacheUsable(AccountChannel channel, int entryEpoch) => allows(channel) && entryEpoch == epoch;
}
