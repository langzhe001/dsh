// 账号通道独立网络门(规格 §11.5.2):默认阻断,总开关+逐渠道 opt-in,
// 全部默认关。关=零请求且不读缓存供数(2.6.0 缓存形态的反面)。
// epoch(代际)在任一开关翻转时递增并持久化,缓存条目带 epoch,
// 翻转/重启后旧缓存一律失效。持久化失败 fail-closed 回滚(见 _save)。
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// 账号通道种类。gemini 仅手动浏览(D-4 默认),不自动化。
enum AccountChannel { muse, hark, cue, xiaodou, dot, custom, gemini }

class AccountGateClosedException implements Exception {
  const AccountGateClosedException(this.channel);
  final AccountChannel? channel;
  @override
  String toString() => '账号通道未开启${channel == null ? '' : '(${channel!.name})'},请到设置打开对应开关';
}

class AccountChannelSwitches {
  const AccountChannelSwitches({this.master = false, this.channels = const {}, this.loaded = false, this.epoch = 0});
  final bool master;
  final Set<AccountChannel> channels;
  final bool loaded;
  final int epoch;

  bool allows(AccountChannel channel) => loaded && master && channels.contains(channel);

  AccountChannelSwitches copyWith({bool? master, Set<AccountChannel>? channels, bool? loaded, int? epoch}) {
    final nextMaster = master ?? this.master;
    final nextChannels = channels ?? this.channels;
    final flipped =
        nextMaster != this.master ||
        nextChannels.length != this.channels.length ||
        !nextChannels.containsAll(this.channels);
    return AccountChannelSwitches(
      master: nextMaster,
      channels: nextChannels,
      loaded: loaded ?? this.loaded,
      epoch: epoch ?? (flipped ? this.epoch + 1 : this.epoch),
    );
  }
}

class AccountChannelGateController extends Notifier<AccountChannelSwitches> {
  Future<void>? _loaded;
  Future<void> get ready => _loaded ?? Future<void>.value();
  static const _masterKey = 'account_agents_master';
  static const _epochKey = 'account_agents_epoch';
  static String _key(AccountChannel c) => 'account_agents_${c.name}';

  @override
  AccountChannelSwitches build() {
    _loaded = _load();
    return const AccountChannelSwitches();
  }

  Future<void> _load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final loaded = AccountChannelSwitches(
        master: prefs.getBool(_masterKey) ?? false,
        channels: {
          for (final c in AccountChannel.values)
            if (prefs.getBool(_key(c)) ?? false) c,
        },
        loaded: true,
        // 代际持久:重启后 epoch 不回退,旧缓存不会因 epoch 撞回而复活。
        epoch: prefs.getInt(_epochKey) ?? 0,
      );
      AccountChannelGate.remember(loaded);
      if (ref.mounted) state = loaded;
    } catch (_) {
      // 加载失败 fail-closed:全关且已加载态,静态门同步记住,不留旧开态。
      final closed = AccountChannelSwitches(loaded: true, epoch: state.epoch);
      AccountChannelGate.remember(closed);
      if (ref.mounted) state = closed;
    }
  }

  /// 先落盘后生效;任一写失败(抛错或返回 false)回滚到
  /// 「旧态 ∩ 新态」(只保留两者都允许的)并抛错,绝不出现
  /// 内存开着、重启后状态对不上,或关开关失败却假装已关。
  Future<void> _save(String key, bool value, AccountChannelSwitches Function() next) async {
    await ready;
    if (!ref.mounted) return;
    final prev = state;
    final target = next();
    try {
      final prefs = await SharedPreferences.getInstance();
      if (!await prefs.setBool(key, value)) throw StateError('GATE_PERSIST_FAILED');
      if (!await prefs.setInt(_epochKey, target.epoch)) throw StateError('GATE_PERSIST_FAILED');
    } catch (e) {
      final rolledBack = AccountChannelSwitches(
        master: prev.master && target.master,
        channels: prev.channels.intersection(target.channels),
        loaded: true,
        epoch: target.epoch,
      );
      if (ref.mounted) state = rolledBack;
      AccountChannelGate.remember(rolledBack);
      // 尽力把落盘值也拉回回滚态;拉不回时内存仍以回滚态为准并抛错明示。
      try {
        final prefs = await SharedPreferences.getInstance();
        await prefs.setBool(_masterKey, rolledBack.master);
        for (final c in AccountChannel.values) {
          await prefs.setBool(_key(c), rolledBack.channels.contains(c));
        }
        await prefs.setInt(_epochKey, rolledBack.epoch);
      } catch (_) {}
      throw StateError('GATE_PERSIST_FAILED: $e');
    }
    if (ref.mounted) state = target;
    AccountChannelGate.remember(target);
  }

  Future<void> setMaster(bool v) => _save(_masterKey, v, () => state.copyWith(master: v));
  Future<void> setChannel(AccountChannel c, bool v) =>
      _save(_key(c), v, () => state.copyWith(channels: v ? {...state.channels, c} : ({...state.channels}..remove(c))));
}

final accountChannelGateProvider = NotifierProvider<AccountChannelGateController, AccountChannelSwitches>(
  AccountChannelGateController.new,
);

/// 无 Riverpod 上下文处的门控判定;未加载/无记录一律关(fail-closed)。
abstract final class AccountChannelGate {
  static AccountChannelSwitches? _memory;
  static void remember(AccountChannelSwitches s) => _memory = s;
  static int get epoch => _memory?.epoch ?? 0;
  static bool allows(AccountChannel channel) => _memory?.allows(channel) ?? false;

  /// 发起任何账号通道请求/读缓存前调用;关时抛类型化异常(不靠文案判门)。
  static void require(AccountChannel channel) {
    if (!allows(channel)) throw AccountGateClosedException(channel);
  }

  /// 缓存条目是否仍有效:epoch 变了(开关翻过)或门关着,缓存不供数。
  static bool cacheUsable(AccountChannel channel, int entryEpoch) => allows(channel) && entryEpoch == epoch;
}
