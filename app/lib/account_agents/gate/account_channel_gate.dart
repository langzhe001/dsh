// 账号通道独立网络门(规格 §11.5.2):默认阻断,总开关+逐渠道 opt-in,
// 全部默认关。关=零请求且不读缓存供数(2.6.0 缓存形态的反面)。
// epoch 在任一开关翻转时递增,缓存条目带 epoch,翻转后旧缓存一律失效。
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

  AccountChannelSwitches copyWith({bool? master, Set<AccountChannel>? channels, bool? loaded}) =>
      AccountChannelSwitches(
        master: master ?? this.master,
        channels: channels ?? this.channels,
        loaded: loaded ?? this.loaded,
        epoch: epoch + 1,
      );
}

class AccountChannelGateController extends Notifier<AccountChannelSwitches> {
  Future<void>? _loaded;
  Future<void> get ready => _loaded ?? Future<void>.value();
  static const _masterKey = 'account_agents_master';
  static String _key(AccountChannel c) => 'account_agents_${c.name}';

  @override
  AccountChannelSwitches build() {
    _loaded = _load();
    return const AccountChannelSwitches();
  }

  Future<void> _load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      if (!ref.mounted) return;
      state = AccountChannelSwitches(
        master: prefs.getBool(_masterKey) ?? false,
        channels: {for (final c in AccountChannel.values) if (prefs.getBool(_key(c)) ?? false) c},
        loaded: true,
      );
      AccountChannelGate.remember(state);
    } catch (_) {
      if (ref.mounted) state = state.copyWith(loaded: true);
    }
  }

  Future<void> _save(String key, bool value, AccountChannelSwitches Function() next) async {
    await ready;
    if (!ref.mounted) return;
    state = next();
    AccountChannelGate.remember(state);
    try {
      await (await SharedPreferences.getInstance()).setBool(key, value);
    } catch (_) {}
  }

  Future<void> setMaster(bool v) => _save(_masterKey, v, () => state.copyWith(master: v));
  Future<void> setChannel(AccountChannel c, bool v) => _save(
    _key(c),
    v,
    () => state.copyWith(channels: v ? {...state.channels, c} : ({...state.channels}..remove(c))),
  );
}

final accountChannelGateProvider =
    NotifierProvider<AccountChannelGateController, AccountChannelSwitches>(AccountChannelGateController.new);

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
