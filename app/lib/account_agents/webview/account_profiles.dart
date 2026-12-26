// 原生隔离 profile 桥(期1b):不支持 MULTI_PROFILE 时整功能关闭(D-9),
// 不共享默认 profile 兜底。所有调用先过账号通道门。
import 'package:flutter/services.dart';

import '../gate/account_channel_gate.dart';

abstract final class AccountProfiles {
  static const _channel = MethodChannel('dsh/account_profiles');

  static Future<bool> isSupported() async =>
      await _channel.invokeMethod<bool>('isSupported') ?? false;

  static Future<void> create(AccountChannel channel, String profileId) async {
    AccountChannelGate.require(channel);
    await _channel.invokeMethod<bool>('createProfile', {'profileId': profileId});
  }

  static Future<bool> delete(String profileId) async =>
      await _channel.invokeMethod<bool>('deleteProfile', {'profileId': profileId}) ?? false;

  static Future<List<String>> list() async =>
      (await _channel.invokeListMethod<String>('listProfiles')) ?? const [];

  /// 协议通道读 cookie:仅 per-profile CookieManager,门关不读。
  static Future<String?> cookies(AccountChannel channel, String profileId, String url) async {
    AccountChannelGate.require(channel);
    return _channel.invokeMethod<String>('getCookies', {'profileId': profileId, 'url': url});
  }
}
