// ProfileStore 桥(期1b 诚实改标):当前只是原生 ProfileStore 的
// 方法通道桥——能建/删/列 profile、读 per-profile cookie。
// 尚未绑定任何 WebView、未实现登录面/profile 绑定视图,不得宣称
// 「隔离 WebView 已建成」。不支持 MULTI_PROFILE 时整功能关闭(D-9),
// 不共享默认 profile 兜底。
//
// cookie 读取绑门+绑渠道+绑账号:只许 captureCookieToVault,
// 原始 cookie 直接进 vault,调用方只拿掩码,无裸 cookie 出口。
import 'package:flutter/services.dart';

import '../channels/channel_adapter.dart';
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../vault/account_vault.dart';

abstract final class AccountProfileStoreBridge {
  static const _channel = MethodChannel('dsh/account_profiles');

  /// 诚实标记:WebView 绑定与登录面未建成。
  static const webViewBound = false;
  static const loginSurfaceBuilt = false;

  static Future<bool> isSupported() async => await _channel.invokeMethod<bool>('isSupported') ?? false;

  static Future<void> create(AccountChannel channel, String profileId) async {
    AccountChannelGate.require(channel);
    if (channel == AccountChannel.gemini) throw StateError('GEMINI_AUTOMATION_BLOCKED');
    final ok = await _channel.invokeMethod<bool>('createProfile', {'profileId': profileId, 'channel': channel.name});
    if (ok != true) throw StateError('PROFILE_CREATE_FAILED');
  }

  /// 删除不查门:关门状态下也必须能清理。返回原生是否删掉。
  static Future<bool> delete(String profileId) async =>
      await _channel.invokeMethod<bool>('deleteProfile', {'profileId': profileId}) ?? false;

  static Future<List<String>> list() async => (await _channel.invokeListMethod<String>('listProfiles')) ?? const [];

  static Future<bool> exists(String profileId) async => (await list()).contains(profileId);

  /// 门开+账号渠道匹配+URL 域与渠道 cookieDomain 匹配时,
  /// 把该账号 profile 的 cookie 读入 vault(kind=`cookie:domain`),
  /// 返回 last-4 掩码;无 cookie 返回 null。原始值不外泄。
  static Future<String?> captureCookieToVault({
    required AccountRecord account,
    required String url,
    required AccountVault vault,
  }) async {
    if (account.channel == AccountChannel.gemini) throw StateError('GEMINI_AUTOMATION_BLOCKED');
    AccountChannelGate.require(account.channel);
    final descriptor = channelDescriptors[account.channel];
    if (descriptor == null) throw StateError('CHANNEL_NO_COOKIE_DESCRIPTOR');
    final uri = Uri.tryParse(url);
    final host = uri?.host.toLowerCase() ?? '';
    final domain = descriptor.cookieDomain.toLowerCase();
    if (uri == null || uri.scheme != 'https' || !(host == domain || host.endsWith('.$domain'))) {
      throw StateError('COOKIE_URL_DOMAIN_MISMATCH');
    }
    // 原生侧再绑 profile->channel+域白名单,绕过 Dart 直调通道也读不到。
    final cookie = await _channel.invokeMethod<String>('getCookies', {
      'profileId': account.profileId,
      'url': url,
      'channel': account.channel.name,
      'accountId': account.id,
    });
    if (cookie == null || cookie.isEmpty) return null;
    await vault.put(account.id, 'cookie:$domain', cookie);
    return AccountVault.mask(cookie);
  }
}
