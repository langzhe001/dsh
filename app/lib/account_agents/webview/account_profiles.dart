// ProfileStore 桥+登录面(期1b 接线):原生 PlatformView
// (dsh/account_login_webview)经 WebViewCompat.setProfile 绑定
// 每账号独占 profile,弹窗同 profile,导航 https 白名单。
// 不支持 MULTI_PROFILE 时整功能关闭(D-9),
// 不共享默认 profile 兜底。
//
// cookie 无原始返回:原生侧 Keystore 加密落盘,只回 last-4 掩码;
// Dart vault 只存捕获标记。绑定 profile->account+channel+域白名单
// (描述符单源下发),收养无绑定既有 profile 一律拒绝。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';

import '../channels/channel_adapter.dart';
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../vault/account_vault.dart';

enum ProfileExistence { bound, absent, unboundOrMismatch }

/// MULTI_PROFILE 判定三态(计划期0):unknown=尚未实测,
/// 不得当支持;建号/create 须先实测,supported 才放行。
/// unsupported/探针失败一律 fail-closed 整功能关闭,
/// 不共享默认 profile 兜底(原生侧另有硬查,双保险)。
enum MultiProfileVerdict { unknown, supported, unsupported }

/// DOM 选择器单源:dom_sender generic 适配器与原生下发共用同一集,
/// 原生在同源 iframe 文档内同样套用(跨源 iframe 不可达,如实失败)。
const domComposerSelectors = [
  'textarea',
  '[contenteditable="true"]',
  '[contenteditable="plaintext-only"]',
  'div[contenteditable]',
  '[role="textbox"]',
];
const domSendButtonSelectors = [
  'button[data-testid*="send" i]',
  'button[data-testid*="submit" i]',
  'button[aria-label*="Send" i]',
  'button[aria-label*="发送"]',
  'button[type="submit"]',
];
const domStopButtonSelectors = [
  'button[aria-label*="Stop" i]',
  'button[aria-label*="停止"]',
  'button[data-testid*="stop" i]',
  '[aria-busy="true"]',
];
const domAssistantSelectors = [
  '[data-message-author-role="assistant"]',
  '[data-role="assistant"]',
  '[data-testid*="assistant" i]',
];

/// Dart 侧 WebView scope:login 面与 DOM 发送各自登记
/// (渠道+账号+profile+门 epoch)。门翻转/关门时监听器按渠道
/// 销毁旧代际 scope 并通知原生 destroyWebViews;页面 dispose
/// 亦走同一入口。无 scope 不冒充已销毁,原生失败如实回 false。
class AccountWebViewScope {
  const AccountWebViewScope({required this.kind, required this.channel, required this.accountId, required this.profileId, required this.gateEpoch, this.origin, this.nonce});
  final String kind; // login | dom
  final AccountChannel channel;
  final String accountId;
  final String profileId;
  final int gateEpoch;

  /// 原生 scope 登记的精确 origin(login 全渠道=登录 URL origin;
  /// dom 仅 custom=站点 origin,其余 null 与原生同表)。销毁时
  /// 下发 destroyMatching 精确匹配,不误毁同账号异 origin 活面,
  /// 也不以空 origin 冒充已销毁。
  final String? origin;

  /// 登录面创建代次标识:每次重新打开登录页生成新 nonce,
  /// 原生待结算销毁只拦同 nonce 的晚到旧面,不拦同 epoch
  /// 合法重开(A2 墓碑认账记 pending 曾永久误拦重开)。
  final String? nonce;

  AccountWebViewScope withEpoch(int epoch) => AccountWebViewScope(
      kind: kind, channel: channel, accountId: accountId,
      profileId: profileId, gateEpoch: epoch, origin: origin, nonce: nonce);

  bool sameAs(AccountWebViewScope other) =>
      kind == other.kind &&
      channel == other.channel &&
      accountId == other.accountId &&
      profileId == other.profileId &&
      gateEpoch == other.gateEpoch &&
      origin == other.origin &&
      nonce == other.nonce;

  // 值相等:pending/failed 销毁登记按值去重,同 scope 两对象
  // 不双登记双销毁竞态(一成一败残留 failed 假未销毁)。
  @override
  bool operator ==(Object other) =>
      other is AccountWebViewScope && sameAs(other);

  @override
  int get hashCode =>
      Object.hash(kind, channel, accountId, profileId, gateEpoch, origin, nonce);
}

abstract final class AccountProfileStoreBridge {
  static int get _gateEpoch => Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;

  /// 出站前 epoch 冻结复验:Zone 捕获 epoch 与当前门 epoch
  /// 不符(发送途中翻转重开)=旧代际,原生调用前 PRE 拒绝,
  /// 不把旧 epoch 下发原生赌原生拒绝后误判已提交。
  static int _requireEgressEpoch(AccountRecord account, String code) {
    final epoch0 = _gateEpoch;
    if (epoch0 != AccountChannelGate.epoch ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw StateError(code);
    }
    return epoch0;
  }

  /// 出站后 epoch 复验:原生在途门翻转/origin 撤销,结果
  /// 一律不供数(发送类按未知已提交,读类按翻转抛)。
  static void _requireEgressEpochAfter(
      AccountRecord account, int epoch0, String code) {
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw StateError(code);
    }
  }

  static bool _authorityPercentEncoded(String url) {
    final i = url.indexOf('://');
    if (i < 0) return false;
    final rest = url.substring(i + 3);
    final end = rest.indexOf(RegExp(r'[/?#]'));
    final authority = end < 0 ? rest : rest.substring(0, end);
    return authority.contains('%');
  }
  static const _channel = MethodChannel('dsh/account_profiles');
  static final _scopes = <String, AccountWebViewScope>{};
  // 销毁未确认登记:翻转触发的原生销毁不 await 吞结果——pending
  // 在途、failed 失败保留,hasScope/destroy 如实反映,可重试;
  // 原生回 true 前不冒充已销毁,同账号新 scope 不覆盖旧登记。
  static final _pendingDestroys = <AccountWebViewScope, Future<bool>>{};
  static final _failedDestroys = <AccountWebViewScope>{};
  static bool _flipListenerInstalled = false;
  static int _loginNonceSeq = 0;

  static String _scopeKey(String kind, String accountId) => '$kind:$accountId';
  static List<AccountWebViewScope> get activeScopes => List.unmodifiable(_scopes.values);
  static int get pendingDestroyCount => _pendingDestroys.length + _failedDestroys.length;
  static bool hasScope(String kind, String accountId) =>
      _scopes.containsKey(_scopeKey(kind, accountId)) ||
      _pendingDestroys.keys.any((sc) => sc.kind == kind && sc.accountId == accountId) ||
      _failedDestroys.any((sc) => sc.kind == kind && sc.accountId == accountId);

  static Future<bool> _trackDestroy(AccountWebViewScope scope) {
    final inFlight = _pendingDestroys[scope];
    if (inFlight != null) return inFlight;
    _failedDestroys.remove(scope);
    final fut = () async {
      var ok = await _destroyNative(scope);
      // epoch 不符结算:翻转重开后旧 epoch 墓碑/待结算与 Dart
      // scope epoch 对不上时,重捕获当前 epoch 再重试结算一次
      // (原生据此销毁旧代际活面或认旧墓碑),不永久死锁新 scope;
      // 仍失败保留 failed 登记可再重试,不冒充已销毁。
      if (!ok && scope.gateEpoch != AccountChannelGate.epoch) {
        ok = await _destroyNative(scope.withEpoch(AccountChannelGate.epoch));
      }
      _pendingDestroys.remove(scope);
      if (!ok) _failedDestroys.add(scope);
      return ok;
    }();
    _pendingDestroys[scope] = fut;
    return fut;
  }

  static bool _hasUnconfirmedDestroy(String kind, String accountId) =>
      _pendingDestroys.keys.any((sc) => sc.kind == kind && sc.accountId == accountId) ||
      _failedDestroys.any((sc) => sc.kind == kind && sc.accountId == accountId);

  static Future<bool>? _settleInFlight;

  /// 等全部翻转销毁落定;失败登记重试一轮,任一仍未确认回
  /// false(登记保留可再重试,不冒充已销毁)。并发调用合并一轮,
  /// 注册被拒时触发结算重试,不靠门翻转才重试同 epoch 永久卡死。
  static Future<bool> settlePendingDestroys() {
    final inFlight = _settleInFlight;
    if (inFlight != null) return inFlight;
    if (_pendingDestroys.isEmpty && _failedDestroys.isEmpty) {
      return Future.value(true);
    }
    late final Future<bool> run;
    run = () async {
      try {
        // 结算期间新翻转登记的销毁一并落定;有界轮次防活锁,
        // 仍未确认如实回 false 登记保留。
        for (var round = 0; round < 8; round++) {
          while (_pendingDestroys.isNotEmpty) {
            await Future.wait(List.of(_pendingDestroys.values));
          }
          if (_failedDestroys.isEmpty) return true;
          final retry = List.of(_failedDestroys);
          await Future.wait([for (final sc in retry) _trackDestroy(sc)]);
          // 本轮重试仍失败的同批登记不连环锤原生;仅结算期间
          // 新登记的失败才进下一轮。
          if (_failedDestroys.every(retry.contains) &&
              _pendingDestroys.isEmpty) {
            return false;
          }
        }
        while (_pendingDestroys.isNotEmpty) {
          await Future.wait(List.of(_pendingDestroys.values));
        }
        return _failedDestroys.isEmpty;
      } finally {
        if (identical(_settleInFlight, run)) _settleInFlight = null;
      }
    }();
    _settleInFlight = run;
    return run;
  }

  static void _ensureFlipListener() {
    if (_flipListenerInstalled) return;
    _flipListenerInstalled = true;
    AccountChannelGate.addFlipSettler(settlePendingDestroys);
    AccountChannelGate.addFlipListener((channel, oldEpoch, newEpoch, stillAllowed) {
      // 旧代际 scope 一律销毁:关门停载,关后重开也不复活旧面。
      // 同 epoch 关门/origin 撤销(stillAllowed=false,epoch 不变)
      // 同样销毁:只比 epoch 会漏掉关门时登记的 login/DOM scope。
      // origin 结算精确:custom 某 origin 撤销只毁该 origin 的面,
      // 仍 opt-in 的异 origin 活面不连带误毁(渠道整体关门时
      // allowsCustomOrigin 为 false,全毁)。
      bool originStillAllowed(AccountWebViewScope sc) =>
          channel == AccountChannel.custom &&
          sc.origin != null &&
          AccountChannelGate.allowsCustomOrigin(sc.origin);
      final stale = [for (final sc in _scopes.values) if (sc.channel == channel && (sc.gateEpoch != newEpoch || !stillAllowed && !originStillAllowed(sc))) sc];
      for (final sc in stale) {
        _scopes.remove(_scopeKey(sc.kind, sc.accountId));
        unawaited(_trackDestroy(sc));
      }
    });
  }

  static AccountWebViewScope _registerScope(String kind, AccountRecord account) {
    _requireValidIds(account);
    if (account.channel == AccountChannel.gemini) {
      throw StateError('GEMINI_AUTOMATION_BLOCKED');
    }
    // 门关不登记:登记后翻转监听未必再触发(同 epoch 关门),
    // scope 会漏销毁。调用方 loginViewParams/domSend 均已查门
    // 且能承受抛错(登录页 catch 显错、domSend 异步上抛),
    // 故直接抛 GATE_CLOSED,不登记后补销毁。
    if (!AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw StateError('GATE_CLOSED');
    }
    // scope epoch 须与原生登记 epoch 同源(dom 原生用 zone 冻结
    // epoch):zone epoch 与当前门 epoch 不符说明发送途中已翻转
    // 重开,登记新 epoch scope 会与原生旧 epoch 墓碑/待结算错位
    // 永久死锁;fail-closed 拒登记不建孤儿 scope,DOM 按未提交抛。
    if (_gateEpoch != AccountChannelGate.epoch) {
      throw StateError(kind == 'dom' ? 'PRE_GATE_CLOSED' : 'GATE_CLOSED');
    }
    _ensureFlipListener();
    // 同账号旧面销毁未确认:新登记不得覆盖旧登记冒充干净,
    // fail-closed 拒登记;拒登记同时触发结算重试(原生墓碑后到/
    // teardown 后成功时下一次登记可过),不无结算重试永久卡死。
    if (_hasUnconfirmedDestroy(kind, account.id)) {
      unawaited(settlePendingDestroys());
      throw StateError('WEBVIEW_DESTROY_UNCONFIRMED');
    }
    // origin 与原生登记同表:login=登录 URL origin,dom 仅
    // custom=站点 origin。描述符缺失时 origin=null,销毁精确
    // 匹配原生 null 登记,不猜 origin。
    final descriptor = descriptorForAccount(account);
    String? origin;
    if (kind == 'login' && descriptor != null) {
      final uri = Uri.tryParse(descriptor.loginUrl);
      if (uri != null && uri.scheme == 'https' && uri.host.isNotEmpty) {
        origin = 'https://${uri.host.toLowerCase()}'
            '${uri.hasPort && uri.port != 443 ? ':${uri.port}' : ''}';
      }
    } else if (kind == 'dom' && account.channel == AccountChannel.custom) {
      origin = account.customSiteOrigin;
    }
    final existing = _scopes[_scopeKey(kind, account.id)];
    if (existing != null &&
        existing.channel == account.channel &&
        existing.profileId == account.profileId &&
        existing.gateEpoch == _gateEpoch &&
        existing.origin == origin) {
      return existing;
    }
    final scope = AccountWebViewScope(
      kind: kind, channel: account.channel, accountId: account.id,
      profileId: account.profileId, gateEpoch: _gateEpoch,
      origin: origin,
      nonce: kind == 'login'
          ? 'login-${DateTime.now().microsecondsSinceEpoch}-${++_loginNonceSeq}'
          : null);
    if (existing != null) {
      // 异 epoch/origin/profile 的旧面仍登记:不静默覆盖丢失
      // 旧登记,先跟踪销毁旧面并 fail-closed 拒新登记,销毁
      // 确认后重试才开新面。
      _scopes.remove(_scopeKey(kind, account.id));
      unawaited(_trackDestroy(existing));
      throw StateError('WEBVIEW_DESTROY_UNCONFIRMED');
    }
    _scopes[_scopeKey(kind, account.id)] = scope;
    return scope;
  }

  static Future<bool> _destroyNative(AccountWebViewScope scope) async {
    try {
      return await _channel.invokeMethod<bool>('destroyWebViews', {
            'kind': scope.kind,
            'channel': scope.channel.name,
            'accountId': scope.accountId,
            'profileId': scope.profileId,
            'gateEpoch': scope.gateEpoch,
            'origin': scope.origin,
            'nonce': scope.nonce,
          }) ??
          false;
    } catch (_) {
      return false; // 原生未接线/失败如实回 false,不谎报已销毁
    }
  }

  /// 销毁某账号 login/DOM scope(页面 dispose/删账号/关门共用)。
  /// 无登记 scope 视为无面可毁回 true;有 scope 时 Dart 登记先摘,
  /// 原生结果如实回。只毁本账号,不清他账号/他渠道。
  static Future<bool> destroyWebViewScope(String kind, String accountId) async {
    var ok = true;
    final scope = _scopes.remove(_scopeKey(kind, accountId));
    if (scope != null && !await _trackDestroy(scope)) ok = false;
    // 翻转销毁在途/失败的同账号登记一并 await/重试,不因 Dart
    // 登记已摘就回 true 冒充原生已销毁。await 期间新登记的
    // 同账号销毁同样落定后才回,不漏交接竞态;同批失败只重试
    // 一轮不连环锤原生。
    final retried = <AccountWebViewScope>{};
    for (var round = 0; round < 8; round++) {
      final pending = [
        for (final s in _pendingDestroys.keys)
          if (s.kind == kind && s.accountId == accountId) s,
      ];
      final failed = [
        for (final s in _failedDestroys)
          if (s.kind == kind && s.accountId == accountId && !retried.contains(s)) s,
      ];
      if (pending.isEmpty && failed.isEmpty) break;
      for (final sc in pending) {
        final fut = _pendingDestroys[sc];
        if (fut != null && !await fut) ok = false;
      }
      for (final sc in failed) {
        retried.add(sc);
        if (!await _trackDestroy(sc)) ok = false;
      }
    }
    if (_hasUnconfirmedDestroy(kind, accountId)) ok = false;
    return ok;
  }

  static Future<bool> destroyLoginView(AccountRecord account) =>
      destroyWebViewScope('login', account.id);

  /// 按渠道销毁全部 scope(关门/渠道停用);他渠道不动。
  static Future<bool> destroyWebViewsForChannel(AccountChannel channel) async {
    var ok = true;
    for (final sc in [for (final s in _scopes.values) if (s.channel == channel) s]) {
      _scopes.remove(_scopeKey(sc.kind, sc.accountId));
      if (!await _trackDestroy(sc)) ok = false;
    }
    final retried = <AccountWebViewScope>{};
    for (var round = 0; round < 8; round++) {
      final pending = [
        for (final s in _pendingDestroys.keys)
          if (s.channel == channel) s,
      ];
      final failed = [
        for (final s in _failedDestroys)
          if (s.channel == channel && !retried.contains(s)) s,
      ];
      if (pending.isEmpty && failed.isEmpty) break;
      for (final sc in pending) {
        final fut = _pendingDestroys[sc];
        if (fut != null && !await fut) ok = false;
      }
      for (final sc in failed) {
        retried.add(sc);
        if (!await _trackDestroy(sc)) ok = false;
      }
    }
    if (_pendingDestroys.keys.any((s) => s.channel == channel) ||
        _failedDestroys.any((s) => s.channel == channel)) {
      ok = false;
    }
    return ok;
  }

  /// WebView 已绑定 profile、登录面已建成(原生 PlatformView)。
  /// 真机 canary 未签收前 selectable 仍须执行器注册表核实。
  static const webViewBound = true;
  static const loginSurfaceBuilt = true;

  /// 登录面 PlatformView 类型(与原生 LOGIN_VIEW_TYPE 一致)。
  static const loginViewType = 'dsh/account_login_webview';

  /// MULTI_PROFILE 支持态缓存:isSupported 实测为 false 后整
  /// 功能关闭(D-9),create/loginViewParams 不再产出可加载面;
  /// 未实测(null)不预判,原生侧仍硬查。
  static bool? _supportedCache;

  static MultiProfileVerdict get multiProfileVerdict => switch (_supportedCache) {
        true => MultiProfileVerdict.supported,
        false => MultiProfileVerdict.unsupported,
        null => MultiProfileVerdict.unknown,
      };

  /// 登录面定位(计划 §3):只做登录/验证,无 app IPC/JS bridge,
  /// 导航 https 认证域白名单;参数下发原生供审计同表核对。
  static const loginSurfacePurpose = 'login-only';
  static const loginSurfaceJsBridge = false;

  /// 删号三处清理清单(计划 §6.3):vault 记录 + WebView
  /// profile + store 元数据,全清才报成功;协调方为
  /// AccountDeletionService,本类提供 profile 一处钩子
  /// (deleteProfileVerified),vault 一处为
  /// AccountVault.deleteAccount/verifyAccountCleared。
  static const deletionCleanupPlaces = ['vault', 'webviewProfile', 'store'];

  /// 登录面导航白名单:描述符认证域(authHosts,与 cookie 域分开);
  /// 门关/custom origin 未 opt-in/gemini/无描述符为空(拒绝加载),
  /// 不在门外泄漏含 IdP 的白名单供他用。
  static List<String> allowedHostsFor(AccountRecord account) {
    if (account.channel == AccountChannel.gemini ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      return const [];
    }
    return descriptorForAccount(account)?.authHosts ?? const [];
  }

  static void _requireValidIds(AccountRecord account) {
    if (!isValidAccountId(account.id) || !isValidAccountId(account.profileId)) {
      throw ArgumentError('ACCOUNT_ID_INVALID');
    }
  }

  /// 代理未接线:配代理账号一切桥出站/登录面一律 PRE 拒绝,
  /// 绝不直连泄漏真实出口(与渠道 sender 同口径)。
  static void _requireNoProxy(AccountRecord account) {
    if (account.proxyConfigured) {
      throw StateError('PRE_PROXY_EGRESS_UNSUPPORTED');
    }
  }

  static bool _hostAllowed(String host, List<String> allowedHosts) =>
      allowedHosts.any((h) => host == h || host.endsWith('.$h'));

  /// 登录导航判定(与原生 urlOk 同表):https、无 userInfo、
  /// 无反斜杠/控制字符;custom 须与 opt-in origin 精确一致,
  /// 其余渠道 443/无端口且主机在认证域白名单(含子域)。
  /// 门关/gemini/custom 未 opt-in 一律 false。
  static bool isLoginNavigationAllowed(AccountRecord account, String url) {
    final allowedHosts = allowedHostsFor(account);
    if (allowedHosts.isEmpty) return false;
    if (url.contains('\\') ||
        _authorityPercentEncoded(url) ||
        url.runes.any((r) => r <= 0x20 || r == 0x7F)) {
      return false;
    }
    final uri = Uri.tryParse(url);
    if (uri == null || uri.scheme != 'https' || uri.userInfo.isNotEmpty) {
      return false;
    }
    final host = uri.host.toLowerCase();
    if (host.isEmpty) return false;
    if (account.channel == AccountChannel.custom) {
      final origin =
          'https://$host${uri.hasPort && uri.port != 443 ? ':${uri.port}' : ''}';
      return origin == account.customSiteOrigin;
    }
    if (uri.hasPort && uri.port != 443) return false;
    return _hostAllowed(host, allowedHosts);
  }

  /// 登录面创建参数;门关/gemini/无描述符直接抛,不产出可加载参数。
  static Map<String, Object?> loginViewParams(AccountRecord account) {
    _requireValidIds(account);
    _requireNoProxy(account);
    if (_supportedCache == false) {
      throw StateError('MULTI_PROFILE_UNSUPPORTED');
    }
    AccountChannelGate.require(account.channel);
    if (account.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
    if (account.channel == AccountChannel.gemini) throw StateError('GEMINI_AUTOMATION_BLOCKED');
    final descriptor = descriptorForAccount(account);
    if (descriptor == null || descriptor.authHosts.isEmpty || descriptor.loginUrl.isEmpty) {
      throw StateError('CHANNEL_NO_LOGIN_DESCRIPTOR');
    }
    if (!isLoginNavigationAllowed(account, descriptor.loginUrl)) {
      throw StateError('LOGIN_URL_NOT_ALLOWLISTED');
    }
    final scope = _registerScope('login', account);
    return {
      'nonce': scope.nonce,
      'purpose': loginSurfacePurpose,
      'jsBridge': loginSurfaceJsBridge,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': account.channel.name,
      'gateEpoch': AccountChannelGate.epoch,
      'loginUrl': descriptor.loginUrl,
      'allowedHosts': descriptor.authHosts,
      'cookieDomains': descriptor.cookieDomains,
    };
  }

  static Future<bool> loginGoBack() async {
    try {
      return await _channel.invokeMethod<bool>('loginGoBack') ?? false;
    } catch (_) {
      return false;
    }
  }

  static Future<bool> isSupported() async {
    try {
      final ok = await _channel.invokeMethod<bool>('isSupported') ?? false;
      _supportedCache = ok;
      return ok;
    } catch (_) {
      // 探针失败(原生未接线/异常)=不支持,fail-closed;
      // 再次调用可重探恢复,不永久锁死也不默认放行。
      _supportedCache = false;
      return false;
    }
  }

  /// 建号前判定门(计划期0出口):未实测先实测,不支持明确
  /// 拒绝建号,不等原生 createProfile 才失败。
  static Future<void> requireMultiProfileSupported() async {
    if (_supportedCache == true) return;
    if (!await isSupported()) {
      throw StateError('MULTI_PROFILE_UNSUPPORTED');
    }
  }

  /// 建 profile 并绑定账号:门开+非 gemini+描述符域下发原生。
  static Future<void> create(AccountRecord account) async {
    _requireValidIds(account);
    AccountChannelGate.require(account.channel);
    if (account.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
    if (account.channel == AccountChannel.gemini) throw StateError('GEMINI_AUTOMATION_BLOCKED');
    final descriptor = descriptorForAccount(account);
    if (descriptor == null || descriptor.cookieDomains.isEmpty) {
      throw StateError('CHANNEL_NO_COOKIE_DESCRIPTOR');
    }
    final epoch0 = AccountChannelGate.epoch;
    await requireMultiProfileSupported();
    // 探针在途门翻转:不以旧代际继续建 profile。
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw StateError('PROFILE_CREATE_GATE_FLIPPED');
    }
    final ok = await _channel.invokeMethod<bool>('createProfile', {
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': account.channel.name,
      'domains': descriptor.cookieDomains,
    });
    if (ok != true) throw StateError('PROFILE_CREATE_FAILED');
    // 创建在途门翻转:绑定可能已落盘(幂等,不盲删既有 profile),
    // 但旧代际创建结果不供登录面继续,调用方须重开流程。
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      throw StateError('PROFILE_CREATE_GATE_FLIPPED');
    }
  }

  /// 删除须带账号绑定核实(原生侧);关门状态下也必须能清理,故不查门。
  static Future<bool> delete(String profileId, String accountId) async {
    if (!isValidAccountId(profileId) || !isValidAccountId(accountId)) {
      throw ArgumentError('ACCOUNT_ID_INVALID');
    }
    return await _channel.invokeMethod<bool>('deleteProfile', {'profileId': profileId, 'accountId': accountId}) ??
        false;
  }

  /// 列表门控:只列本账号绑定 profile,门关不列,不暴露全部 profile 名。
  static Future<List<String>> list(AccountRecord account) async {
    _requireValidIds(account);
    AccountChannelGate.require(account.channel);
    if (account.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
    final epoch0 = AccountChannelGate.epoch;
    final result = (await _channel.invokeListMethod<String>('listProfiles', {
          'profileId': account.profileId,
          'accountId': account.id,
          'channel': account.channel.name,
        })) ??
        const <String>[];
    // 列表在途门翻转/origin 撤销:旧代际结果不供数。
    _requireEgressEpochAfter(account, epoch0, 'PROFILE_LIST_GATE_FLIPPED');
    // 只回本账号 profileId,不透传原生可能多回的他人 profile 名。
    return result.where((p) => p == account.profileId).toList();
  }

  /// 删除核实三态:bound=绑定存在,absent=确不存在,
  /// unboundOrMismatch=存在但绑定不符/无绑定(不得当已清)。
  static Future<ProfileExistence> exists(AccountRecord account) async {
    _requireValidIds(account);
    final v = await _channel.invokeMethod<String>('existsProfile', {
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': account.channel.name,
    });
    return switch (v) {
      'bound' => ProfileExistence.bound,
      'absent' => ProfileExistence.absent,
      _ => ProfileExistence.unboundOrMismatch,
    };
  }

  /// 删号三处清理的 profile 一处钩子:先销毁 login/DOM 活面,
  /// 再删 profile,最后 exists 复读 absent 才回 true。
  /// 关门状态下也必须能清理,故不查门;任一步未确认回 false,
  /// 协调方不得据此删 store 元数据报完整删除。
  static Future<bool> deleteProfileVerified(AccountRecord account) async {
    _requireValidIds(account);
    var ok = await destroyWebViewScope('login', account.id);
    ok = await destroyWebViewScope('dom', account.id) && ok;
    // 原生删 profile 前已销毁全部活面并退避重试 in-use;
    // Dart 侧再兜一轮:销毁结算与 Chromium profile 释放
    // 脱节时等一等重毁重删,不把 in-use 原文抛给用户。
    for (var attempt = 0; attempt < 4; attempt++) {
      if (await exists(account) == ProfileExistence.absent) break;
      try {
        await delete(account.profileId, account.id);
        break;
      } on PlatformException catch (e) {
        final inUse = e.code == 'PROFILE_IN_USE' ||
            (e.message ?? '').contains('in-use');
        if (!inUse) rethrow;
        if (attempt == 3) {
          throw StateError('登录页还没完全关闭,稍等几秒再删一次');
        }
        await destroyWebViewScope('login', account.id);
        await destroyWebViewScope('dom', account.id);
        await Future<void>.delayed(Duration(milliseconds: 500 << attempt));
      }
    }
    return ok && await exists(account) == ProfileExistence.absent;
  }

  /// 门开+账号渠道匹配+URL 域在描述符白名单内时,原生捕获 cookie
  /// 加密落盘,只回掩码;vault 存标记不存原始 cookie。
  static final _capturesInFlight = <String>{};

  static Future<String> captureCookieToVault({
    required AccountRecord account,
    required String url,
    required AccountVault vault,
    AccountStore? store,
  }) async {
    // 同账号并发捕获互斥:两路标记/回滚互删会串代际证据。
    if (!_capturesInFlight.add(account.id)) {
      throw StateError('COOKIE_CAPTURE_IN_FLIGHT');
    }
    try {
      return await _captureCookieToVaultInner(
          account: account, url: url, vault: vault, store: store);
    } finally {
      _capturesInFlight.remove(account.id);
    }
  }

  static Future<String> _captureCookieToVaultInner({
    required AccountRecord account,
    required String url,
    required AccountVault vault,
    AccountStore? store,
  }) async {
    // capture epoch 入口冻结:全程任一步门翻转(关后重开 epoch
    // 已变也算)/origin 撤销,掩码与标记一律不落地。
    final epoch0 = _gateEpoch;
    void requireCaptureEpoch() {
      if (AccountChannelGate.epoch != epoch0 ||
          !AccountChannelGate.allows(account.channel) ||
          (account.channel == AccountChannel.custom &&
              !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
        throw StateError('COOKIE_CAPTURE_GATE_FLIPPED');
      }
    }
    // 新鲜重读:传 store 时以落盘记录为准判启用/忙/冷却/额度,
    // 过期快照不得绕捕获白名单;绑定不符直接拒绝。
    if (store != null) {
      final fresh = (await store.list()).where((a) => a.id == account.id).firstOrNull;
      if (fresh == null || fresh.channel != account.channel || fresh.profileId != account.profileId) {
        throw StateError('COOKIE_CAPTURE_BINDING_MISMATCH');
      }
      account = fresh;
    }
    // 捕获步白名单:仅流程含 captureCookie 的渠道可捕获
    // (协议四渠道+DOM 三渠道);dot/gemini 手动,一律拒绝。
    if (!const {
      AccountChannel.muse,
      AccountChannel.hark,
      AccountChannel.cue,
      AccountChannel.xiaodou,
      AccountChannel.instinct,
      AccountChannel.grok,
      AccountChannel.custom,
    }.contains(account.channel)) {
      throw StateError('COOKIE_CAPTURE_NOT_IN_FLOW:${account.channel.name}');
    }
    _requireValidIds(account);
    _requireNoProxy(account);
    AccountChannelGate.require(account.channel);
    if (account.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
    requireCaptureEpoch();
    // 捕获白名单(H1):登录确认发生在启用前,故禁用+未认证、
    // 禁用+needsAuth(重新登录)必须可捕获;启用中正常/额度警告
    // 可刷新捕获。忙碌一律拒绝;启用态冷却/耗尽拒绝(停号不撞)。
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final loginCapture = !account.enabled; // 停用态可重登/刷新捕获,启用态另查
    final refreshCapture =
        account.enabled &&
        account.authenticated &&
        !account.needsAuth &&
        account.cooldownUntilMs <= nowMs &&
        account.quotaUsedPercent != null &&
        !account.quotaStale(nowMs) &&
        AntiBanPolicy.validQuotaSource(account) &&
        account.quotaUsedPercent! < 100;
    if (account.busyUntilMs > nowMs || (!loginCapture && !refreshCapture)) {
      throw StateError('COOKIE_CAPTURE_BLOCKED');
    }
    final descriptor = descriptorForAccount(account);
    if (descriptor == null || descriptor.cookieDomains.isEmpty) {
      throw StateError('CHANNEL_NO_COOKIE_DESCRIPTOR');
    }
    final uri = Uri.tryParse(url);
    final host = uri?.host.toLowerCase() ?? '';
    final inDomain = descriptor.cookieDomains.any((d) => host == d); // 精确主机,子域通配不认
    // origin 精确结算:custom 捕获 URL 的 origin(主机+端口)须与
    // opt-in origin 逐字一致,同主机异端口不认;其余渠道只认
    // 443/无端口。带端口站点以其 origin URL 捕获,不堵死。
    final urlOrigin = uri == null
        ? null
        : 'https://$host${uri.hasPort && uri.port != 443 ? ':${uri.port}' : ''}';
    final originOk = account.channel == AccountChannel.custom
        ? urlOrigin == account.customSiteOrigin
        : uri != null && (!uri.hasPort || uri.port == 443);
    // URL 畸形变体:反斜杠/空白/控制字符在 Dart 与原生/WebView
    // 解析可能分叉,一律拒绝;下发原生只用规范 origin URL,
    // 路径/query/fragment 不参与 cookie 捕获域结算。
    final urlMalformed = url.contains('\\') ||
        _authorityPercentEncoded(url) ||
        url.runes.any((r) => r <= 0x20 || r == 0x7F);
    if (uri == null ||
        urlMalformed ||
        uri.scheme != 'https' ||
        uri.userInfo.isNotEmpty ||
        !originOk ||
        !inDomain) {
      throw StateError('COOKIE_URL_DOMAIN_MISMATCH');
    }
    requireCaptureEpoch();
    final mask = await _channel.invokeMethod<String>('captureCookies', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'url': '$urlOrigin/',
      'channel': account.channel.name,
      'accountId': account.id,
    });
    // 捕获在途门翻转/origin 撤销:掩码不落标记,不复活已撤销面。
    requireCaptureEpoch();
    // H2:掩码须为原生 ****+last4 形态;空白/超长/疑似原始
    // cookie 一律不写标记、不置认证(防真值进 vault 标记)。
    if (mask == null ||
        !RegExp(r'^\*\*\*\*[^\s]{0,4}$').hasMatch(mask)) {
      throw StateError('COOKIE_CAPTURE_EMPTY:未捕获到登录 cookie,请完成登录后再确认');
    }
    // 捕获在途账号状态变化(启用/忙碌/authEpoch/绑定)复查:
    // 入口新鲜快照不得覆盖在途停号/发送状态写标记。
    if (store != null) {
      final fresh = (await store.list()).where((a) => a.id == account.id).firstOrNull;
      if (fresh == null ||
          fresh.channel != account.channel ||
          fresh.profileId != account.profileId ||
          fresh.authEpoch != account.authEpoch ||
          fresh.enabled != account.enabled ||
          fresh.busyUntilMs > DateTime.now().millisecondsSinceEpoch) {
        throw StateError('COOKIE_CAPTURE_STATE_CHANGED');
      }
      account = fresh;
      requireCaptureEpoch();
    }
    if (await exists(account) != ProfileExistence.bound) {
      throw StateError('COOKIE_CAPTURE_BINDING_LOST');
    }
    requireCaptureEpoch();
    final marker = jsonEncode({'v':2,'channel':account.channel.name,'profileId':account.profileId,'domain':descriptor.cookieDomain,'mask':mask,'capturedMs':DateTime.now().millisecondsSinceEpoch,'authEpoch':account.authEpoch,'gateEpoch':epoch0});
    if (store != null) {
      // 标记写进 store 锁复查 authEpoch:封号前在途捕获不复活。
      await store.writeCaptureMarker(account, marker, account.authEpoch);
    } else {
      await vault.put(account.id, 'cookie:${descriptor.cookieDomain}', marker);
      final reread = await vault.get(account.id, 'cookie:${descriptor.cookieDomain}');
      if (reread != marker) {
        await vault.deleteKind(account.id, 'cookie:${descriptor.cookieDomain}');
        throw StateError('COOKIE_CAPTURE_VERIFY_FAILED');
      }
    }
    // 标记落盘期间门翻转:删标记回滚,不留旧代际捕获证据。
    try {
      requireCaptureEpoch();
    } catch (_) {
      try { await vault.deleteKind(account.id, 'cookie:${descriptor.cookieDomain}'); } catch (_) {}
      rethrow;
    }
    return mask;
  }

  /// Hark 协议请求(cookie 安全路径):cookie 只在原生侧解密并注入
  /// 请求头,Dart 永不接触真值;原生只许 app.hark.com 白名单路径。
  /// 返回 (status, body)。门关/非 hark 直接抛,不发请求。
  static Future<(int, String)> harkRequest(
    AccountRecord account, {
    required String method,
    required String path,
    Map<String, String> query = const {},
    String? body,
  }) async {
    if (account.channel != AccountChannel.hark) throw StateError('HARK_ONLY');
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(AccountChannel.hark);
    ChannelFlow.requireVerifiedSend(account);
    // 方法/路径形态预拒:只许 GET/POST 站内绝对路径,绝对 URL/
    // 反斜杠/控制/.. 段不下发原生赌白名单(原生仍逐跳复验)。
    if ((method != 'GET' && method != 'POST') ||
        !path.startsWith('/') ||
        path.contains('\\') ||
        path.contains('://') ||
        path.split('/').contains('..') ||
        path.runes.any((r) => r <= 0x20 || r == 0x7F) ||
        query.entries.any((e) =>
            e.key.runes.any((r) => r <= 0x20 || r == 0x7F) ||
            e.value.runes.any((r) => r < 0x20 || r == 0x7F))) {
      throw StateError('PRE_HARK_REQUEST_REJECTED');
    }
    final epoch0 = _requireEgressEpoch(account, 'PRE_HARK_GATE_CLOSED');
    final r = await _channel.invokeMapMethod<String, Object?>('harkRequest', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': 'hark',
      'method': method,
      'path': path,
      'query': query,
      'body': body,
    });
    _requireEgressEpochAfter(account, epoch0, 'POST_HARK_GATE_FLIPPED_UNKNOWN');
    if (r == null) throw StateError('POST_HARK_NATIVE_NO_RESPONSE');
    final status = r['status'];
    final respBody = r['body'];
    if (status is! num ||
        status != status.roundToDouble() ||
        status < 100 ||
        status > 599 ||
        respBody is! String) {
      throw StateError('POST_HARK_PROTOCOL_MALFORMED');
    }
    return (status.toInt(), respBody);
  }

  /// Cue 协议一轮(cookie/token 安全路径):RPC 选会话+Socket.IO WS
  /// 全程原生,cookie/token 只在原生解密注入,Dart 只收 WS 文本帧。
  /// 原生错误码带阶段前缀(PRE_/POST_/CUE_NEEDS_AUTH)供三态判定。
  static Future<({String sessionUid, List<String> frames})> cueSend(
    AccountRecord account, {
    required String prompt,
    required String msgId,
    required int sentAtMs,
  }) async {
    if (account.channel != AccountChannel.cue) throw StateError('CUE_ONLY');
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(AccountChannel.cue);
    ChannelFlow.requireVerifiedSend(account);
    if (prompt.trim().isEmpty ||
        prompt.length > 65536 ||
        msgId.isEmpty ||
        msgId.length > 128 ||
        msgId.runes.any((r) => r < 0x21 || r > 0x7E) ||
        sentAtMs <= 0) {
      throw StateError('PRE_CUE_REQUEST_REJECTED');
    }
    final epoch0 = _requireEgressEpoch(account, 'PRE_CUE_GATE_CLOSED');
    final r = await _channel.invokeMapMethod<String, Object?>('cueSend', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': 'cue',
      'prompt': prompt,
      'msgId': msgId,
      'sentAtMs': sentAtMs,
      'timezone': (account.timezone == null || account.timezone!.isEmpty) ? 'Asia/Shanghai' : account.timezone,
    });
    _requireEgressEpochAfter(account, epoch0, 'POST_CUE_GATE_FLIPPED_UNKNOWN');
    if (r == null) throw StateError('POST_CUE_NATIVE_NO_RESPONSE');
    final sessionUid = r['sessionUid'];
    final frames = r['frames'];
    if (sessionUid is! String ||
        frames is! List ||
        frames.any((e) => e is! String)) {
      throw StateError('POST_CUE_PROTOCOL_MALFORMED');
    }
    return (sessionUid: sessionUid, frames: frames.cast<String>());
  }

  /// 小豆协议一轮(cookie 安全路径):recent_conv+completion SSE
  /// 全程原生,cookie 只在原生解密注入,Dart 只收 SSE 事件。
  /// 原生错误码带阶段前缀(PRE_/POST_/XIAODOU_NEEDS_AUTH)供三态判定。
  static Future<({String conversationId, List<(String, String)> events})> xiaodouSend(
    AccountRecord account, {
    required String prompt,
    required bool clearContext,
  }) async {
    if (account.channel != AccountChannel.xiaodou) throw StateError('XIAODOU_ONLY');
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(AccountChannel.xiaodou);
    ChannelFlow.requireVerifiedSend(account);
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw StateError('PRE_XIAODOU_REQUEST_REJECTED');
    }
    final epoch0 = _requireEgressEpoch(account, 'PRE_XIAODOU_GATE_CLOSED');
    final r = await _channel.invokeMapMethod<String, Object?>('xiaodouSend', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': 'xiaodou',
      'prompt': prompt,
      'clearContext': clearContext,
    });
    _requireEgressEpochAfter(
        account, epoch0, 'POST_XIAODOU_GATE_FLIPPED_UNKNOWN');
    if (r == null) throw StateError('POST_XIAODOU_NATIVE_NO_RESPONSE');
    final conversationId = r['conversationId'];
    final rawEvents = r['events'];
    if (conversationId is! String || rawEvents is! List) {
      throw StateError('POST_XIAODOU_PROTOCOL_MALFORMED');
    }
    final events = <(String, String)>[];
    for (final e in rawEvents) {
      if (e is! List || e.length < 2 || e[0] is! String || e[1] is! String) {
        throw StateError('POST_XIAODOU_PROTOCOL_MALFORMED');
      }
      events.add((e[0] as String, e[1] as String));
    }
    return (conversationId: conversationId, events: events);
  }

  /// Muse 协议一轮(cookie/token 安全路径):auth/check ->
  /// wake/lease-vm/token/notary -> Noise WS -> subscribe/stream
  /// 全程原生,cookie/token 只在原生解密注入,Dart 只收事件行与
  /// sentinel 审批 JSON。原生错误码带阶段前缀
  /// (PRE_/PRE_CVM/POST_/MUSE_NEEDS_AUTH)供三态与 CVM 回退判定。
  static Future<({List<String> lines, String? approvalJson})> museSend(
    AccountRecord account, {
    required String prompt,
    required String nodeId,
  }) async {
    if (account.channel != AccountChannel.muse) throw StateError('MUSE_ONLY');
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(AccountChannel.muse);
    ChannelFlow.requireVerifiedSend(account);
    // UA 注入防线:原生对 CRLF/超长 UA 是静默丢弃(指纹与登录面
    // 不一致反增风控),Dart 先拒发;CRLF/控制/非 ASCII/首尾
    // 空白/纯空白 UA 一律 PRE 拒绝,不下发原生请求头。
    final ua = account.userAgent;
    if (prompt.trim().isEmpty ||
        prompt.length > 65536 ||
        nodeId.isEmpty ||
        nodeId.length > 128 ||
        nodeId.runes.any((r) => r < 0x21 || r > 0x7E) ||
        (ua != null &&
            ua.isNotEmpty &&
            (ua.length > 512 ||
                ua != ua.trim() ||
                ua.runes.any((r) => r < 0x20 || r == 0x7F || r > 0x7E)))) {
      throw StateError('PRE_MUSE_REQUEST_REJECTED');
    }
    final epoch0 = _requireEgressEpoch(account, 'PRE_MUSE_GATE_CLOSED');
    final r = await _channel.invokeMapMethod<String, Object?>('museSend', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': 'muse',
      'prompt': prompt,
      'nodeId': nodeId,
      'userAgent': (ua == null || ua.isEmpty) ? null : ua,
    });
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(AccountChannel.muse)) {
      throw StateError('POST_MUSE_GATE_FLIPPED_UNKNOWN');
    }
    if (r == null) throw StateError('POST_MUSE_NATIVE_NO_RESPONSE');
    final rawLines = r['lines'];
    if (rawLines is! List || rawLines.any((e) => e is! String)) {
      throw StateError('POST_MUSE_PROTOCOL_LINES_MALFORMED');
    }
    final approvalJson = r['approvalJson'];
    if (approvalJson != null && approvalJson is! String) {
      throw StateError('POST_MUSE_PROTOCOL_APPROVAL_MALFORMED');
    }
    return (lines: rawLines.cast<String>(), approvalJson: approvalJson as String?);
  }

  /// DOM 发送一轮(custom/instinct/grok):原生独占 profile 无头
  /// WebView 内填 composer 并发送,cookie 不出 profile,Dart 只收
  /// 回复文本。原生错误码带阶段前缀(PRE_/POST_/DOM_NEEDS_AUTH)。
  static Future<String> domSend(AccountRecord account, {required String prompt}) async {
    if (!const {AccountChannel.custom, AccountChannel.instinct, AccountChannel.grok}.contains(account.channel)) {
      throw StateError('DOM_CHANNEL_ONLY');
    }
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(account.channel);
    ChannelFlow.requireVerifiedSend(account);
    if (account.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(account.customSiteOrigin);
    if (prompt.trim().isEmpty || prompt.length > 262144) {
      throw StateError('PRE_DOM_REQUEST_REJECTED');
    }
    final descriptor = descriptorForAccount(account);
    if (descriptor == null || descriptor.loginUrl.isEmpty || descriptor.authHosts.isEmpty) {
      throw StateError('CHANNEL_NO_LOGIN_DESCRIPTOR');
    }
    final epoch0 = _gateEpoch;
    // 旧 DOM 面销毁未确认:发送前先结算重试一轮,确认后才登记
    // 新面;仍未确认 fail-closed,不与活旧面并发同 epoch 卡死。
    if (_hasUnconfirmedDestroy('dom', account.id) &&
        !await destroyWebViewScope('dom', account.id)) {
      throw StateError('WEBVIEW_DESTROY_UNCONFIRMED');
    }
    final scope = _registerScope('dom', account);
    final String? r;
    try {
      r = await _channel.invokeMethod<String>('domSend', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': account.channel.name,
      'loginUrl': descriptor.loginUrl,
      // DOM 流量不放行 IdP:authHosts 含登录 OAuth 公共 IdP,
      // domSend 只传渠道认证域(与原生 expectedHosts 精确集一致)。
      'allowedHosts': descriptor.authHosts
          .where((h) => !const {'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com'}.contains(h))
          .toList(),
      'prompt': prompt,
      'composerSelectors': domComposerSelectors,
      'sendButtonSelectors': domSendButtonSelectors,
      'stopButtonSelectors': domStopButtonSelectors,
        'assistantSelectors': domAssistantSelectors,
      });
    } catch (_) {
      // 异常路径原生面可能仍活:只摘自身登记并跟踪销毁,失败
      // 留 failed 登记可重试,不因 Dart 摘登记冒充已销毁。
      if (identical(_scopes[_scopeKey('dom', account.id)], scope)) {
        _scopes.remove(_scopeKey('dom', account.id));
      }
      await _trackDestroy(scope);
      rethrow;
    }
    // 成功返回后跟踪销毁确认墓碑:原生 teardown 未确认时重试
    // 销毁,仍失败留 failed 登记并按已提交未知抛,不冒充干净
    // 让新 scope 与活旧面并发。只摘自身登记,不摘翻转后新 scope。
    if (identical(_scopes[_scopeKey('dom', account.id)], scope)) {
      _scopes.remove(_scopeKey('dom', account.id));
      if (!await _trackDestroy(scope)) {
        throw StateError('POST_DOM_DESTROY_UNCONFIRMED');
      }
    }
    if (AccountChannelGate.epoch != epoch0 ||
        !AccountChannelGate.allows(account.channel) ||
        (account.channel == AccountChannel.custom &&
            !AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) {
      // 门翻转/origin 同 epoch 撤销期间 DOM 结果按未知已提交
      // 处理,不当成功供数(WS/DOM 门不盲于 origin 撤销)。
      throw StateError('POST_DOM_GATE_FLIPPED_UNKNOWN');
    }
    if (r == null) throw StateError('DOM_NATIVE_NO_RESPONSE');
    // 裸 WAF/验证码墙面不当成功:短文本恰为墙面词/弱 WAF 短语,
    // 或整段 JSON/标量结构停号(cf_ray:null、"request blocked"
    // 标量等),按已提交停号抛,不当回复供数。长回复正文谈及
    // 不误杀(仅 <300 字整段墙面/整段 JSON 分类)。
    final trimmed = r.trim();
    if (trimmed.length < 300) {
      final low = trimmed.toLowerCase().replaceAll(RegExp(r'[_\-]+'), ' ');
      final bare = low.replaceAll(RegExp(r'[^a-z0-9 ]'), ' ')
          .replaceAll(RegExp(r'\s+'), ' ').trim();
      if (const {'captcha','need verify','needs verify','verification required','human verification','verify you are human'}.contains(bare) ||
          trimmed.contains('请完成验证码') || trimmed.contains('人机验证')) {
        throw StateError('POST_DOM_CAPTCHA');
      }
      if (const {'waf','blocked','challenge','firewall','cloudflare','cf ray','ray id','just a moment','just moment','attention required','challenge platform','request blocked','blocked by','security check','web application firewall'}.contains(bare) ||
          low.contains('just a moment') || low.contains('just moment') ||
          low.contains('attention required') || low.contains('challenge platform') ||
          low.contains('cf ray') || low.contains('request blocked') ||
          low.contains('blocked by') || low.contains('security check') ||
          low.contains('web application firewall')) {
        throw StateError('POST_DOM_WAF_BLOCKED');
      }
      if (const {'quota','quota exceeded','quota exhausted','quota not done','insufficient quota'}.contains(bare)) {
        throw StateError('POST_DOM_QUOTA_EXCEEDED');
      }
      if (const {'login required','needs auth','needs login','sign in required','captcha not solved','quota not done'}.contains(bare)) {
        throw StateError(bare.contains('quota')
            ? 'POST_DOM_QUOTA_EXCEEDED'
            : bare.contains('captcha')
                ? 'POST_DOM_CAPTCHA'
                : 'POST_DOM_LOGIN_WALL');
      }
    }
    try {
      jsonDecode(trimmed);
      final kind = ChannelFlow.classifyResponse(200, trimmed);
      if (kind != ChannelErrorKind.unknown &&
          kind != ChannelErrorKind.network) {
        throw StateError(switch (kind) {
          ChannelErrorKind.captcha => 'POST_DOM_CAPTCHA',
          ChannelErrorKind.riskControl => 'POST_DOM_WAF_BLOCKED',
          ChannelErrorKind.quotaExhausted => 'POST_DOM_QUOTA_EXCEEDED',
          ChannelErrorKind.rateLimited => 'POST_DOM_HTTP_429',
          ChannelErrorKind.banned => 'POST_DOM_BANNED',
          ChannelErrorKind.auth => 'POST_DOM_LOGIN_WALL',
          _ => 'POST_DOM_PROTOCOL',
        });
      }
    } on StateError {
      rethrow;
    } catch (_) {}
    return r;
  }

  /// 额度抓取(cue/xiaodou):cookie 只在原生解密注入,Dart 只收
  /// 额度 JSON。auth 失效原生抛 NEEDS_AUTH。
  static Future<String> quotaFetch(AccountRecord account) async {
    if (!const {AccountChannel.cue, AccountChannel.xiaodou}.contains(account.channel)) {
      throw StateError('QUOTA_CHANNEL_ONLY');
    }
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(account.channel);
    ChannelFlow.requireVerifiedSend(account);
    final epoch0 = _requireEgressEpoch(account, 'PRE_QUOTA_GATE_CLOSED');
    final r = await _channel.invokeMethod<String>('quotaFetch', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': account.channel.name,
    });
    _requireEgressEpochAfter(account, epoch0, 'QUOTA_GATE_FLIPPED');
    if (r == null || r.trim().isEmpty) {
      throw StateError('QUOTA_NATIVE_NO_RESPONSE');
    }
    return r;
  }

  /// 小豆轮询回退:原生拉 recent_conv,Dart 只收消息 JSON 解析。
  static Future<List<Map<String, dynamic>>> xiaodouRecent(
    AccountRecord account, {
    required int limit,
  }) async {
    if (account.channel != AccountChannel.xiaodou) throw StateError('XIAODOU_ONLY');
    _requireNoProxy(account);
    _requireValidIds(account);
    AccountChannelGate.require(AccountChannel.xiaodou);
    ChannelFlow.requireVerifiedSend(account);
    if (limit < 1 || limit > 100) {
      throw StateError('PRE_XIAODOU_RECENT_REJECTED');
    }
    final epoch0 = _requireEgressEpoch(account, 'PRE_XIAODOU_GATE_CLOSED');
    final r = await _channel.invokeListMethod<Object?>('xiaodouRecent', {'gateEpoch': epoch0,
      'profileId': account.profileId,
      'accountId': account.id,
      'channel': 'xiaodou',
      'limit': limit,
    });
    _requireEgressEpochAfter(account, epoch0, 'XIAODOU_RECENT_GATE_FLIPPED');
    // null/畸形条目不冒充空列表:轮询空回复与协议损坏须分开,
    // 否则上层把损坏当未回复继续等/误判。
    if (r == null || r.any((e) => e is! Map)) {
      throw StateError('XIAODOU_RECENT_PROTOCOL_MALFORMED');
    }
    return [for (final e in r) (e as Map).cast<String, dynamic>()];
  }
}
