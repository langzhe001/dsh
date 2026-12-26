// 社区与作者服务的开关:总开关 + 每项服务一个分开关,全部默认关闭。
// 只有总开关与对应分开关同时打开,服务才允许连接作者域名。

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'network_log.dart';

/// 一项可单独开关的社区/作者服务。
enum CommunityService { market, workshop, share, remoteServer, updateMirror }

const _masterKey = 'community_master';

String _keyFor(CommunityService service) => switch (service) {
  CommunityService.market => 'community_market',
  CommunityService.workshop => 'community_workshop',
  CommunityService.share => 'community_share',
  CommunityService.remoteServer => 'community_remote_server',
  CommunityService.updateMirror => 'community_update_mirror',
};

/// 开关状态。默认全关;[loaded] 为存储值已读入。
class CommunityServices {
  const CommunityServices({
    this.master = false,
    this.market = false,
    this.workshop = false,
    this.share = false,
    this.remoteServer = false,
    this.updateMirror = false,
    this.loaded = false,
  });

  /// 总开关:关时所有服务停用,分开关值保留。
  final bool master;
  final bool market;
  final bool workshop;
  final bool share;
  final bool remoteServer;
  final bool updateMirror;

  /// 存储值已读入(此前显示默认值全关)。
  final bool loaded;

  /// [service] 的分开关值(不看总开关)。
  bool flag(CommunityService service) => switch (service) {
    CommunityService.market => market,
    CommunityService.workshop => workshop,
    CommunityService.share => share,
    CommunityService.remoteServer => remoteServer,
    CommunityService.updateMirror => updateMirror,
  };

  /// [service] 是否允许运行:总开关与分开关同时打开。
  bool allows(CommunityService service) => master && flag(service);

  CommunityServices copyWith({
    bool? master,
    bool? market,
    bool? workshop,
    bool? share,
    bool? remoteServer,
    bool? updateMirror,
    bool? loaded,
  }) => CommunityServices(
    master: master ?? this.master,
    market: market ?? this.market,
    workshop: workshop ?? this.workshop,
    share: share ?? this.share,
    remoteServer: remoteServer ?? this.remoteServer,
    updateMirror: updateMirror ?? this.updateMirror,
    loaded: loaded ?? this.loaded,
  );

  CommunityServices _withFlag(CommunityService service, bool value) => switch (service) {
    CommunityService.market => copyWith(market: value),
    CommunityService.workshop => copyWith(workshop: value),
    CommunityService.share => copyWith(share: value),
    CommunityService.remoteServer => copyWith(remoteServer: value),
    CommunityService.updateMirror => copyWith(updateMirror: value),
  };

  @override
  bool operator ==(Object other) =>
      other is CommunityServices &&
      other.master == master &&
      other.market == market &&
      other.workshop == workshop &&
      other.share == share &&
      other.remoteServer == remoteServer &&
      other.updateMirror == updateMirror &&
      other.loaded == loaded;

  @override
  int get hashCode => Object.hash(master, market, workshop, share, remoteServer, updateMirror, loaded);
}

class CommunityServicesController extends Notifier<CommunityServices> {
  Future<void>? _loaded;

  /// 存储值读入完成(开关判定前等待,免得开着的用户闪门控错误)。
  Future<void> get ready => _loaded ?? Future<void>.value();

  @override
  CommunityServices build() {
    _loaded = _load();
    return const CommunityServices();
  }

  Future<void> _load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      if (!ref.mounted) return;
      state = CommunityServices(
        master: prefs.getBool(_masterKey) ?? false,
        market: prefs.getBool(_keyFor(CommunityService.market)) ?? false,
        workshop: prefs.getBool(_keyFor(CommunityService.workshop)) ?? false,
        share: prefs.getBool(_keyFor(CommunityService.share)) ?? false,
        remoteServer: prefs.getBool(_keyFor(CommunityService.remoteServer)) ?? false,
        updateMirror: prefs.getBool(_keyFor(CommunityService.updateMirror)) ?? false,
        loaded: true,
      );
      CommunityServicesGate.remember(state);
    } catch (_) {
      // No preferences backend: the defaults (all off), for this run.
      if (ref.mounted) state = state.copyWith(loaded: true);
    }
  }

  /// 等存储值读入后再改再存,免得刚启动的拨动被迟到的加载覆盖,
  /// 也免得用默认值覆盖已存的其它开关。
  Future<void> _save(String key, bool value, CommunityServices Function() next) async {
    await ready;
    if (!ref.mounted) return;
    state = next();
    CommunityServicesGate.remember(state);
    try {
      await (await SharedPreferences.getInstance()).setBool(key, value);
    } catch (_) {
      // Kept for this run only.
    }
  }

  Future<void> setMaster(bool value) => _save(_masterKey, value, () => state.copyWith(master: value));

  Future<void> setService(CommunityService service, bool value) =>
      _save(_keyFor(service), value, () => state._withFlag(service, value));
}

final communityServicesProvider = NotifierProvider<CommunityServicesController, CommunityServices>(
  CommunityServicesController.new,
);

/// [service] 是否允许运行:watch 开关(中途关闭即失效重判定),未加载先等待。
/// 须在 provider 体内同步调用以登记 watch;判定在调用 fetcher 闭包之前做,
/// 免得被门控的打开耗掉「首读可用缓存」额度。缓存也是数据源:关时不读缓存。
Future<bool> communityServiceAllowed(Ref ref, CommunityService service) async {
  // listen 而非 watch+等待:watch 重建会弃掉首个 Future,.future 读者会挂死;
  // listen 在开关翻转时失效重判定,效果同 watch,首读等 loaded 后正常完成。
  ref.listen(communityServicesProvider, (previous, next) {
    if ((previous?.loaded ?? false) && previous?.allows(service) != next.allows(service)) {
      ref.invalidateSelf();
    }
  });
  await ref.read(communityServicesProvider.notifier).ready;
  if (!ref.mounted) return false;
  return ref.read(communityServicesProvider).allows(service);
}

/// 无 Riverpod 上下文处的门控:直接读存储的总开关与分开关,缺省全关。
/// 关时给用户的统一提示。
const communityGateMessage = '社区与作者服务未开启,请到设置「社区与作者服务」打开对应开关';

abstract final class CommunityServicesGate {
  /// Latest state the controller published; preferred over re-reading
  /// preferences so a just-flipped switch is seen immediately.
  static CommunityServices? _memory;

  static void remember(CommunityServices state) => _memory = state;

  /// 作者域名(子域也算)。
  static bool isAuthorHost(String host) =>
      host == 'chimneys.ai' || host.endsWith('.chimneys.ai') || host == 'dshtui.com' || host.endsWith('.dshtui.com') || host == 'r2049.cn' || host.endsWith('.r2049.cn');

  /// 第三方市场目录域名:非作者域名,但同样归市场开关管控。含社区目录的
  /// 全部镜像(jsDelivr 两条 + bruc3van.com),否则主站被拦时镜像仍会拉取。
  static bool isCatalogHost(String host) =>
      host == 'dsh-market-pro.com' ||
      host.endsWith('.dsh-market-pro.com') ||
      host == 'dshfind.com' ||
      host.endsWith('.dshfind.com') ||
      host == 'ccch1mneyyy.github.io' ||
      host == 'fastly.jsdelivr.net' ||
      host == 'cdn.jsdelivr.net' ||
      host == 'bruc3van.com' ||
      host.endsWith('.bruc3van.com');

  /// [url] 归 [service] 管控的域名:作者域名归各服务,第三方目录归市场。
  static bool gatedHost(CommunityService service, String host) =>
      isAuthorHost(host) || (service == CommunityService.market && isCatalogHost(host));

  /// [url] 是受管控域名且 [service] 未开启时为 true,调用方应拒绝发请求。
  /// 每次判定留联网日志(域名/时间/开关归属/放行或拦截)。
  static Future<bool> blocks(CommunityService service, Uri url) async {
    if (!gatedHost(service, url.host)) return false;
    final allowed = await allows(service);
    await NetworkLog.record(url.host, service.name, allowed);
    return !allowed;
  }

  static Future<bool> allows(CommunityService service) async {
    final memory = _memory;
    if (memory != null && memory.loaded) return memory.allows(service);
    try {
      final prefs = await SharedPreferences.getInstance();
      return (prefs.getBool(_masterKey) ?? false) && (prefs.getBool(_keyFor(service)) ?? false);
    } catch (_) {
      return false;
    }
  }
}
