// 注册表(期1c):六套现有 provider 面只读聚合展示/选号,聚合≠可发送;
// 账号通道成员来自 AccountStore。发送靠编排器成员执行器(期2),
// 执行器未就绪的成员 selectable 恒 false,不冒充接通。
import 'dart:async';

import 'package:flutter/foundation.dart' show kDebugMode, visibleForTesting;

import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../executors/member_executors.dart';
import '../webview/account_profiles.dart';

enum MemberKind { accountChannel, externalApi, dshBackend, hiveSeat }

class RegistryMember {
  // 封构造:成员只能由 AccountRegistry.fromAccounts 产出,
  // executorReady 无从伪造(测试缝除外)。
  const RegistryMember._({
    required this.id,
    required this.kind,
    required this.label,
    this.channel,
    this.account,
    this.executorReady = false,
  });
  final String id;
  final MemberKind kind;
  final String label;
  final AccountChannel? channel;
  final AccountRecord? account;

  /// 该成员的发送执行器是否已建成并联调;默认 false(fail-closed)。
  final bool executorReady;

  @visibleForTesting
  factory RegistryMember.forTest({
    required String id,
    required MemberKind kind,
    required String label,
    AccountChannel? channel,
    AccountRecord? account,
    bool executorReady = false,
  }) => RegistryMember._(
    id: id,
    kind: kind,
    label: label,
    channel: channel,
    account: account,
    executorReady: kDebugMode && executorReady,
  );

  /// 当前是否可被编排器选用,账号侧全查:执行器就绪+门开+
  /// 渠道与账号匹配+成员 id 与账号 id 一致+抗封可用
  /// (启用/风险确认/认证/非忙/非冷却/额度未耗尽)。
  /// gemini 仅手动浏览,永不自动化选用。
  bool selectable(int nowMs) =>
      // externalApi/dshBackend:执行器注册表核实就绪即可选(无账号门);
      // hiveSeat 永不自动化选用。
      (kind == MemberKind.externalApi || kind == MemberKind.dshBackend
      ? executorReady
      : kind == MemberKind.accountChannel &&
            executorReady &&
            channel != null &&
            channel != AccountChannel.gemini &&
            channel != AccountChannel.dot &&
            account != null &&
            account!.id == id &&
            account!.channel == channel &&
            account!.authSource == AuthSource.verified &&
            account!.authCookieExact &&
            // Muse 额度未知/>=85 不可选(无抓取源,未知按50%估
            // 放行派发后才拒是假安全);须人工确认额度后才可选。
            (channel != AccountChannel.muse ||
                (account!.quotaUsedPercent != null &&
                    account!.quotaUsedPercent! < AntiBanPolicy.quotaWarnPercent)) &&
            (channel != AccountChannel.custom ||
                (AccountStore.validCustomOrigin(account!.customSiteOrigin) &&
                    AccountChannelGate.allowsCustomOrigin(account!.customSiteOrigin))) &&
            AccountChannelGate.allows(channel!) &&
            !account!.hasProxy &&
            !AntiBanPolicy.isQuotaBusy(id) &&
            !AntiBanPolicy.isReserved(id, nowMs) &&
            !AntiBanPolicy.hasReservationForChannel(channel!) &&
            !AntiBanPolicy.isQuotaBusyChannel(channel!) &&
            !AntiBanPolicy.hasUnresolvedSendPhase(channel!) &&
            AntiBanPolicy.validQuotaSource(account!) &&
            AntiBanPolicy.usable(account!, nowMs));
}

abstract final class AccountRegistry {
  /// executorReady 只认执行器注册表核实+WebView 已绑定;
  /// executorReadyIds 为旧签名保留,调用方声称就绪不作数。
  static List<RegistryMember> fromAccounts(List<AccountRecord> accounts, {Set<String> executorReadyIds = const {}}) {
    // 同 id 重复账号只取首个:重复成员会让编排重复派发同一账号。
    final seen = <String>{};
    return [
    for (final a in accounts)
      if (isValidAccountId(a.id) && seen.add(a.id))
        RegistryMember._(
          id: a.id,
          kind: MemberKind.accountChannel,
          label: a.label,
          channel: a.channel,
          account: a,
          executorReady:
              AccountProfileStoreBridge.webViewBound && MemberExecutorRegistry.isReady(a.id, MemberKind.accountChannel),
        ),
    ];
  }

  /// externalApi/dshBackend 成员:executorReady 只认注册表核实,
  /// 调用方声称不作数。entries=(id,kind,label),kind 限两类。
  static List<RegistryMember> fromExternalMembers(List<({String id, MemberKind kind, String label})> entries) {
    final seen = <String>{};
    bool validLabel(String label) =>
        label.isNotEmpty &&
        label.length <= 128 &&
        !label.contains(RegExp(r'[\x00-\x1f\x7f]'));
    return [
    for (final e in entries)
      if ((e.kind == MemberKind.externalApi || e.kind == MemberKind.dshBackend) &&
          isValidAccountId(e.id) &&
          validLabel(e.label) &&
          seen.add(e.id))
        RegistryMember._(
          id: e.id,
          kind: e.kind,
          label: e.label,
          executorReady: MemberExecutorRegistry.isReady(e.id, e.kind),
        ),
    ];
  }
}

// ---- 期1 provider 契约(计划 §3 registry 行):listAccounts/connect/
// send/subscribe/getStatus + 能力描述符(审批/额度/登录/代理)。
// 契约只定面不冒充接通:描述符默认保守(none/manual/未接线),
// 渠道逐批接入时才声明更高能力;开关默认全关,connect/send/
// subscribe 门关一律拒,只有本地元数据 listAccounts/getStatus 可读。

/// 审批能力:none=无审批面(默认);inbox=工具/发送审批进收件箱(期2+)。
enum ApprovalCapability { none, inbox }

/// 额度能力:unknown=查不到按未知;manual=人工确认;fetched=接口抓取。
enum QuotaCapability { unknown, manual, fetched }

/// 登录能力:webviewProfile=隔离 profile 登录;customSite=用户声明站点;
/// manualBrowse=仅手动浏览,永不自动化(gemini)。
enum LoginCapability { webviewProfile, customSite, manualBrowse }

/// 代理能力:unsupported;bindableNotWired=可绑定存储但发送未接线
/// (hasProxy 账号 selectable 恒 false,现状);bindable=绑定已接线。
enum ProxyCapability { unsupported, bindableNotWired, bindable }

class ProviderCapabilityDescriptor {
  const ProviderCapabilityDescriptor({
    required this.channel,
    this.approval = ApprovalCapability.none,
    this.quota = QuotaCapability.manual,
    this.login = LoginCapability.webviewProfile,
    this.proxy = ProxyCapability.bindableNotWired,
    this.experimental = true,
    this.supportsOnAccepted = false,
  });
  final AccountChannel channel;
  final ApprovalCapability approval;
  final QuotaCapability quota;
  final LoginCapability login;
  final ProxyCapability proxy;
  final bool experimental;

  /// 期4a:onAccepted 受理回调是否已接线。默认 false
  /// fail-closed;仅受理点可观测且已接线的渠道(hark/cue/muse/xiaodou)
  /// 声明 true,未实现渠道带 onAccepted 派发一律拒绝,
  /// 不降级为无受理保证的普通发送。
  final bool supportsOnAccepted;

  bool get manualOnly => login == LoginCapability.manualBrowse;
}

/// 现有渠道默认描述符:额度 fetched 仅 cue/xiaodou(与 store 额度
/// 来源默认一致);gemini 仅手动浏览;custom 用户站点;审批全 none
/// 待期2 收件箱接线后逐渠道声明;代理全 bindableNotWired 待期1
/// 绑定契约接线(另一切片)后升级,不得提前声明 bindable。
const defaultCapabilityDescriptors = <AccountChannel, ProviderCapabilityDescriptor>{
  AccountChannel.muse: ProviderCapabilityDescriptor(
    channel: AccountChannel.muse,
    supportsOnAccepted: true,
  ),
  AccountChannel.hark: ProviderCapabilityDescriptor(
    channel: AccountChannel.hark,
    supportsOnAccepted: true,
  ),
  AccountChannel.cue: ProviderCapabilityDescriptor(
    channel: AccountChannel.cue,
    quota: QuotaCapability.fetched,
    supportsOnAccepted: true,
  ),
  AccountChannel.xiaodou: ProviderCapabilityDescriptor(
    channel: AccountChannel.xiaodou,
    quota: QuotaCapability.fetched,
    supportsOnAccepted: true,
  ),
  AccountChannel.dot: ProviderCapabilityDescriptor(channel: AccountChannel.dot),
  AccountChannel.custom: ProviderCapabilityDescriptor(
    channel: AccountChannel.custom,
    login: LoginCapability.customSite,
  ),
  AccountChannel.gemini: ProviderCapabilityDescriptor(
    channel: AccountChannel.gemini,
    quota: QuotaCapability.unknown,
    login: LoginCapability.manualBrowse,
    proxy: ProxyCapability.unsupported,
  ),
  AccountChannel.instinct: ProviderCapabilityDescriptor(channel: AccountChannel.instinct),
  AccountChannel.grok: ProviderCapabilityDescriptor(channel: AccountChannel.grok),
};

enum ProviderConnectionState {
  /// 门关(默认):零请求零轮询。
  gateClosed,

  /// 门开但无可选账号(无账号/未认证/执行器未就绪等)。
  unavailable,

  /// 门开且至少一账号当前可选。
  ready,

  /// 全部账号 needsAuth,只能人工重新登录恢复,不自动换号掩盖。
  needsAuth,
}

class AccountProviderStatus {
  const AccountProviderStatus({
    required this.channel,
    required this.state,
    required this.accountCount,
    required this.selectableCount,
    required this.gateEpoch,
  });
  final AccountChannel channel;
  final ProviderConnectionState state;
  final int accountCount;
  final int selectableCount;
  final int gateEpoch;
  bool get gateOpen => state != ProviderConnectionState.gateClosed;
}

enum AccountProviderEventKind { statusChanged, gateClosed }

class AccountProviderEvent {
  const AccountProviderEvent({
    required this.channel,
    required this.kind,
    required this.gateEpoch,
  });
  final AccountChannel channel;
  final AccountProviderEventKind kind;
  final int gateEpoch;
}

/// 渠道 provider 契约。实现方义务:connect/send/subscribe 先查门
/// (requireAt request),门关抛 AccountGateClosedException 且零出站;
/// send 未接线抛错不静默降级;subscribe 门翻转即发 gateClosed 并关流。
abstract interface class AccountChannelProvider {
  AccountChannel get channel;
  ProviderCapabilityDescriptor get capability;
  Future<List<AccountRecord>> listAccounts();
  Future<AccountProviderStatus> connect();
  Future<String> send(String accountId, String prompt);
  Stream<AccountProviderEvent> subscribe();
  Future<AccountProviderStatus> getStatus();
}

/// 可选 onAccepted 发送面(期4a):与基础契约并存,不打挂
/// 既有 provider 实现;未实现此面的 provider 带 onAccepted
/// 派发由注册表 fail-closed 拒绝。实现方义务:onAccepted
/// 在平台确认受理时恰一次 await(落盘 accepted),受理后
/// 失败只报 submitted/no-reply 不重发;确知未受理不触发。
abstract interface class AcceptedSendProvider {
  Future<String> sendWithAccepted(
    String accountId,
    String prompt, {
    required OnAccepted onAccepted,
  });
}

/// store 后端默认 provider:账号来自 AccountStore,发送经成员执行器
/// 注册表派发(未注册执行器如实抛 EXECUTOR_NOT_REGISTERED,不冒充)。
/// connect 不发网络请求:只核门+账号可选性,协议连接由渠道层在
/// send 时建立(期2 首渠道起逐渠道覆写)。
/// 永不自动化发送的渠道(硬名单,不看描述符声明):
/// gemini 仅手动浏览,dot 按 D-3 降级手动。
bool _neverAutomated(AccountChannel c) =>
    c == AccountChannel.gemini || c == AccountChannel.dot;

class StoreAccountChannelProvider implements AccountChannelProvider, AcceptedSendProvider {
  StoreAccountChannelProvider(this.channel, this._store, {ProviderCapabilityDescriptor? capability})
    : capability = capability ?? defaultCapabilityDescriptors[channel]!;
  @override
  final AccountChannel channel;
  final AccountStore _store;
  @override
  final ProviderCapabilityDescriptor capability;

  @override
  Future<List<AccountRecord>> listAccounts() async =>
      [for (final a in await _store.list()) if (a.channel == channel) a];

  @override
  Future<AccountProviderStatus> getStatus() async {
    final accounts = await listAccounts();
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final selectable = AccountRegistry.fromAccounts(accounts)
        .where((m) => m.selectable(nowMs))
        .length;
    final state = !AccountChannelGate.allows(channel)
        ? ProviderConnectionState.gateClosed
        : selectable > 0
        ? ProviderConnectionState.ready
        : accounts.isNotEmpty && accounts.every((a) => a.needsAuth)
        ? ProviderConnectionState.needsAuth
        : ProviderConnectionState.unavailable;
    return AccountProviderStatus(
      channel: channel,
      state: state,
      accountCount: accounts.length,
      selectableCount: selectable,
      gateEpoch: AccountChannelGate.epoch,
    );
  }

  @override
  Future<AccountProviderStatus> connect() async {
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    if (capability.manualOnly || channel == AccountChannel.gemini) {
      throw StateError('PROVIDER_MANUAL_ONLY:${channel.name}');
    }
    return getStatus();
  }

  /// 发送前账号静态资格(与 selectable 同口径,除执行器就绪/
  /// 预留/在飞——那些归派发层,此处查会误杀已预留的正当派发):
  /// 直调 provider.send 不得绕过未认证/配代理/额度未知等门。
  void _requireEligible(AccountRecord account) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final ok =
        account.channel == channel &&
        account.authSource == AuthSource.verified &&
        account.authCookieExact &&
        !account.hasProxy &&
        (channel != AccountChannel.muse ||
            (account.quotaUsedPercent != null &&
                account.quotaUsedPercent! < AntiBanPolicy.quotaWarnPercent)) &&
        (channel != AccountChannel.custom ||
            (AccountStore.validCustomOrigin(account.customSiteOrigin) &&
                AccountChannelGate.allowsCustomOrigin(account.customSiteOrigin))) &&
        AntiBanPolicy.validQuotaSource(account) &&
        AntiBanPolicy.usable(account, nowMs);
    if (!ok) throw StateError('ACCOUNT_NOT_ELIGIBLE:${account.id}');
  }

  @override
  Future<String> send(String accountId, String prompt) async {
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    final epoch0 = AccountChannelGate.epoch;
    if (capability.manualOnly || _neverAutomated(channel)) {
      throw StateError('PROVIDER_MANUAL_ONLY:${channel.name}');
    }
    if (!isValidAccountId(accountId)) throw ArgumentError('ACCOUNT_ID_INVALID');
    final account = (await listAccounts()).where((a) => a.id == accountId).firstOrNull;
    if (account == null) throw StateError('ACCOUNT_NOT_FOUND:$accountId');
    _requireEligible(account);
    if (channel == AccountChannel.custom) {
      AccountChannelGate.requireAt(
        GateInterceptionPoint.request,
        channel,
        targetOrigin: account.customSiteOrigin,
      );
    }
    // 账号核查 await 期间门翻转:派发(出站)前 epoch 复查拒发
    // (与 sendWithAccepted 同口径,普通 send 曾缺此复查)。
    AccountChannelGate.requireEpoch(channel, epoch0);
    // 执行器未注册如实抛错;抗封预留归编排器,此处不二次占号。
    return MemberExecutorRegistry.dispatch(
      accountId,
      MemberKind.accountChannel,
      prompt,
      channel: channel,
    );
  }

  @override
  Future<String> sendWithAccepted(
    String accountId,
    String prompt, {
    required OnAccepted onAccepted,
  }) async {
    // 门关优先(默认全关零出站),且捕获 epoch 供派发前复查。
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    final epoch0 = AccountChannelGate.epoch;
    if (capability.manualOnly || _neverAutomated(channel)) {
      throw StateError('PROVIDER_MANUAL_ONLY:${channel.name}');
    }
    // 未接线渠道 fail-closed:发送前拒绝,不降级普通 send。
    // 硬白名单:伪造描述符声明 supportsOnAccepted 也不放行
    // 未接线渠道,hark/cue/muse/xiaodou 受理点已接线(dot 未接线)。
    if ((channel != AccountChannel.hark &&
            channel != AccountChannel.cue &&
            channel != AccountChannel.muse &&
            channel != AccountChannel.xiaodou) ||
        !capability.supportsOnAccepted) {
      throw StateError('PROVIDER_ON_ACCEPTED_UNSUPPORTED:${channel.name}');
    }
    if (!isValidAccountId(accountId)) throw ArgumentError('ACCOUNT_ID_INVALID');
    final account = (await listAccounts()).where((a) => a.id == accountId).firstOrNull;
    if (account == null) throw StateError('ACCOUNT_NOT_FOUND:$accountId');
    _requireEligible(account);
    if (channel == AccountChannel.custom) {
      AccountChannelGate.requireAt(
        GateInterceptionPoint.request,
        channel,
        targetOrigin: account.customSiteOrigin,
      );
    }
    // 账号核查 await 期间门翻转:派发(出站)前 epoch 复查拒发。
    AccountChannelGate.requireEpoch(channel, epoch0);
    // 执行器未注册/未实现 onAccepted 由执行器注册表如实
    // 抛错(EXECUTOR_NOT_REGISTERED/EXECUTOR_ON_ACCEPTED_
    // UNSUPPORTED),此处不二次占号、不降级。
    return MemberExecutorRegistry.dispatch(
      accountId,
      MemberKind.accountChannel,
      prompt,
      channel: channel,
      onAccepted: onAccepted,
    );
  }

  @override
  Stream<AccountProviderEvent> subscribe() {
    if (!AccountChannelGate.allows(channel)) {
      return Stream.error(AccountGateClosedException(channel));
    }
    late StreamController<AccountProviderEvent> controller;
    void onFlip(AccountChannel c, int oldEpoch, int newEpoch, bool stillAllowed) {
      if (c != channel || controller.isClosed) return;
      controller.add(AccountProviderEvent(
        channel: channel,
        kind: stillAllowed
            ? AccountProviderEventKind.statusChanged
            : AccountProviderEventKind.gateClosed,
        gateEpoch: newEpoch,
      ));
      if (!stillAllowed) controller.close();
    }

    controller = StreamController<AccountProviderEvent>(
      onListen: () {
        AccountChannelGate.addFlipListener(onFlip);
        // allows 检查与 listen 之间门已关:立即报错关流,
        // 不留一条永远沉默的订阅冒充已连接。
        if (!AccountChannelGate.allows(channel)) {
          controller.addError(AccountGateClosedException(channel));
          controller.close();
        }
      },
      onCancel: () => AccountChannelGate.removeFlipListener(onFlip),
    );
    return controller.stream;
  }
}

/// provider 注册表:每渠道至多一个 provider,重复注册拒绝;
/// 未注册渠道 capability 回默认描述符,connect/send/subscribe
/// 门关先拒(默认全关优先于未注册),门开未注册如实抛错。
abstract final class AccountProviderRegistry {
  static final _providers = <AccountChannel, AccountChannelProvider>{};

  static void register(AccountChannelProvider provider) {
    if (_providers.containsKey(provider.channel)) {
      throw StateError('PROVIDER_ALREADY_REGISTERED:${provider.channel.name}');
    }
    if (provider.capability.channel != provider.channel) {
      throw ArgumentError('PROVIDER_CAPABILITY_CHANNEL_MISMATCH');
    }
    // 能力天花板:注册方不得声明超过默认描述符的能力
    // (伪造 supportsOnAccepted/quota fetched/proxy bindable/
    // approval inbox,或把 gemini 改成非 manualOnly)。
    // 只许同等或降级声明;真接线时先改默认表再注册。
    final cap = provider.capability;
    final def = defaultCapabilityDescriptors[provider.channel]!;
    final exceeds =
        (cap.supportsOnAccepted && !def.supportsOnAccepted) ||
        (cap.quota == QuotaCapability.fetched &&
            def.quota != QuotaCapability.fetched) ||
        (cap.proxy == ProxyCapability.bindable &&
            def.proxy != ProxyCapability.bindable) ||
        (cap.approval == ApprovalCapability.inbox &&
            def.approval != ApprovalCapability.inbox) ||
        cap.login != def.login;
    if (exceeds) {
      throw ArgumentError('PROVIDER_CAPABILITY_EXCEEDS_DEFAULT');
    }
    _providers[provider.channel] = provider;
  }

  static void unregister(AccountChannel channel) => _providers.remove(channel);

  @visibleForTesting
  static void clearForTest() {
    if (!kDebugMode) return;
    _providers.clear();
  }

  static AccountChannelProvider? providerFor(AccountChannel channel) => _providers[channel];

  static ProviderCapabilityDescriptor capabilityFor(AccountChannel channel) =>
      _providers[channel]?.capability ?? defaultCapabilityDescriptors[channel]!;

  static AccountChannelProvider _requireProvider(AccountChannel channel) {
    final p = _providers[channel];
    if (p == null) throw StateError('PROVIDER_NOT_REGISTERED:${channel.name}');
    return p;
  }

  static Future<List<AccountRecord>> listAccounts(AccountChannel channel) =>
      _requireProvider(channel).listAccounts();

  static Future<AccountProviderStatus> connect(AccountChannel channel) async {
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    if (channel == AccountChannel.gemini) {
      throw StateError('PROVIDER_MANUAL_ONLY:${channel.name}');
    }
    return _requireProvider(channel).connect();
  }

  static Future<String> send(AccountChannel channel, String accountId, String prompt) async {
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    if (_neverAutomated(channel)) {
      throw StateError('PROVIDER_MANUAL_ONLY:${channel.name}');
    }
    return _requireProvider(channel).send(accountId, prompt);
  }

  /// 带 onAccepted 派发:门关先拒(默认全关优先于未注册/
  /// 未实现);provider 未实现受理面或能力未声明接线一律
  /// fail-closed,不降级普通 send 冒充幂等派发。
  static Future<String> sendWithAccepted(
    AccountChannel channel,
    String accountId,
    String prompt, {
    required OnAccepted onAccepted,
  }) async {
    AccountChannelGate.requireAt(GateInterceptionPoint.request, channel);
    if ((channel != AccountChannel.hark &&
            channel != AccountChannel.cue &&
            channel != AccountChannel.muse &&
            channel != AccountChannel.xiaodou) ||
        !capabilityFor(channel).supportsOnAccepted) {
      throw StateError('PROVIDER_ON_ACCEPTED_UNSUPPORTED:${channel.name}');
    }
    final provider = _requireProvider(channel);
    if (provider is! AcceptedSendProvider) {
      throw StateError('PROVIDER_ON_ACCEPTED_UNSUPPORTED:${channel.name}');
    }
    return (provider as AcceptedSendProvider)
        .sendWithAccepted(accountId, prompt, onAccepted: onAccepted);
  }

  static Stream<AccountProviderEvent> subscribe(AccountChannel channel) {
    if (!AccountChannelGate.allows(channel)) {
      return Stream.error(AccountGateClosedException(channel));
    }
    return _requireProvider(channel).subscribe();
  }

  static Future<AccountProviderStatus> getStatus(AccountChannel channel) =>
      _requireProvider(channel).getStatus();
}
