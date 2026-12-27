// 注册表(期1c):六套现有 provider 面只读聚合展示/选号,聚合≠可发送;
// 账号通道成员来自 AccountStore。发送靠编排器成员执行器(期2),
// 执行器未就绪的成员 selectable 恒 false,不冒充接通。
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
  static List<RegistryMember> fromAccounts(List<AccountRecord> accounts, {Set<String> executorReadyIds = const {}}) => [
    for (final a in accounts)
      if (isValidAccountId(a.id))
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

  /// externalApi/dshBackend 成员:executorReady 只认注册表核实,
  /// 调用方声称不作数。entries=(id,kind,label),kind 限两类。
  static List<RegistryMember> fromExternalMembers(List<({String id, MemberKind kind, String label})> entries) => [
    for (final e in entries)
      if ((e.kind == MemberKind.externalApi || e.kind == MemberKind.dshBackend) && isValidAccountId(e.id))
        RegistryMember._(
          id: e.id,
          kind: e.kind,
          label: e.label,
          executorReady: MemberExecutorRegistry.isReady(e.id, e.kind),
        ),
  ];
}
