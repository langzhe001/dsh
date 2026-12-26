// 注册表(期1c):六套现有 provider 面只读聚合展示/选号,聚合≠可发送;
// 账号通道成员来自 AccountStore。发送靠编排器成员执行器(期2),
// 执行器未就绪的成员 selectable 恒 false,不冒充接通。
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';

enum MemberKind { accountChannel, externalApi, dshBackend, hiveSeat }

class RegistryMember {
  const RegistryMember({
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

  /// 当前是否可被编排器选用,账号侧全查:执行器就绪+门开+
  /// 渠道与账号匹配+成员 id 与账号 id 一致+抗封可用
  /// (启用/风险确认/认证/非忙/非冷却/额度未耗尽)。
  /// gemini 仅手动浏览,永不自动化选用。
  bool selectable(int nowMs) =>
      kind == MemberKind.accountChannel &&
      executorReady &&
      channel != null &&
      channel != AccountChannel.gemini &&
      account != null &&
      account!.id == id &&
      account!.channel == channel &&
      AccountChannelGate.allows(channel!) &&
      AntiBanPolicy.usable(account!, nowMs);
}

abstract final class AccountRegistry {
  static List<RegistryMember> fromAccounts(List<AccountRecord> accounts, {Set<String> executorReadyIds = const {}}) => [
    for (final a in accounts)
      RegistryMember(
        id: a.id,
        kind: MemberKind.accountChannel,
        label: a.label,
        channel: a.channel,
        account: a,
        executorReady: executorReadyIds.contains(a.id),
      ),
  ];
}
