// 注册表(期1c):六套现有 provider 面只读聚合展示/选号,聚合≠可发送;
// 账号通道成员来自 AccountStore。发送靠编排器成员执行器(期2)。
import '../gate/account_channel_gate.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';

enum MemberKind { accountChannel, externalApi, dshBackend, hiveSeat }

class RegistryMember {
  const RegistryMember({required this.id, required this.kind, required this.label, this.channel, this.account});
  final String id;
  final MemberKind kind;
  final String label;
  final AccountChannel? channel;
  final AccountRecord? account;

  /// 当前是否可被编排器选用:门开+抗封可用;聚合成员(externalApi 等)
  /// 执行器未建成前不可发送,此处恒 false 防冒充接通。
  bool selectable(int nowMs) =>
      kind == MemberKind.accountChannel &&
      channel != null &&
      AccountChannelGate.allows(channel!) &&
      account != null &&
      AntiBanPolicy.usable(account!, nowMs);
}

abstract final class AccountRegistry {
  static List<RegistryMember> fromAccounts(List<AccountRecord> accounts) => [
    for (final a in accounts)
      RegistryMember(id: a.id, kind: MemberKind.accountChannel, label: a.label, channel: a.channel, account: a),
  ];
}
