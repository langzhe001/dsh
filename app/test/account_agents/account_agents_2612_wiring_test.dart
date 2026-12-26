// 2.6.12 接线:执行器注册表 selectable、external 成员解析、
// 登录面参数门控、额度板门关不供数。
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _account({bool enabled = true, bool authenticated = true}) => AccountRecord(
  id: 'acct-1',
  channel: AccountChannel.hark,
  label: 'hark小号',
  profileId: 'profile-1',
  enabled: enabled,
  authenticated: authenticated,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 30,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  final now = DateTime.now().millisecondsSinceEpoch;

  test('externalApi/dshBackend 未注册不可选,注册后可选且可派发', () async {
    var members = AccountRegistry.fromExternalMembers([
      (id: 'api-1', kind: MemberKind.externalApi, label: 'API'),
      (id: 'dsh-1', kind: MemberKind.dshBackend, label: 'DSH'),
    ]);
    expect(members.every((m) => !m.selectable(now)), isTrue);
    expect(Orchestrator.resolveTargets(members, now), isEmpty);

    MemberExecutorRegistry.register(
      MemberExecutor(id: 'api-1', kind: MemberKind.externalApi, send: (p, {reservation}) async => 'echo:$p'),
    );
    addTearDown(() => MemberExecutorRegistry.unregister('api-1', MemberKind.externalApi));
    members = AccountRegistry.fromExternalMembers([
      (id: 'api-1', kind: MemberKind.externalApi, label: 'API'),
      (id: 'dsh-1', kind: MemberKind.dshBackend, label: 'DSH'),
    ]);
    expect(members[0].selectable(now), isTrue);
    expect(members[1].selectable(now), isFalse);
    final targets = Orchestrator.resolveTargets(members, now);
    expect(targets.map((t) => t.id), ['api-1']);
    expect(targets.single.reservation, isNull);
    expect(await MemberExecutorRegistry.dispatch('api-1', MemberKind.externalApi, 'hi'), 'echo:hi');
  });

  test('账号成员:门关不可选,门开+执行器注册可选', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    var member = AccountRegistry.fromAccounts([_account()]).single;
    expect(member.selectable(now), isFalse);
    expect(() => AccountProfileStoreBridge.loginViewParams(_account()), throwsA(isA<AccountGateClosedException>()));
    expect(QuotaBoard.board([_account()]).single, isNull);

    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 1),
    );
    member = AccountRegistry.fromAccounts([_account()]).single;
    expect(member.executorReady, isFalse);
    expect(member.selectable(now), isFalse);

    MemberExecutorRegistry.register(
      MemberExecutor(id: 'acct-1', kind: MemberKind.accountChannel, send: (p, {reservation}) async => p),
    );
    addTearDown(() => MemberExecutorRegistry.unregister('acct-1', MemberKind.accountChannel));
    member = AccountRegistry.fromAccounts([_account()]).single;
    expect(member.selectable(now), isTrue);
    final params = AccountProfileStoreBridge.loginViewParams(_account());
    expect(params['profileId'], 'profile-1');
    expect(params['allowedHosts'], ['app.hark.com', 'hark.com', 'accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com']);
    expect(params['cookieDomains'], ['app.hark.com']);
    expect(AccountProfileStoreBridge.webViewBound, isTrue);
    expect(QuotaBoard.board([_account()]).single?.usedPercent, 30);
  });

  test('gemini 登录面参数拒绝', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.gemini}, loaded: true, epoch: 2),
    );
    final gemini = AccountRecord(
      id: 'g-1',
      channel: AccountChannel.gemini,
      label: 'gemini',
      profileId: 'profile-g',
      createdMs: 1,
    );
    expect(() => AccountProfileStoreBridge.loginViewParams(gemini), throwsStateError);
  });
}
