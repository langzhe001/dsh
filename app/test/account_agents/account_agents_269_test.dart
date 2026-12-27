import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord rec(String id, {int lastUsed = 0, int quota = 10, String label = 'a'}) => AccountRecord(
  id: id,
  channel: AccountChannel.muse,
  label: label,
  profileId: 'p-$id',
  enabled: true,
  authenticated: true,
  quotaUsedPercent: quota,
  quotaUpdatedMs: 1000000,
  lastUsedMs: lastUsed,
  riskAcknowledgedMs: 1,
  createdMs: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;
  setUp(
    () => AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.muse, AccountChannel.custom},
        loaded: true,
        epoch: 9,
      ),
    ),
  );

  test('negative: private custom origins rejected, per-origin gate', () {
    for (final o in [
      'https://127.0.0.1',
      'https://10.0.0.1',
      'https://192.168.1.1',
      'https://172.16.0.1',
      'https://169.254.1.1',
      'https://localhost',
      'https://foo.local',
      'https://2130706433',
    ]) {
      expect(AccountStore.validCustomOrigin(o), isFalse, reason: o);
    }
    expect(AccountStore.validCustomOrigin('https://example.com'), isTrue);
    expect(AccountChannelGate.allowsCustomOrigin('https://example.com'), isFalse);
  });

  test('negative: quota ctor clamp, duplicate full-field conflict, interval', () {
    expect(QuotaWindow(usedPercent: 250).usedPercent, 100);
    expect(rec('a', quota: -5).quotaUsedPercent, 0);
    // 同 id 任一字段冲突整组排除
    expect(AntiBanPolicy.pick([rec('a'), rec('a', label: 'b')], now, channel: AccountChannel.muse), isNull);
    // 最小间隔未到不选
    expect(AntiBanPolicy.pick([rec('a', lastUsed: now - 100)], now, channel: AccountChannel.muse), isNull);
    expect(AntiBanPolicy.pick([rec('a', lastUsed: now - 10000)], now, channel: AccountChannel.muse)?.id, 'a');
  });

  test('negative: upsert transition guard producers only', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    expect(() => store.upsert(rec('a')), throwsStateError);
    final seeded = await store.seedForTest(
      rec('a').copyWith(enabled: false, authenticated: false, riskAcknowledgedMs: 0),
    );
    expect(() => store.upsert(seeded.copyWith(authenticated: true)), throwsStateError);
    final acked = await store.acknowledgeRisk(seeded, 5);
    expect(acked.riskAcknowledgedMs, 5);
  });

  test('negative: approval alias never auto, corrupt audit recovery', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.approval_audit.v1': 'not-json',
      'account_agents.approval_pending.v1': '[{bad',
    });
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs, auditOptIn: true);
    await q.loadAudit(); // 不抛,损坏键隔离
    expect(prefs.getString('account_agents.approval_audit.v1'), isNull);
    // 2.6.38 新规格:pending 损坏隔离期 enqueue 拒绝,防重写抹掉损坏副本。
    expect(
      await q.enqueue(
        ApprovalRequest(
          id: 'x1',
          accountId: 'a',
          toolId: 'wire',
          args: {'pwd': 's'},
          summary: 's',
          expiryMs: now + 1000,
          autoApproveAllowed: true,
        ),
      ),
      isFalse,
    );
    expect(await q.tryAutoApprove('x1', nowMs: now), ApprovalOutcome.invalid);
    // 哈希绑精确键名新规:pwd/password 是不同参数,不得同哈希串批。
    expect(ApprovalRequest.computeArgsHash({'pwd': 's'}), isNot(ApprovalRequest.computeArgsHash({'password': 's'})));
  });

  test('negative: capture whitelist blocks needsAuth via startBlock', () {
    final blocked = rec('a').copyWith(enabled: false, authenticated: false, needsAuth: true);
    expect(ChannelFlow.startBlock(blocked, now), ChannelStartBlock.needsAuth);
  });
}
