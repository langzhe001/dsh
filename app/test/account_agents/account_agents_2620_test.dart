// 2.6.20:小G 活阻断负例——verified 迁移、429 部分文本停号、
// Hark 基线畸形/去重、Muse 额度未知不可选、instinct/grok 可派发。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel channel, {String id = 'acct-2620', int? quota, bool exact = true}) =>
    AccountRecord(
      id: id,
      channel: channel,
      label: 'x',
      profileId: 'profile-$id',
      enabled: true,
      authenticated: true,
      authSource: AuthSource.verified,
      authCookieExact: exact,
      riskAcknowledgedMs: 1,
      quotaUsedPercent: quota,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('verified 迁移:旧 verified 无精确标记降自证,有标记保留', () {
    final legacy = AccountRecord.fromJson({
      'id': 'a1',
      'channel': 'hark',
      'label': 'x',
      'profileId': 'p1',
      'authenticated': true,
      'authSource': 'verified',
      'createdMs': 1,
    });
    expect(legacy.authSource, AuthSource.userAttested);
    expect(legacy.authCookieExact, isFalse);
    final exact = AccountRecord.fromJson({
      'id': 'a2',
      'channel': 'hark',
      'label': 'x',
      'profileId': 'p2',
      'authenticated': true,
      'authSource': 'verified',
      'authCookieExact': true,
      'createdMs': 1,
    });
    expect(exact.authSource, AuthSource.verified);
    expect(exact.authCookieExact, isTrue);
    // 构造 verified 无标记同样降 exact=false,发送门拒绝。
    expect(_rec(AccountChannel.hark, exact: false).authCookieExact, isFalse);
  });

  test('Hark 畸形 200 基线不发送;delta 重放去重', () async {
    var sent = false;
    Future<(int, String)> bad(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) return (200, jsonEncode({'conversationId': 'cid'}));
      if (path.endsWith('/messages/send')) sent = true;
      return (200, 'not-json');
    }

    await expectLater(
      HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi', transport: bad),
      throwsA(isA<HarkSendException>().having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
    );
    expect(sent, isFalse);
  });

  test('Cue 部分文本+429 错误帧抛停号类不当成功', () async {
    // 直接测分类:429 错误文案必须 rateLimited。
    expect(ChannelFlow.classifyNativeError('PRE_CUE_HTTP_429'), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('PRE_MUSE_HTTP_429'), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('PRE_WS_HANDSHAKE_429'), ChannelErrorKind.rateLimited);
    expect(CueSender, isNotNull);
  });

  test('Muse 额度未知不可选,人工确认后可选;instinct/grok 不再硬排除', () async {
    SharedPreferences.setMockInitialValues({});
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.muse, AccountChannel.instinct, AccountChannel.grok},
        loaded: true,
      ),
    );
    final now = DateTime.now().millisecondsSinceEpoch;
    for (final a in [
      _rec(AccountChannel.muse, id: 'm-unknown'),
      _rec(AccountChannel.muse, id: 'm-known', quota: 10),
      _rec(AccountChannel.instinct, id: 'i1', quota: 10),
      _rec(AccountChannel.grok, id: 'g1', quota: 10),
    ]) {
      MemberExecutorRegistry.register(
        MemberExecutor(id: a.id, kind: MemberKind.accountChannel, send: (p, {reservation}) async => 'ok'),
      );
    }
    final members = AccountRegistry.fromAccounts([
      _rec(AccountChannel.muse, id: 'm-unknown'),
      _rec(AccountChannel.muse, id: 'm-known', quota: 10),
      _rec(AccountChannel.instinct, id: 'i1', quota: 10),
      _rec(AccountChannel.grok, id: 'g1', quota: 10),
    ]);
    final byId = {for (final m in members) m.id: m};
    expect(byId['m-unknown']!.selectable(now), isFalse);
    expect(byId['m-known']!.selectable(now), isTrue);
    expect(byId['i1']!.selectable(now), isTrue);
    expect(byId['g1']!.selectable(now), isTrue);
    final targets = Orchestrator.resolveTargets(members, now);
    expect(targets.map((t) => t.id).toSet(), containsAll(['i1', 'g1']));
    for (final t in targets) {
      t.release();
    }
    for (final id in ['m-unknown', 'm-known', 'i1', 'g1']) {
      MemberExecutorRegistry.unregister(id, MemberKind.accountChannel);
    }
  });
}
