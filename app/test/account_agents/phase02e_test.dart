// Phase2 slice E 负例:Hark 首渠道契约完整性。
// REST+sync/poll 轮询诚实标注(非 SSE)、NeedsAuth 明示不掩盖、
// 门查出站(关门/翻转零续打)、额度未知 fail-closed 不臆造、
// accepted/unknown 不重发、基线失败不发送。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _hark(
  String id, {
  AccountChannel channel = AccountChannel.hark,
  bool needsAuth = false,
  bool hasProxy = false,
  AuthSource authSource = AuthSource.verified,
  bool exact = true,
  int? quota = 10,
  String? quotaSource = 'manual',
  int? quotaUpdatedMs,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x-$id',
  profileId: 'p-$id',
  hasProxy: hasProxy,
  enabled: true,
  authenticated: !needsAuth,
  authSource: needsAuth ? AuthSource.none : authSource,
  authCookieExact: exact && !needsAuth,
  needsAuth: needsAuth,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaSource: quota == null ? null : quotaSource,
  quotaUpdatedMs:
      quotaUpdatedMs ?? DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

var _epoch = 2000;
void _gate({required bool open}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: open,
      channels: open ? const {AccountChannel.hark} : const {},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

Future<AccountStore> _store() async {
  SharedPreferences.setMockInitialValues({});
  final prefs = await SharedPreferences.getInstance();
  return AccountStore(prefs: prefs);
}

String _snapshot(List<Map<String, Object?>> messages) => jsonEncode({
  'frames': [
    jsonEncode({
      'type': 'snapshot',
      'data': {'messages': messages},
    }),
  ],
});

String _replyFrame() => jsonEncode({
  'frames': [
    jsonEncode({
      'type': 'patches',
      'data': [
        {
          'op': 'message_add',
          'value': {
            'id': 'new-reply',
            'role': 'assistant',
            'content': '新回复',
            'isStreaming': false,
          },
        },
      ],
    }),
  ],
});

/// 记录全部出站的假 transport;脚本由 [handler] 按序决定。
class _Recorder {
  _Recorder(this.handler);
  final Future<(int, String)> Function(
    String method,
    String path,
    int callIndex,
  )
  handler;
  final calls = <String>[];
  int get posts => calls.where((c) => c.startsWith('POST')).length;

  Future<(int, String)> call(
    AccountRecord a, {
    required String method,
    required String path,
    Map<String, String> query = const {},
    String? body,
  }) {
    calls.add('$method $path');
    return handler(method, path, calls.length);
  }
}

_Recorder _happy() {
  var polls = 0;
  return _Recorder((method, path, _) async {
    if (path.endsWith('/conversations/main')) {
      return (200, jsonEncode({'conversationId': 'cid-1'}));
    }
    if (path.endsWith('/messages/send')) return (200, '{}');
    polls++;
    return (200, polls == 1 ? _snapshot(const []) : _replyFrame());
  });
}

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() { _gate(open: false); AntiBanPolicy.clearQuarantineForTest(); });
  tearDown(() => _gate(open: false));

  test('contract honesty: REST+polling not SSE, conservative capability', () {
    expect(HarkSender.usesServerSentEvents, isFalse);
    expect(HarkSender.usesPolling, isTrue);
    expect(HarkSender.outboundEndpoints, hasLength(3));
    for (final e in HarkSender.outboundEndpoints) {
      expect(e, contains('app.hark.com/api/'), reason: e);
      expect(e.toLowerCase(), isNot(contains('sse')), reason: e);
      expect(e.toLowerCase(), isNot(contains('stream')), reason: e);
    }
    final cap = HarkSender.capability;
    final registryCap = defaultCapabilityDescriptors[AccountChannel.hark]!;
    expect(cap.channel, AccountChannel.hark);
    expect(cap.approval, ApprovalCapability.none);
    expect(cap.quota, QuotaCapability.manual);
    expect(cap.proxy, ProxyCapability.bindableNotWired);
    expect(cap.experimental, isTrue);
    expect(cap.quota, registryCap.quota);
    expect(cap.approval, registryCap.approval);
    expect(cap.proxy, registryCap.proxy);
    expect(QuotaFetch.supports(AccountChannel.hark), isFalse);
  });

  test('happy path egress shape: main->baseline poll->send->polls only', () async {
    _gate(open: true);
    final rec = _happy();
    final text = await HarkSender.sendOnce(
      _hark('e-happy'),
      'hi',
      transport: rec.call,
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, '新回复');
    expect(rec.calls.first, 'GET /api/conversations/main');
    expect(rec.calls[1], 'GET /api/sync/poll');
    expect(rec.calls[2], 'POST /api/messages/send');
    expect(rec.posts, 1);
    expect(
      rec.calls.skip(3).every((c) => c == 'GET /api/sync/poll'),
      isTrue,
      reason: '${rec.calls}',
    );
  });

  test('gate closed: sendWithAntiBan and production sendOnce zero egress', () async {
    final store = await _store();
    await store.seedForTest(_hark('e-gate'));
    final rec = _happy();
    await expectLater(
      HarkSender.sendWithAntiBan(store, 'e-gate', 'hi', transport: rec.call),
      throwsA(isA<AccountGateClosedException>()),
    );
    expect(rec.calls, isEmpty);
    // 生产默认 transport(原生桥)同样先查门,关门未提交拒发。
    await expectLater(
      HarkSender.sendOnce(_hark('e-gate2'), 'hi'),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.outcome,
          'outcome',
          TurnOutcome.notSubmitted,
        ),
      ),
    );
  });

  test('gate flip after POST: stops polling, unknown, never resends', () async {
    _gate(open: true);
    final store = await _store();
    await store.seedForTest(_hark('e-flip'));
    var polls = 0;
    final rec = _Recorder((method, path, _) async {
      if (path.endsWith('/conversations/main')) {
        return (200, jsonEncode({'conversationId': 'cid-1'}));
      }
      if (path.endsWith('/messages/send')) return (200, '{}');
      polls++;
      if (polls == 1) return (200, _snapshot(const []));
      _gate(open: false); // 已提交后关门:下一阶段复查即停
      return (200, _replyFrame());
    });
    await expectLater(
      HarkSender.sendWithAntiBan(store, 'e-flip', 'hi', transport: rec.call),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.outcome,
          'outcome',
          TurnOutcome.unknown,
        ),
      ),
    );
    expect(rec.posts, 1);
  });

  test('NeedsAuth explicit: no mask, no rotation to healthy sibling', () async {
    _gate(open: true);
    final store = await _store();
    await store.seedForTest(_hark('e-auth', needsAuth: true, quota: null));
    await store.seedForTest(_hark('e-sibling'));
    final rec = _happy();
    await expectLater(
      HarkSender.sendWithAntiBan(store, 'e-auth', 'hi', transport: rec.call),
      throwsA(
        isA<HarkSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted),
      ),
    );
    expect(rec.calls, isEmpty);
    final sibling = (await store.list()).singleWhere((a) => a.id == 'e-sibling');
    expect(sibling.lastUsedMs, 0);
    expect(sibling.authenticated, isTrue);
    // 直调 sendOnce 同样明示 auth、零出站。
    await expectLater(
      HarkSender.sendOnce(
        _hark('e-auth2', needsAuth: true, quota: null),
        'hi',
        transport: rec.call,
      ),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.kind,
          'kind',
          ChannelErrorKind.auth,
        ),
      ),
    );
    expect(rec.calls, isEmpty);
  });

  test('auth expiry: pre-send 401 notSubmitted; post-send 401 submitted, one POST', () async {
    _gate(open: true);
    final pre = _Recorder((method, path, _) async => (401, 'unauthorized'));
    await expectLater(
      HarkSender.sendOnce(
        _hark('e-401pre'),
        'hi',
        transport: pre.call,
        pollInterval: const Duration(milliseconds: 1),
      ),
      throwsA(
        isA<HarkSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted),
      ),
    );
    expect(pre.posts, 0);

    var polls = 0;
    final post = _Recorder((method, path, _) async {
      if (path.endsWith('/conversations/main')) {
        return (200, jsonEncode({'conversationId': 'cid-1'}));
      }
      if (path.endsWith('/messages/send')) return (200, '{}');
      polls++;
      return polls == 1
          ? (200, _snapshot(const []))
          : (401, 'session expired');
    });
    await expectLater(
      HarkSender.sendOnce(
        _hark('e-401post'),
        'hi',
        transport: post.call,
        pollInterval: const Duration(milliseconds: 1),
      ),
      throwsA(
        isA<HarkSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted),
      ),
    );
    expect(post.posts, 1);
  });

  test('direct sendOnce guards: mismatch/proxy/unverified/quota zero egress', () async {
    _gate(open: true);
    final rec = _happy();
    final cases = <String, AccountRecord>{
      'channel mismatch': _hark('e-cue', channel: AccountChannel.cue),
      'proxy not wired': _hark('e-proxy', hasProxy: true),
      'unverified': _hark('e-unv', authSource: AuthSource.userAttested),
      'quota unknown': _hark('e-qnull', quota: null),
      'quota stale': _hark('e-qstale', quotaUpdatedMs: 1),
      'quota forged source': _hark('e-qsrc', quotaSource: 'fetched'),
    };
    for (final e in cases.entries) {
      await expectLater(
        HarkSender.sendOnce(e.value, 'hi', transport: rec.call),
        throwsA(
          isA<HarkSendException>().having(
            (x) => x.outcome,
            'outcome',
            TurnOutcome.notSubmitted,
          ),
        ),
        reason: e.key,
      );
    }
    await expectLater(
      HarkSender.sendOnce(_hark('e-q100', quota: 100), 'hi', transport: rec.call),
      throwsA(
        isA<HarkSendException>().having(
          (x) => x.kind,
          'kind',
          ChannelErrorKind.quotaExhausted,
        ),
      ),
    );
    expect(rec.calls, isEmpty);
  });

  test('quota unknown handling: parse/sync/ensure never fabricate or egress', () async {
    _gate(open: true);
    // 伪造/畸形/巨型载荷对 Hark 一律未知 null。
    expect(
      QuotaFetch.parseUsedPercent(
        AccountChannel.hark,
        jsonEncode({'usedPercent': 0, 'quotaUsedPercent': 0}),
      ),
      isNull,
    );
    expect(QuotaFetch.parseUsedPercent(AccountChannel.hark, 'not json'), isNull);
    expect(
      QuotaFetch.parseUsedPercent(AccountChannel.hark, 'x' * (1024 * 1024 + 1)),
      isNull,
    );

    final store = await _store();
    await store.seedForTest(_hark('e-qmanual', quota: 42));
    await store.seedForTest(_hark('e-qunknown', quota: null));
    var transportCalls = 0;
    Future<String> boom(AccountRecord a) async {
      transportCalls++;
      throw StateError('must not egress');
    }

    // sync 不出站、不清人工额度。
    expect(
      await QuotaFetch.syncQuota(
        store,
        _hark('e-qmanual', quota: 42),
        transport: boom,
      ),
      isNull,
    );
    final manual = (await store.list()).singleWhere((a) => a.id == 'e-qmanual');
    expect(manual.quotaUsedPercent, 42);
    expect(manual.quotaSource, 'manual');
    // ensure 对未知 Hark 不抓取(无接口),未知保持未知。
    expect(
      await QuotaFetch.ensureQuotaForDispatch(
        store,
        _hark('e-qunknown', quota: null),
        transport: boom,
      ),
      isFalse,
    );
    expect(transportCalls, 0);
    final now = DateTime.now().millisecondsSinceEpoch;
    final unknown = _hark('e-qunknown2', quota: null);
    expect(AntiBanPolicy.health(unknown, now), AccountHealth.quotaUnknown);
    expect(
      ChannelFlow.startBlock(unknown, now),
      ChannelStartBlock.quotaUnknown,
    );
    // 发送侧明示额度未知、零出站,不换号掩盖。
    final rec = _happy();
    await expectLater(
      HarkSender.sendWithAntiBan(
        store,
        'e-qunknown',
        'hi',
        transport: rec.call,
      ),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.outcome,
          'outcome',
          TurnOutcome.notSubmitted,
        ),
      ),
    );
    expect(rec.calls, isEmpty);
  });

  test('baseline failure and POST 5xx: no send / no resend', () async {
    _gate(open: true);
    final badBaseline = _Recorder((method, path, _) async {
      if (path.endsWith('/conversations/main')) {
        return (200, jsonEncode({'conversationId': 'cid-1'}));
      }
      return (200, 'not-json');
    });
    await expectLater(
      HarkSender.sendOnce(
        _hark('e-base'),
        'hi',
        transport: badBaseline.call,
        pollInterval: const Duration(milliseconds: 1),
      ),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.outcome,
          'outcome',
          TurnOutcome.notSubmitted,
        ),
      ),
    );
    expect(badBaseline.posts, 0);

    final fivexx = _Recorder((method, path, _) async {
      if (path.endsWith('/conversations/main')) {
        return (200, jsonEncode({'conversationId': 'cid-1'}));
      }
      if (path.endsWith('/messages/send')) return (500, 'boom');
      return (200, _snapshot(const []));
    });
    await expectLater(
      HarkSender.sendOnce(
        _hark('e-5xx'),
        'hi',
        transport: fivexx.call,
        pollInterval: const Duration(milliseconds: 1),
      ),
      throwsA(
        isA<HarkSendException>().having(
          (e) => e.outcome,
          'outcome',
          TurnOutcome.unknown,
        ),
      ),
    );
    expect(fivexx.posts, 1);
  });
}
