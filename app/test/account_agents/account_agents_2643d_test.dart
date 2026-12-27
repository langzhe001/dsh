// 2.6.43d 线D负例:Muse 审批分隔符/camel/percent/全角变体、
// done pending status/布尔标志/finish_reason 截断、文本列表/
// 数字畸形、异 session 污染、审批列表逐项结算、sentinel 终态/
// 429 分类、sendOnce 直调抗风控守卫、相位变体与 details 形态;
// 登录面 capture mask/URL 规范化/并发、MULTI_PROFILE 关闭、
// allowedHosts 门控、museSend UA 注入、销毁交接新登记。
import 'dart:async';
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async =>
      value == null ? map.remove(key) : map[key] = value;
  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord _muse({
  String id = 'muse-2643d',
  int? quota = 10,
  int? quotaMs,
  String? quotaSource = 'manual',
  bool hasProxy = false,
  String? proxyUrl,
  String? userAgent,
  bool enabled = true,
  bool authenticated = true,
  AuthSource authSource = AuthSource.verified,
}) => AccountRecord(
  id: id,
  channel: AccountChannel.muse,
  label: 'm',
  profileId: 'profile-$id',
  enabled: enabled,
  authenticated: authenticated,
  authSource: authSource,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaSource: quotaSource,
  quotaUpdatedMs: quotaMs ?? DateTime.now().millisecondsSinceEpoch,
  hasProxy: hasProxy,
  proxyUrl: proxyUrl,
  userAgent: userAgent,
  createdMs: 1,
);

String _ev(String event, Map<String, dynamic> payload, [Map<String, dynamic> extra = const {}]) =>
    jsonEncode({'event': event, 'session_id': 's1', 'payload': payload, ...extra});

MuseStreamAccumulator _acc(List<String> lines) {
  final a = MuseStreamAccumulator();
  for (final l in lines) {
    a.pushLine(l);
  }
  return a;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dsh/account_profiles');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  // gate setUp/tearDown:sendOnce/桥直调守门,不靠他文件残留
  // 开态;每例开 muse 并复位 MULTI_PROFILE 支持态,例后关门
  // +结算销毁+摘 mock,不污染后续。
  var gateEpoch = 264300;
  setUp(() async {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        master: true,
        channels: const {AccountChannel.muse},
        loaded: true,
        epoch: ++gateEpoch));
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    await AccountProfileStoreBridge.isSupported();
    messenger.setMockMethodCallHandler(channel, null);
  });
  tearDown(() async {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        loaded: true, epoch: ++gateEpoch));
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    await AccountProfileStoreBridge.settlePendingDestroys();
    await AccountProfileStoreBridge.isSupported();
    messenger.setMockMethodCallHandler(channel, null);
  });

  test('D1 审批事件分隔符/camel/percent/全角变体不绕过,否定不误报', () {
    for (final ev in [
      'approval.request', 'approval-request', 'approvalRequest',
      'approval%2Erequest', 'approval%252Erequest', 'approval。request',
      'ＡＰＰＲＯＶＡＬ＿ＲＥＱＵＥＳＴ', 'permission-request',
      'needs-review', 'requires-action', 'sentinel-approval',
      'egress-approval', 'approval_required', 'review_requested',
      'approval.pending', 'approval', 'approval_not_resolved',
    ]) {
      expect(isMuseApprovalEvent(ev), isTrue, reason: ev);
    }
    for (final ev in [
      'approval.status', 'approval.list', 'approval.resolved',
      'approval-approved', 'not_approval_request',
      'approval_not_required', 'no_approval_needed',
      'delta.text_append', 'message.assistant',
    ]) {
      expect(isMuseApprovalEvent(ev), isFalse, reason: ev);
    }
  });

  test('D2 done pending status/布尔标志/finish_reason 截断不冒充成功', () async {
    for (final done in [
      {'status': 'waiting_approval'},
      {'status': 'waitingApproval'},
      {'status': ['awaiting-approval']},
      {'requires_approval': true},
      {'approval_required': 'true'},
      {'needs_approval': 1},
    ]) {
      final a = _acc([
        _ev('delta.text_append', {'text': 'hi'}),
        _ev('delta.message_done', done),
      ]);
      expect(a.hasPendingApproval, isTrue, reason: '$done');
    }
    for (final done in [
      {'finish_reason': 'length'},
      {'finishReason': 'max_tokens'},
      {'stop_reason': 'tool_calls'},
      {'status': 'failed'},
      {'status': 'cancelled'},
    ]) {
      final a = _acc([
        _ev('delta.text_append', {'text': 'hi'}),
        _ev('delta.message_done', done),
      ]);
      expect(a.finished, isFalse, reason: '$done');
    }
    final ok = _acc([
      _ev('delta.text_append', {'text': 'hi'}),
      _ev('delta.message_done', {'finish_reason': 'stop', 'status': 'completed'}),
    ]);
    expect(ok.finished, isTrue);
    expect(ok.hasPendingApproval, isFalse);
    // sendOnce 层:done waiting_approval 带文本仍上报待审批。
    await expectLater(
      MuseSender.sendOnce(_muse(), 'hi', nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async => (
                lines: [
                  _ev('delta.text_append', {'text': 'hi'}),
                  _ev('delta.message_done', {'status': 'waiting_approval'}),
                ],
                approvalJson: null,
              )),
      throwsA(isA<MuseSendException>()
          .having((e) => e.needsApproval, 'needsApproval', isTrue)
          .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
  });

  test('D3 事件名变体/文本列表提取/数字畸形/异 session 污染', () {
    final a = _acc([
      _ev('Delta.Text_Append', {'text': 'hi'}),
      _ev('DELTA-MESSAGE-DONE', {}),
    ]);
    expect(a.text, 'hi');
    expect(a.finished, isTrue);
    final b = _acc([
      _ev('delta.text_append', {'text': [{'text': 'h'}, {'content': 'i'}]}),
      _ev('delta.message_done', {}),
    ]);
    expect(b.text, 'hi');
    final c = _acc([
      _ev('delta.text_append', {'text': 'hi'}),
      _ev('delta.text_append', {'text': 429}),
      _ev('delta.message_done', {}),
    ]);
    expect(c.malformedSentinel, isTrue);
    final d = _acc([
      _ev('delta.text_append', {'text': 'hi'}),
      jsonEncode({'event': 'delta.text_append', 'sessionId': 's2', 'payload': {'text': 'OTHER'}}),
      _ev('delta.message_done', {}),
    ]);
    expect(d.text, 'hi');
    expect(d.malformedSentinel, isTrue);
    // transcript content 字符串形态。
    final e = _acc([
      _ev('delta.message_done', {
        'transcript': {'messages': [{'role': 'assistant', 'content': '答'}]},
      }),
    ]);
    expect(e.text, '答');
  });

  test('D4 审批列表逐项结算:终态清 pending,多 pending 全登记', () {
    final a = _acc([
      _ev('approval.request', {'approval_id': 'a1', 'status': 'pending'}),
      _ev('approval.resolved', {
        'approvals': [{'id': 'a1', 'status': 'approved'}],
      }),
      _ev('delta.text_append', {'text': 'hi'}),
      _ev('delta.message_done', {}),
    ]);
    expect(a.hasPendingApproval, isFalse);
    expect(a.decidedApprovalIds, contains('a1'));
    final b = _acc([
      _ev('approval.request', {
        'approvals': [
          {'id': 'a1', 'status': 'approved'},
          {'id': 'a2', 'status': 'awaiting_approval'},
        ],
      }),
    ]);
    expect(b.pendingApprovalIds, {'a2'});
    expect(b.approvalId, 'a2');
    // 墓碑:已决 id 重放 pending 不复活。
    final c = _acc([
      _ev('approval.request', {'approval_id': 'a1', 'status': 'pending'}),
      _ev('approval.resolved', {'approval_id': 'a1', 'status': 'approved'}),
      _ev('approval.request', {'approval_id': 'a1', 'status': 'pending'}),
    ]);
    expect(c.hasPendingApproval, isFalse);
  });

  test('D5 sentinel 终态-only 不畸形,429 进分类,session 对象 id 不算', () async {
    expect(museApprovalJsonMalformed('[{"id":"a","status":"approved"}]'), isFalse);
    expect(museApprovalJsonMalformed('{"approvals":[{"id":"a","status":"approved"}]}'), isFalse);
    expect(museApprovalJsonMalformed('{"approvals":[],"pending_count":"0"}'), isFalse);
    expect(museApprovalJsonMalformed('{"pending_count":1}'), isTrue);
    expect(firstMuseApprovalId('{"approvals":[{"id":"a","status":"awaiting_approval"}]}'), 'a');
    expect(firstMuseApprovalId('{"session":{"approval_id":"a","status":"active"}}'), isNull);
    expect(museApprovalJsonErrorKind('{"error":{"code":429}}'),
        ChannelErrorKind.rateLimited);
    expect(museApprovalJsonErrorKind('{"approvals":[{"id":"a","status":"pending"}]}'), isNull);
    // sendOnce:sentinel 429 不误报待审批,kind=rateLimited 供冷却。
    await expectLater(
      MuseSender.sendOnce(_muse(), 'hi', nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async => (
                lines: [
                  _ev('delta.text_append', {'text': 'hi'}),
                  _ev('delta.message_done', {}),
                ],
                approvalJson: '{"error":{"code":429}}',
              )),
      throwsA(isA<MuseSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.rateLimited)
          .having((e) => e.needsApproval, 'needsApproval', isFalse)),
    );
    // sentinel 终态-only + 正常回复放行。
    final ok = await MuseSender.sendOnce(_muse(), 'hi', nodeId: 'n1',
        transport: (a, {required prompt, required nodeId}) async => (
              lines: [
                _ev('delta.text_append', {'text': 'hi'}),
                _ev('delta.message_done', {}),
              ],
              approvalJson: '[{"id":"a","status":"approved"}]',
            ));
    expect(ok, 'hi');
  });

  test('D6 sendOnce 直调守卫:额度未知/过期/来源/代理残留/UA/prompt', () async {
    var called = false;
    Future<String> trySend(AccountRecord acc, {String prompt = 'hi', String nodeId = 'n1'}) =>
        MuseSender.sendOnce(acc, prompt, nodeId: nodeId,
            transport: (a, {required prompt, required nodeId}) async {
              called = true;
              return (lines: [_ev('delta.text_append', {'text': 'x'}), _ev('delta.message_done', {})], approvalJson: null);
            });
    final now = DateTime.now().millisecondsSinceEpoch;
    for (final acc in [
      _muse(quota: null, quotaSource: null),
      _muse(quota: 85),
      _muse(quotaMs: now - 25 * 3600 * 1000),
      _muse(quotaSource: 'fetched'),
      _muse(hasProxy: true),
      _muse(proxyUrl: 'http://127.0.0.1:7890'),
      _muse(proxyUrl: '   '),
      _muse(userAgent: 'UA\r\nX-Inject: 1'),
      _muse(userAgent: 'UA\tTab'),
      _muse(userAgent: '中文UA'),
      _muse(userAgent: ' UA'),
    ]) {
      called = false;
      await expectLater(trySend(acc),
          throwsA(isA<MuseSendException>()
              .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)));
      expect(called, isFalse);
    }
    await expectLater(trySend(_muse(), prompt: '  '), throwsA(isA<MuseSendException>()));
    await expectLater(trySend(_muse(), nodeId: 'n 1'), throwsA(isA<MuseSendException>()));
    expect(await trySend(_muse(userAgent: 'Mozilla/5.0 (Linux; Android 14)')), 'x');
  });

  test('D7 相位变体/details 列表形态/CVM 夹带不冒充', () async {
    Future<MuseSendException> fail(Object err) async {
      try {
        await MuseSender.sendOnce(_muse(), 'hi', nodeId: 'n1',
            transport: (a, {required prompt, required nodeId}) async => throw err);
        fail('should throw');
      } on MuseSendException catch (e) {
        return e;
      }
      throw StateError('unreachable');
    }

    expect((await fail(StateError('post-muse-failed'))).outcome, TurnOutcome.submitted);
    expect((await fail(StateError('ＰＯＳＴ＿ＭＵＳＥ＿ＦＡＩＬＥＤ'))).outcome,
        TurnOutcome.submitted);
    expect((await fail(StateError('POST%5FMUSE_FAILED'))).outcome, TurnOutcome.submitted);
    expect((await fail(StateError('pre-lease-failed'))).outcome, TurnOutcome.notSubmitted);
    final cvm = await fail(StateError('pre-cvm-delegation'));
    expect(cvm.cvmFallback, isTrue);
    expect(cvm.outcome, TurnOutcome.notSubmitted);
    final spoof = await fail(StateError('NOT_PRE_CVM_DELEGATION'));
    expect(spoof.cvmFallback, isFalse);
    // details 为 List 行:部分文本证据判已提交。
    final det = await fail(PlatformException(
      code: 'PRE_MUSE_FAILED',
      details: [_ev('delta.text_append', {'text': 'partial'})],
    ));
    expect(det.outcome, TurnOutcome.submitted);
    expect(det.partialText, 'partial');
  });

  test('D8 capture mask 形态/URL 规范化下发/并发互斥', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 26431));
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final acc = _muse(enabled: false, authenticated: false, authSource: AuthSource.none);
    String? maskResult = '****abcd';
    String? capturedUrl;
    var captureCalls = 0;
    final gate = Completer<void>();
    var holdCapture = false;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'existsProfile') return 'bound';
      if (call.method == 'captureCookies') {
        captureCalls++;
        capturedUrl = (call.arguments as Map)['url'] as String;
        if (holdCapture) await gate.future;
        return maskResult;
      }
      return null;
    });
    // 路径/query 不下发,只规范 origin。
    final mask = await AccountProfileStoreBridge.captureCookieToVault(
        account: acc, url: 'https://muse.ai/deep/path?x=1#frag', vault: vault);
    expect(mask, '****abcd');
    expect(capturedUrl, 'https://muse.ai/');
    // 反斜杠/空白 URL 拒绝且不调原生。
    final callsBefore = captureCalls;
    for (final bad in [r'https://muse.ai\@evil.com/', 'https://muse.ai/ ', 'https://muse。ai/']) {
      await expectLater(
          AccountProfileStoreBridge.captureCookieToVault(
              account: acc, url: bad, vault: vault),
          throwsStateError);
    }
    expect(captureCalls, callsBefore);
    // 空白/原始 cookie 形态 mask 不写标记。
    for (final badMask in ['   ', 'session=rawcookievalue', '****abcd\nextra']) {
      maskResult = badMask;
      await expectLater(
          AccountProfileStoreBridge.captureCookieToVault(
              account: _muse(id: 'muse-mask', enabled: false, authenticated: false, authSource: AuthSource.none),
              url: 'https://muse.ai/', vault: vault),
          throwsStateError);
      expect(await vault.has('muse-mask', 'cookie:muse.ai'), isFalse);
    }
    // 并发捕获互斥。
    maskResult = '****wxyz';
    holdCapture = true;
    final first = AccountProfileStoreBridge.captureCookieToVault(
        account: acc, url: 'https://muse.ai/', vault: vault);
    await expectLater(
        AccountProfileStoreBridge.captureCookieToVault(
            account: acc, url: 'https://muse.ai/', vault: vault),
        throwsStateError);
    gate.complete();
    expect(await first, '****wxyz');
  });

  test('D9 MULTI_PROFILE 不支持关闭登录面,allowedHosts 门控', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 26432));
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'isSupported') return false;
      return true;
    });
    expect(await AccountProfileStoreBridge.isSupported(), isFalse);
    expect(() => AccountProfileStoreBridge.loginViewParams(_muse()), throwsStateError);
    await expectLater(AccountProfileStoreBridge.create(_muse()), throwsStateError);
    // 恢复支持态,避免污染同文件后续用例。
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    expect(await AccountProfileStoreBridge.isSupported(), isTrue);
    expect(AccountProfileStoreBridge.allowedHostsFor(_muse()), contains('muse.ai'));
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {}, loaded: true, epoch: 26433));
    expect(AccountProfileStoreBridge.allowedHostsFor(_muse()), isEmpty);
  });

  test('D10 museSend 桥 UA 注入拒绝不调原生,正常 UA 下发', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 26434));
    var calls = 0;
    Map? lastArgs;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls++;
      lastArgs = call.arguments as Map;
      return {'lines': <String>[], 'approvalJson': null};
    });
    await expectLater(
        AccountProfileStoreBridge.museSend(_muse(userAgent: 'UA\nInject: x'),
            prompt: 'hi', nodeId: 'n1'),
        throwsStateError);
    expect(calls, 0);
    await AccountProfileStoreBridge.museSend(
        _muse(userAgent: 'Mozilla/5.0'), prompt: 'hi', nodeId: 'n1');
    expect(lastArgs?['userAgent'], 'Mozilla/5.0');
  });

  test('D11 销毁 await 期间新登记同账号一并落定', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 26435));
    final acc = _muse(id: 'muse-destroy');
    var destroyCalls = 0;
    final firstDestroy = Completer<bool>();
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'destroyWebViews') {
        destroyCalls++;
        if (destroyCalls == 1) return firstDestroy.future;
        return true;
      }
      return true;
    });
    AccountProfileStoreBridge.loginViewParams(acc);
    final destroying = AccountProfileStoreBridge.destroyWebViewScope('login', acc.id);
    // 销毁在途时门翻转:新代际 scope 登记后又翻转进 pending,
    // destroyWebViewScope 返回前必须一并落定新登记。
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 26436));
    firstDestroy.complete(true);
    expect(await destroying, isTrue);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isFalse);
    await AccountProfileStoreBridge.settlePendingDestroys();
  });
}
