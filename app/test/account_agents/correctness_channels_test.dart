// Correctness slice C:channels/quota/api-cli 修复负例。
// F1 小豆裸 END nullable trim;F2 Hark 终态集/归一;F3 CLI
// eval 旗标+env 劫持键;F4 sendOnce 共享守卫+类型化异常;
// F5 api xn-- 标签;F7 分类器 banned/risk 词界+否定豁免、
// waiting approval 非良性;F8 quota 百分比 ceil。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/api_cli_channels.dart';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(
  AccountChannel channel, {
  bool enabled = true,
  bool needsAuth = false,
  AuthSource source = AuthSource.verified,
  int riskAckMs = 1,
  int cooldownUntilMs = 0,
  int? quota = 10,
  int? quotaUpdatedMs,
}) => AccountRecord(
  id: 'acct-${channel.name}',
  channel: channel,
  label: channel.name,
  profileId: 'profile-${channel.name}',
  enabled: enabled,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  needsAuth: needsAuth,
  riskAcknowledgedMs: riskAckMs,
  cooldownUntilMs: cooldownUntilMs,
  quotaUsedPercent: quota,
  quotaUpdatedMs:
      quotaUpdatedMs ?? DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  var gateEpoch = 990000;
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
      master: true,
      channels: const {
        AccountChannel.muse,
        AccountChannel.hark,
        AccountChannel.cue,
        AccountChannel.xiaodou,
      },
      loaded: true,
      epoch: ++gateEpoch,
    ));
  });
  tearDown(() {
    AccountChannelGate.rememberForTest(
        AccountChannelSwitches(loaded: true, epoch: ++gateEpoch));
  });

  group('F1 xiaodou bare END payloads', () {
    test('quoted numeric END code classified, not success', () {
      final a = XiaodouSseAccumulator()..pushEvent('SSE_REPLY_END', '"429"');
      expect(a.structuredKind, ChannelErrorKind.rateLimited);
      final b = XiaodouSseAccumulator()..pushEvent('SSE_REPLY_END', '429');
      expect(b.structuredKind, ChannelErrorKind.rateLimited);
      final c = XiaodouSseAccumulator()
        ..pushEvent('SSE_REPLY_END', '"captcha_required"');
      expect(c.structuredKind, ChannelErrorKind.captcha);
    });
  });

  group('F2 hark terminal jobStatus', () {
    Future<HarkSendException> runHark(String jobStatus) async {
      var polls = 0;
      Future<(int, String)> transport(
        AccountRecord a, {
        required String method,
        required String path,
        Map<String, String> query = const {},
        String? body,
      }) async {
        if (path.endsWith('/conversations/main')) {
          return (200, jsonEncode({'conversationId': 'c1'}));
        }
        if (path.endsWith('/messages/send')) return (200, '{}');
        polls++;
        if (polls == 1) {
          return (
            200,
            jsonEncode({
              'frames': [
                {
                  'type': 'snapshot',
                  'data': {
                    'messages': [
                      {
                        'id': 'old',
                        'role': 'assistant',
                        'content': 'old',
                        'isStreaming': false,
                      },
                    ],
                  },
                },
              ],
            }),
          );
        }
        return (
          200,
          jsonEncode({
            'frames': [
              {
                'type': 'patches',
                'data': [
                  {
                    'op': 'message_add',
                    'value': {
                      'id': 'new1',
                      'role': 'assistant',
                      'content': 'partial',
                      'isStreaming': false,
                      'jobStatus': jobStatus,
                    },
                  },
                ],
              },
            ],
          }),
        );
      }

      try {
        await HarkSender.sendOnce(
          _rec(AccountChannel.hark),
          'hi',
          transport: transport,
          pollInterval: const Duration(milliseconds: 1),
          pollDeadline: const Duration(seconds: 5),
        );
        fail('expected HarkSendException for jobStatus=$jobStatus');
      } on HarkSendException catch (e) {
        return e;
      }
    }

    test('errored/interrupted/canceled are terminal submitted', () async {
      for (final js in ['errored', 'interrupted', 'canceled', 'cancelled']) {
        final e = await runHark(js);
        expect(e.outcome, TurnOutcome.submitted, reason: js);
      }
    });

    test('cost_capped variants -> quotaExhausted', () async {
      for (final js in ['cost_capped', 'cost-capped', 'cost capped', 'costCapped']) {
        final e = await runHark(js);
        expect(e.outcome, TurnOutcome.submitted, reason: js);
        expect(e.kind, ChannelErrorKind.quotaExhausted, reason: js);
      }
    });

    test('waitingApproval variants -> approval terminal', () async {
      for (final js in ['waitingApproval', 'waiting-approval', 'waiting approval']) {
        final e = await runHark(js);
        expect(e.outcome, TurnOutcome.submitted, reason: js);
        expect(e.message, contains('需要授权'), reason: js);
      }
    });
  });

  group('F3 cli eval flags and env hijack keys', () {
    final cli = CliRootfsDescriptor(
      allowlistedCommands: const {'python3', 'node', 'pwsh'},
      enabled: true,
    );

    test('eval flags rejected in fixedArgs', () {
      for (final flag in [
        '-c', '-e', '--eval', '--eval=1+1', '-Command', '-command',
        '--command', '--command=ls', '-c=pass', '-e=1',
      ]) {
        expect(
          () => cli.buildRequest(
              command: 'python3', prompt: 'hi', fixedArgs: [flag]),
          throwsArgumentError,
          reason: flag,
        );
      }
      final ok = cli.buildRequest(
          command: 'python3', prompt: 'hi', fixedArgs: const ['--version']);
      expect(ok.argv, ['python3', '--version']);
    });

    test('env hijack keys rejected', () {
      for (final key in [
        'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'GIT_DIR', 'GIT_CONFIG_COUNT',
        'NPM_CONFIG_REGISTRY', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE',
        'BROWSER', 'EDITOR', 'PAGER',
      ]) {
        expect(
          () => cli.buildRequest(
              command: 'node', prompt: 'hi', env: {key: 'x'}),
          throwsArgumentError,
          reason: key,
        );
      }
      final ok =
          cli.buildRequest(command: 'node', prompt: 'hi', env: const {'LANG': 'C'});
      expect(ok.env, {'LANG': 'C'});
    });
  });

  group('F4 sendOnce shared guards', () {
    test('guard block matrix (unit)', () {
      final now = DateTime.now().millisecondsSinceEpoch;
      expect(ChannelFlow.sendOnceGuardBlock(_rec(AccountChannel.cue), now),
          isNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
                  _rec(AccountChannel.cue, needsAuth: true), now)!
              .kind,
          ChannelErrorKind.auth);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.cue, enabled: false), now),
          isNotNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.cue, riskAckMs: 0), now),
          isNotNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
                  _rec(AccountChannel.cue, cooldownUntilMs: now + 60000),
                  now)!
              .kind,
          ChannelErrorKind.rateLimited);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.cue, quota: null), now),
          isNotNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.cue,
                  quotaUpdatedMs: now - 25 * 3600 * 1000),
              now),
          isNotNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
                  _rec(AccountChannel.cue, quota: 100), now)!
              .kind,
          ChannelErrorKind.quotaExhausted);
      // muse >=85 加严,其他渠道 85 不拦、muse 84 不拦。
      expect(
          ChannelFlow.sendOnceGuardBlock(
                  _rec(AccountChannel.muse, quota: 85), now)!
              .kind,
          ChannelErrorKind.quotaExhausted);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.muse, quota: 84), now),
          isNull);
      expect(
          ChannelFlow.sendOnceGuardBlock(
              _rec(AccountChannel.hark, quota: 85), now),
          isNull);
    });

    test('requireVerifiedSend throws typed channel exception', () {
      final bad = _rec(AccountChannel.cue, source: AuthSource.userAttested);
      expect(
        () => ChannelFlow.requireVerifiedSend(bad),
        throwsA(isA<ChannelSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      expect(() => ChannelFlow.requireVerifiedSend(bad),
          throwsA(isNot(isA<StateError>())));
    });

    test('each sendOnce refuses guard-blocked account, zero transport',
        () async {
      var calls = 0;
      final blocked = <AccountChannel, AccountRecord>{
        AccountChannel.muse: _rec(AccountChannel.muse, quota: 90),
        AccountChannel.hark: _rec(AccountChannel.hark, enabled: false),
        AccountChannel.cue: _rec(AccountChannel.cue, quota: null),
        AccountChannel.xiaodou: _rec(AccountChannel.xiaodou, riskAckMs: 0),
      };

      await expectLater(
        MuseSender.sendOnce(blocked[AccountChannel.muse]!, 'hi',
            nodeId: 'n1',
            transport: (a, {required prompt, required nodeId}) async {
              calls++;
              return (lines: const <String>[], approvalJson: null);
            }),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)
            .having((e) => e.kind, 'kind', ChannelErrorKind.quotaExhausted)),
      );
      await expectLater(
        HarkSender.sendOnce(blocked[AccountChannel.hark]!, 'hi',
            transport: (a,
                {required method,
                required path,
                query = const {},
                body}) async {
              calls++;
              return (200, '{}');
            }),
        throwsA(isA<HarkSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      await expectLater(
        CueSender.sendOnce(blocked[AccountChannel.cue]!, 'hi',
            transport: (a,
                {required prompt,
                required msgId,
                required sentAtMs}) async {
              calls++;
              return (sessionUid: 's', frames: const <String>[]);
            }),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      await expectLater(
        XiaodouSender.sendOnce(blocked[AccountChannel.xiaodou]!, 'hi',
            transport: (a,
                {required prompt, required clearContext}) async {
              calls++;
              return (
                conversationId: 'c',
                events: const <(String, String)>[],
              );
            }),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
    });

    test('unverified sendOnce throws channel exception kind auth', () async {
      await expectLater(
        CueSender.sendOnce(
            _rec(AccountChannel.cue, source: AuthSource.userAttested), 'hi',
            transport: (a,
                    {required prompt,
                    required msgId,
                    required sentAtMs}) async =>
                (sessionUid: 's', frames: const <String>[])),
        throwsA(isA<CueSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      await expectLater(
        XiaodouSender.sendOnce(
            _rec(AccountChannel.xiaodou, source: AuthSource.userAttested),
            'hi',
            transport: (a, {required prompt, required clearContext}) async =>
                (conversationId: 'c', events: const <(String, String)>[])),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
    });
  });

  group('F5 api baseUrl xn-- labels', () {
    test('punycode host labels rejected, plain host ok', () {
      for (final bad in [
        'https://xn--nxasmq6b.example.com/v1',
        'https://api.xn--vermgensberatung-pwb.example.com/v1',
        'https://XN--NXASMQ6B.example.com/v1',
      ]) {
        expect(() => OpenAiCompatibleApiDescriptor.normalizeBaseUrl(bad),
            throwsArgumentError,
            reason: bad);
      }
      expect(
          OpenAiCompatibleApiDescriptor.normalizeBaseUrl(
              'https://api.example.com/v1/'),
          'https://api.example.com/v1');
    });
  });

  group('F7 classifier banned/risk boundary and negation', () {
    test('classify: negation exempt, word boundary, real hits stop', () {
      expect(ChannelFlow.classify(null, 'unbanned'), ChannelErrorKind.unknown);
      expect(
          ChannelFlow.classify(null, 'not banned'), ChannelErrorKind.unknown);
      expect(ChannelFlow.classify(null, 'account banned'),
          ChannelErrorKind.banned);
      expect(ChannelFlow.classify(null, 'banned'), ChannelErrorKind.banned);
      expect(ChannelFlow.classify(null, 'brisk'), ChannelErrorKind.unknown);
      expect(
          ChannelFlow.classify(null, 'risky business'), ChannelErrorKind.unknown);
      expect(
          ChannelFlow.classify(null, 'risk-free'), ChannelErrorKind.unknown);
      expect(ChannelFlow.classify(null, 'no risk'), ChannelErrorKind.unknown);
      expect(ChannelFlow.classify(null, 'risk control'),
          ChannelErrorKind.riskControl);
      expect(ChannelFlow.classify(null, 'risk'), ChannelErrorKind.riskControl);
      // 否定豁免不掩盖同串其他停号词。
      expect(ChannelFlow.classify(null, 'not banned but captcha required'),
          ChannelErrorKind.captcha);
      expect(ChannelFlow.classify(null, 'no risk, rate limit hit'),
          ChannelErrorKind.rateLimited);
    });

    test('classifyNativeError: negation exempt', () {
      expect(ChannelFlow.classifyNativeError('NOT_BANNED'),
          isNot(ChannelErrorKind.banned));
      expect(ChannelFlow.classifyNativeError('UNBANNED'),
          isNot(ChannelErrorKind.banned));
      expect(ChannelFlow.classifyNativeError('ACCOUNT_BANNED'),
          ChannelErrorKind.banned);
      expect(ChannelFlow.classifyNativeError('RISK_FREE'),
          isNot(ChannelErrorKind.riskControl));
      expect(ChannelFlow.classifyNativeError('NO_RISK'),
          isNot(ChannelErrorKind.riskControl));
      expect(ChannelFlow.classifyNativeError('RISK_CONTROL'),
          ChannelErrorKind.riskControl);
    });

    test('structured: waiting approval not benign, negated benign', () {
      expect(ChannelFlow.structuredErrorKind({'status': 'waiting_approval'}),
          isNotNull);
      expect(ChannelFlow.structuredErrorKind({'status': 'waiting'}), isNull);
      expect(ChannelFlow.structuredErrorKind({'status': 'unbanned'}), isNull);
      expect(ChannelFlow.structuredErrorKind({'type': 'risk_free'}), isNull);
      expect(ChannelFlow.structuredErrorKind({'type': 'risk'}), isNotNull);
    });
  });

  group('F8 quota percent ceil', () {
    test('cue percents ceil, exact stays exact', () {
      expect(
          QuotaFetch.parseCueUsedPercent({
            'credits': {'maxRefreshCredits': 3, 'refreshCredits': 2},
          }),
          34);
      expect(
          QuotaFetch.parseCueUsedPercent({
            'credits': {'periodicCredits': 3, 'totalCredits': 2},
          }),
          34);
      expect(
          QuotaFetch.parseCueUsedPercent({
            'freeQuota': {'leftQuota': 2, 'totalQuota': 3},
          }),
          34);
      expect(
          QuotaFetch.parseCueUsedPercent({
            'credits': {'maxRefreshCredits': 4, 'refreshCredits': 3},
          }),
          25);
    });

    test('xiaodou percents ceil', () {
      expect(
          QuotaFetch.parseXiaodouUsedPercent({
            'data': {
              'quota_balance_usage': [
                {'total_amount': 3, 'used_amount': 1},
              ],
            },
          }),
          34);
      expect(
          QuotaFetch.parseXiaodouUsedPercent({
            'data': {
              'quota_balance_usage': [
                {
                  'total_amount': 0,
                  'used_amount': 0,
                  'title': '套餐',
                  'used_percent': 33.2,
                },
              ],
            },
          }),
          34);
    });
  });
}
