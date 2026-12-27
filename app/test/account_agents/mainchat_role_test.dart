// Slice 1 主聊天账号模型角色:目录可选性(dot/gemini/stub
// unavailable、api/cli 描述符诚实标注)、prompt 组装纯文本
// 拒绝、dispatchOnce(onAccepted)/dispatchTargets 无 outbox
// (custom)分流、门/额度 ensure、错误映射与 unknown 不重试、
// needsApproval 上浮。派发/store 全注入缝,不出站。
import 'package:dsh_app/account_agents/channels/api_cli_channels.dart';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart'
    show ChannelErrorKind, TurnOutcome;
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/mainchat/account_model_role.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

var _epoch = 9000;
void _gate({
  required bool open,
  Set<AccountChannel> channels = const {},
  Set<String> customOrigins = const {},
}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: open,
      channels: open ? channels : const {},
      customOrigins: open ? customOrigins : const {},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

const _allChannels = {
  AccountChannel.muse,
  AccountChannel.hark,
  AccountChannel.cue,
  AccountChannel.xiaodou,
  AccountChannel.dot,
  AccountChannel.custom,
  AccountChannel.gemini,
  AccountChannel.instinct,
  AccountChannel.grok,
};

AccountRecord _acct(
  String id,
  AccountChannel channel, {
  int? quota = 10,
  String? customSiteOrigin,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x-$id',
  profileId: 'p-$id',
  customSiteOrigin: customSiteOrigin,
  enabled: true,
  authenticated: true,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

class _FakeSendError implements Exception {
  _FakeSendError({
    required this.kind,
    required this.outcome,
    this.needsApproval = false,
    this.approvalId,
    this.partialText = '',
  });
  final ChannelErrorKind kind;
  final TurnOutcome outcome;
  final bool needsApproval;
  final String? approvalId;
  final String partialText;
}

/// 注入缝记录器:bootstrap 注册假执行器(使 executorReady
/// 经注册表核实为真),dispatch 假实现释放预留并计数。
class _Harness {
  _Harness(this.accounts);
  List<AccountRecord> accounts;
  var loadCalls = 0;
  var bootstrapCalls = 0;
  var quotaCalls = 0;
  var dispatchOnceCalls = 0;
  var dispatchTargetsCalls = 0;
  String? lastKey;
  String? lastPrompt;
  String? lastTargetId;
  Object? lastOutbox;
  String? lastOutboxPrefix;
  bool quotaResult = false;
  Object? quotaError;
  Object? dispatchError;
  String replyText = '回复文本';
  final _registered = <String>[];

  void bootstrap(List<AccountRecord> list) {
    bootstrapCalls++;
    for (final a in list) {
      MemberExecutorRegistry.register(
        MemberExecutor(
          id: a.id,
          kind: MemberKind.accountChannel,
          channel: a.channel,
          send: (prompt, {reservation}) async => replyText,
          sendWithAccepted: (prompt, {reservation, required onAccepted}) async {
            await onAccepted();
            return replyText;
          },
        ),
      );
      _registered.add(a.id);
    }
  }

  void dispose() {
    for (final id in _registered) {
      MemberExecutorRegistry.unregister(id, MemberKind.accountChannel);
    }
  }

  MainChatAccountRoleAdapter adapter({
    OpenAiCompatibleApiDescriptor? apiDescriptor,
    CliRootfsDescriptor? cliDescriptor,
  }) => MainChatAccountRoleAdapter(
    loadAccounts: () async {
      loadCalls++;
      return accounts;
    },
    bootstrapExecutors: bootstrap,
    quotaEnsure: (account) async {
      quotaCalls++;
      final e = quotaError;
      if (e != null) throw e;
      return quotaResult;
    },
    dispatchOnce:
        ({
          required Outbox outbox,
          required String idempotencyKey,
          required ResolvedTarget target,
          required String prompt,
        }) async {
          dispatchOnceCalls++;
          lastKey = idempotencyKey;
          lastPrompt = prompt;
          lastTargetId = target.id;
          target.release();
          final e = dispatchError;
          if (e != null) {
            return (
              id: target.id,
              text: null,
              error: e,
              state: OutboxState.noReply,
            );
          }
          return (
            id: target.id,
            text: replyText,
            error: null,
            state: OutboxState.accepted,
          );
        },
    dispatchTargets: (List<ResolvedTarget> targets, String prompt, {GroupMode mode = GroupMode.parallel, Outbox? outbox, String? outboxKeyPrefix}) async {
      dispatchTargetsCalls++;
      lastPrompt = prompt;
      lastTargetId = targets.first.id;
      lastOutbox = outbox;
      lastOutboxPrefix = outboxKeyPrefix;
      for (final t in targets) {
        t.release();
      }
      final e = dispatchError;
      if (e is _FakeSendError && e.needsApproval) {
        return [
          (
            id: targets.first.id,
            text: null,
            error: e,
            partialText: e.partialText,
            needsApproval: true,
            approvalId: e.approvalId,
            outcome: e.outcome.name,
            kind: e.kind.name,
            cvmFallback: false,
          ),
        ];
      }
      return [
        (
          id: targets.first.id,
          text: e == null ? replyText : null,
          error: e,
          partialText: '',
          needsApproval: false,
          approvalId: null,
          outcome: 'submitted',
          kind: null,
          cvmFallback: false,
        ),
      ];
    },
    apiDescriptor: apiDescriptor,
    cliDescriptor: cliDescriptor,
  );
}

List<MainChatMessage> _msgs(String text) => [
  MainChatMessage.text(MainChatMessageRole.user, text),
];

Future<MainChatAccountRoleException> _expectRoleError(
  Future<MainChatAccountReply> f,
) async {
  try {
    await f;
  } on MainChatAccountRoleException catch (e) {
    return e;
  }
  fail('expected MainChatAccountRoleException');
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final harnesses = <_Harness>[];
  _Harness harness(List<AccountRecord> accounts) {
    final h = _Harness(accounts);
    harnesses.add(h);
    return h;
  }

  setUp(() => _gate(open: false));
  tearDown(() {
    for (final h in harnesses) {
      h.dispose();
    }
    harnesses.clear();
    _gate(open: false);
  });

  group('catalog', () {
    test('only wired channels selectable; dot/gemini/stubs unavailable', () async {
      _gate(
        open: true,
        channels: _allChannels,
        customOrigins: {'https://example.com'},
      );
      final h = harness([
        _acct('m1', AccountChannel.muse),
        _acct('h1', AccountChannel.hark),
        _acct('c1', AccountChannel.cue),
        _acct('x1', AccountChannel.xiaodou),
        _acct('u1', AccountChannel.custom, customSiteOrigin: 'https://example.com'),
        _acct('d1', AccountChannel.dot),
        _acct('g1', AccountChannel.gemini),
        _acct('i1', AccountChannel.instinct),
        _acct('k1', AccountChannel.grok),
      ]);
      final roles = await h.adapter().catalog();
      final byId = {for (final r in roles) r.id: r};
      for (final id in [
        'account:muse:m1',
        'account:hark:h1',
        'account:cue:c1',
        'account:xiaodou:x1',
        'account:custom:u1',
      ]) {
        expect(byId[id]?.selectable, isTrue, reason: id);
        expect(byId[id]?.unavailableReason, isNull, reason: id);
      }
      expect(byId['account:muse:m1']!.supportsOnAccepted, isTrue);
      expect(byId['account:custom:u1']!.supportsOnAccepted, isFalse);
      for (final id in [
        'account:dot:d1',
        'account:gemini:g1',
        'account:instinct:i1',
        'account:grok:k1',
      ]) {
        expect(byId[id]?.selectable, isFalse, reason: id);
        expect(byId[id]?.unavailableReason, 'channel_not_wired', reason: id);
      }
      expect(h.bootstrapCalls, greaterThan(0));
    });

    test('gate closed -> wired role unavailable gate_closed', () async {
      _gate(open: false);
      final h = harness([_acct('m2', AccountChannel.muse)]);
      final roles = await h.adapter().catalog();
      expect(roles.single.selectable, isFalse);
      expect(roles.single.unavailableReason, 'gate_closed');
    });

    test('api/cli descriptor present -> listed unavailable honest; absent -> omitted', () {
      final api = OpenAiCompatibleApiDescriptor(
        baseUrl: 'https://api.example.com',
        credentialRef: 'vault-ref-1',
        enabled: true,
      );
      final cli = CliRootfsDescriptor(
        allowlistedCommands: {'echo'},
        enabled: true,
      );
      final withDesc = MainChatAccountRoleCatalog.build(
        members: const [],
        nowMs: 0,
        apiDescriptor: api,
        cliDescriptor: cli,
      );
      expect(withDesc.map((r) => r.id), [
        'account:api:openai-compatible-api',
        'account:cli:cli-rootfs',
      ]);
      expect(withDesc.every((r) => !r.selectable), isTrue);
      expect(withDesc[0].unavailableReason, 'api_chat_not_wired');
      expect(withDesc[1].unavailableReason, 'cli_chat_not_wired');
      final disabled = MainChatAccountRoleCatalog.build(
        members: const [],
        nowMs: 0,
        apiDescriptor: OpenAiCompatibleApiDescriptor(
          baseUrl: 'https://api.example.com',
          credentialRef: 'vault-ref-1',
        ),
        cliDescriptor: CliRootfsDescriptor(),
      );
      expect(disabled[0].unavailableReason, 'api_channel_disabled');
      expect(disabled[1].unavailableReason, 'cli_channel_disabled');
      expect(
        MainChatAccountRoleCatalog.build(members: const [], nowMs: 0),
        isEmpty,
      );
    });

    test('parseRoleId keeps colon in accountId, rejects malformed', () {
      expect(MainChatAccountRoleCatalog.parseRoleId('account:muse:a:b'), (
        channelName: 'muse',
        accountId: 'a:b',
      ));
      expect(MainChatAccountRoleCatalog.parseRoleId('muse:m1'), isNull);
      expect(MainChatAccountRoleCatalog.parseRoleId('account:muse:'), isNull);
      expect(MainChatAccountRoleCatalog.parseRoleId('account::m1'), isNull);
      expect(
        MainChatAccountRoleCatalog.parseRoleId('account:muse:../x'),
        isNull,
      );
    });
  });

  group('prompt assembly', () {
    test('system + history assembled in order', () {
      final prompt = MainChatAccountRoleAdapter.assemblePrompt(
        system: '你是助手',
        messages: [
          MainChatMessage.text(MainChatMessageRole.user, '第一问'),
          MainChatMessage.text(MainChatMessageRole.assistant, '第一答'),
          MainChatMessage.text(MainChatMessageRole.user, '第二问'),
        ],
      );
      expect(prompt, '[系统]\n你是助手\n\n[用户]\n第一问\n\n[助手]\n第一答\n\n[用户]\n第二问');
    });

    test('images/tools/tool-role/empty/no-user/too-long rejected honestly', () {
      String codeOf(void Function() f) {
        try {
          f();
        } on MainChatAccountRoleException catch (e) {
          return e.code;
        }
        fail('expected rejection');
      }

      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(
            messages: [
              const MainChatMessage(
                role: MainChatMessageRole.user,
                parts: [
                  MainChatMessagePart.text('看图'),
                  MainChatMessagePart.image(),
                ],
              ),
            ],
          ),
        ),
        'unsupported_content',
      );
      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(
            messages: [
              const MainChatMessage(
                role: MainChatMessageRole.user,
                parts: [MainChatMessagePart.toolCall()],
              ),
            ],
          ),
        ),
        'unsupported_content',
      );
      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(
            messages: [MainChatMessage.text(MainChatMessageRole.tool, '结果')],
          ),
        ),
        'unsupported_content',
      );
      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(messages: _msgs('  ')),
        ),
        'empty_message',
      );
      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(
            system: '只有系统',
            messages: [
              MainChatMessage.text(MainChatMessageRole.assistant, '答'),
            ],
          ),
        ),
        'prompt_no_user_turn',
      );
      expect(
        codeOf(
          () => MainChatAccountRoleAdapter.assemblePrompt(
            messages: _msgs('x' * (MainChatAccountRoleAdapter.maxPromptLength + 1)),
          ),
        ),
        'prompt_too_long',
      );
    });
  });

  group('send dispatch split', () {
    test('onAccepted channel -> dispatchOnce with key, idempotent reply', () async {
      _gate(open: true, channels: {AccountChannel.muse});
      final h = harness([_acct('m3', AccountChannel.muse)]);
      final reply = await h.adapter().send(
        roleId: 'account:muse:m3',
        system: '系统词',
        messages: _msgs('你好'),
        idempotencyKey: 'turn-1',
      );
      expect(reply.text, '回复文本');
      expect(reply.idempotent, isTrue);
      expect(reply.outboxState, OutboxState.accepted);
      expect(h.dispatchOnceCalls, 1);
      expect(h.dispatchTargetsCalls, 0);
      expect(h.lastKey, 'turn-1');
      expect(h.lastTargetId, 'm3');
      expect(h.lastPrompt, contains('[系统]\n系统词'));
      expect(h.lastPrompt, contains('[用户]\n你好'));
      expect(h.quotaCalls, 1);
      expect(h.bootstrapCalls, greaterThan(0));
    });

    test('custom -> plain dispatchTargets without outbox, explicit non-idempotent', () async {
      _gate(
        open: true,
        channels: {AccountChannel.custom},
        customOrigins: {'https://example.com'},
      );
      final h = harness([
        _acct('u2', AccountChannel.custom, customSiteOrigin: 'https://example.com'),
      ]);
      final reply = await h.adapter().send(
        roleId: 'account:custom:u2',
        messages: _msgs('你好'),
        idempotencyKey: 'ignored-no-outbox',
      );
      expect(reply.idempotent, isFalse);
      expect(h.dispatchTargetsCalls, 1);
      expect(h.dispatchOnceCalls, 0);
      expect(h.lastOutbox, isNull);
      expect(h.lastOutboxPrefix, isNull);
    });

    test('missing idempotency key / image / unwired / api role rejected pre-dispatch', () async {
      _gate(open: true, channels: _allChannels);
      final h = harness([_acct('m4', AccountChannel.muse)]);
      final noKey = await _expectRoleError(
        h.adapter().send(roleId: 'account:muse:m4', messages: _msgs('hi')),
      );
      expect(noKey.code, 'idempotency_key_required');
      final image = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m4',
          messages: [
            const MainChatMessage(
              role: MainChatMessageRole.user,
              parts: [MainChatMessagePart.image()],
            ),
          ],
          idempotencyKey: 't',
        ),
      );
      expect(image.code, 'unsupported_content');
      final dot = await _expectRoleError(
        h.adapter().send(roleId: 'account:dot:d9', messages: _msgs('hi')),
      );
      expect(dot.code, 'channel_not_wired');
      final apiAbsent = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:api:openai-compatible-api',
          messages: _msgs('hi'),
        ),
      );
      expect(apiAbsent.code, 'role_not_found');
      final apiPresent = await _expectRoleError(
        h
            .adapter(
              apiDescriptor: OpenAiCompatibleApiDescriptor(
                baseUrl: 'https://api.example.com',
                credentialRef: 'vault-ref-1',
                enabled: true,
              ),
            )
            .send(
              roleId: 'account:api:openai-compatible-api',
              messages: _msgs('hi'),
            ),
      );
      expect(apiPresent.code, 'api_chat_not_wired');
      expect(h.dispatchOnceCalls + h.dispatchTargetsCalls, 0);
      expect(h.loadCalls, 0, reason: '纯校验拒绝零副作用,不读 store');
    });

    test('gate closed and quota sync failure stop before dispatch', () async {
      _gate(open: false);
      final h = harness([_acct('m5', AccountChannel.muse)]);
      final closed = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m5',
          messages: _msgs('hi'),
          idempotencyKey: 't1',
        ),
      );
      expect(closed.code, 'gate_closed');
      _gate(open: true, channels: {AccountChannel.cue});
      final h2 = harness([_acct('c2', AccountChannel.cue, quota: null)]);
      h2.quotaError = StateError('额度抓取失败');
      final quota = await _expectRoleError(
        h2.adapter().send(
          roleId: 'account:cue:c2',
          messages: _msgs('hi'),
          idempotencyKey: 't2',
        ),
      );
      expect(quota.code, 'quota_sync_failed');
      expect(h.dispatchOnceCalls + h2.dispatchOnceCalls, 0);
    });

    test('quota ensure true -> reload accounts then dispatch', () async {
      _gate(open: true, channels: {AccountChannel.cue});
      final h = harness([_acct('c3', AccountChannel.cue, quota: null)]);
      h.quotaResult = true;
      // ensure 后重读到已同步额度的账号。
      final adapter = MainChatAccountRoleAdapter(
        loadAccounts: () async {
          h.loadCalls++;
          return h.loadCalls == 1
              ? h.accounts
              : [_acct('c3', AccountChannel.cue, quota: 10)];
        },
        bootstrapExecutors: h.bootstrap,
        quotaEnsure: (a) async {
          h.quotaCalls++;
          return true;
        },
        dispatchOnce:
            ({
              required Outbox outbox,
              required String idempotencyKey,
              required ResolvedTarget target,
              required String prompt,
            }) async {
              h.dispatchOnceCalls++;
              target.release();
              return (
                id: target.id,
                text: 'ok',
                error: null,
                state: OutboxState.accepted,
              );
            },
      );
      final reply = await adapter.send(
        roleId: 'account:cue:c3',
        messages: _msgs('hi'),
        idempotencyKey: 't3',
      );
      expect(reply.text, 'ok');
      expect(h.loadCalls, 2);
      expect(h.dispatchOnceCalls, 1);
    });

    test('chosen account not selectable -> no sibling substitution', () async {
      _gate(open: true, channels: {AccountChannel.muse});
      final h = harness([
        _acct('m6', AccountChannel.muse, quota: 90),
        _acct('m7', AccountChannel.muse, quota: 10),
      ]);
      final e = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m6',
          messages: _msgs('hi'),
          idempotencyKey: 't4',
        ),
      );
      expect(e.code, 'account_not_selectable');
      expect(h.dispatchOnceCalls, 0);
    });

    test('role not found / channel mismatch', () async {
      _gate(open: true, channels: _allChannels);
      final h = harness([_acct('m8', AccountChannel.muse)]);
      final missing = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:nope',
          messages: _msgs('hi'),
          idempotencyKey: 't5',
        ),
      );
      expect(missing.code, 'role_not_found');
      final mismatch = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:hark:m8',
          messages: _msgs('hi'),
          idempotencyKey: 't6',
        ),
      );
      expect(mismatch.code, 'role_account_mismatch');
      expect(h.dispatchOnceCalls, 0);
    });
  });

  group('error mapping', () {
    test('kind -> code table complete', () {
      expect(
        ChannelErrorKind.values.map(MainChatAccountRoleAdapter.codeForKind),
        [
          'account_auth_required',
          'account_rate_limited',
          'account_captcha_required',
          'account_risk_control',
          'account_banned',
          'account_protocol_changed',
          'account_network_error',
          'account_unknown_outcome',
          'account_quota_exhausted',
        ],
      );
    });

    test('unknown outcome: mapped, mayRetry false, exactly one dispatch', () async {
      _gate(open: true, channels: {AccountChannel.hark});
      final h = harness([_acct('h2', AccountChannel.hark)]);
      h.dispatchError = _FakeSendError(
        kind: ChannelErrorKind.unknown,
        outcome: TurnOutcome.unknown,
      );
      final e = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:hark:h2',
          messages: _msgs('hi'),
          idempotencyKey: 't7',
        ),
      );
      expect(e.code, 'account_unknown_outcome');
      expect(e.mayRetry, isFalse);
      expect(h.dispatchOnceCalls, 1);
    });

    test('auth notSubmitted mayRetry; submitted rate limit may not', () async {
      _gate(open: true, channels: {AccountChannel.muse});
      final h = harness([_acct('m9', AccountChannel.muse)]);
      h.dispatchError = _FakeSendError(
        kind: ChannelErrorKind.auth,
        outcome: TurnOutcome.notSubmitted,
      );
      final auth = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m9',
          messages: _msgs('hi'),
          idempotencyKey: 't8',
        ),
      );
      expect(auth.code, 'account_auth_required');
      expect(auth.mayRetry, isTrue);
      h.dispatchError = _FakeSendError(
        kind: ChannelErrorKind.rateLimited,
        outcome: TurnOutcome.submitted,
      );
      final limited = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m9',
          messages: _msgs('hi'),
          idempotencyKey: 't9',
        ),
      );
      expect(limited.code, 'account_rate_limited');
      expect(limited.mayRetry, isFalse);
      expect(h.dispatchOnceCalls, 2, reason: '每轮恰一次,无自动重试');
    });

    test('needsApproval surfaced with approvalId and partial text', () async {
      _gate(open: true, channels: {AccountChannel.muse});
      final h = harness([_acct('m10', AccountChannel.muse)]);
      h.dispatchError = _FakeSendError(
        kind: ChannelErrorKind.unknown,
        outcome: TurnOutcome.submitted,
        needsApproval: true,
        approvalId: 'appr-1',
        partialText: '部分回复',
      );
      final e = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:muse:m10',
          messages: _msgs('hi'),
          idempotencyKey: 't10',
        ),
      );
      expect(e.code, 'approval_required');
      expect(e.needsApproval, isTrue);
      expect(e.approvalId, 'appr-1');
      expect(e.partialText, '部分回复');
      expect(e.mayRetry, isFalse);
    });

    test('outbox not-resent -> already_submitted_no_resend', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      final h = harness([_acct('x2', AccountChannel.xiaodou)]);
      h.dispatchError = const OutboxNotResentException(
        't11',
        OutboxState.noReply,
      );
      final e = await _expectRoleError(
        h.adapter().send(
          roleId: 'account:xiaodou:x2',
          messages: _msgs('hi'),
          idempotencyKey: 't11',
        ),
      );
      expect(e.code, 'already_submitted_no_resend');
      expect(e.outcome, 'no-reply');
      expect(e.mayRetry, isFalse);
      expect(h.dispatchOnceCalls, 1);
    });
  });
}
