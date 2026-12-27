// Phase4e slice:api(/models 唯一端点)+CLI(rootfs stdin/
// allowlist/凭据不进引擎)+豆包/Qwen 官方 API 去重(D3)负例。
// 默认全关、transport 未接线 fail-closed、gate epoch 翻转弃结果。
// 无网络/子进程:transport/runner 全注入假件。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/api_cli_channels.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:flutter_test/flutter_test.dart';

var _epoch = 5000;
void _flipGate() {
  _epoch++;
  AccountChannelGate.rememberForTest(
    // fidelity C:api/cli 须总开关开(masterAllows),仅 epoch 不够。
    AccountChannelSwitches(master: true, loaded: true, epoch: _epoch),
  );
}

OpenAiCompatibleApiDescriptor _api({bool enabled = true}) =>
    OpenAiCompatibleApiDescriptor(
      baseUrl: 'https://api.example.com/v1/',
      credentialRef: 'vault:api-1',
      enabled: enabled,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(_flipGate);
  tearDown(_flipGate);

  group('api descriptor: /models only', () {
    test('endpoint is base + /models, trailing slash normalized', () {
      final d = _api();
      expect(d.baseUrl, 'https://api.example.com/v1');
      expect(d.modelsEndpoint, 'https://api.example.com/v1/models');
      expect(
        d.endpointFor(ApiChannelOperation.listModels),
        d.modelsEndpoint,
      );
      expect(OpenAiCompatibleApiDescriptor.modelsPath, '/models');
    });

    test('rejects http/userinfo/query/fragment/private/.. /models suffix', () {
      for (final bad in [
        'http://api.example.com/v1',
        'https://user:pass@api.example.com/v1',
        'https://api.example.com/v1?key=x',
        'https://api.example.com/v1#frag',
        'https://localhost/v1',
        'https://127.0.0.1/v1',
        'https://api.example.com/../v1',
        'https://api.example.com/v1/models',
        'not a url',
        '',
      ]) {
        expect(
          () => OpenAiCompatibleApiDescriptor(
            baseUrl: bad,
            credentialRef: 'vault:api-1',
          ),
          throwsArgumentError,
          reason: bad,
        );
      }
    });

    test('holds credential ref only; json carries no secret field', () {
      final j = _api().toJson();
      expect(j['credentialRef'], 'vault:api-1');
      expect(j.keys, isNot(contains('apiKey')));
      expect(jsonEncode(j), isNot(contains('sk-')));
      expect(
        () => OpenAiCompatibleApiDescriptor(
          baseUrl: 'https://api.example.com/v1',
          credentialRef: 'sk-live-secret with spaces',
        ),
        throwsArgumentError,
      );
    });

    test('parseModelList dedupes in order; malformed rejected whole', () {
      expect(
        OpenAiCompatibleApiDescriptor.parseModelList(
          jsonEncode({
            'data': [
              {'id': 'm1'},
              {'id': 'm2'},
              {'id': 'm1'},
            ],
          }),
        ),
        ['m1', 'm2'],
      );
      for (final bad in [
        'not json',
        '{}',
        '{"data":{}}',
        '{"data":[{"name":"m"}]}',
        '{"data":[{"id":""}]}',
        '{"data":[{"id":"a b"}]}',
        '{"data":[{"id":"ok"},{"id":123}]}',
      ]) {
        expect(
          () => OpenAiCompatibleApiDescriptor.parseModelList(bad),
          throwsFormatException,
          reason: bad,
        );
      }
    });
  });

  group('api listModels fail-closed', () {
    test('disabled by default: zero transport calls', () async {
      var calls = 0;
      await expectLater(
        OpenAiCompatibleApiChannel.listModels(
          _api(enabled: false),
          transport: (d, {required endpoint}) async {
            calls++;
            return (200, '{"data":[]}');
          },
        ),
        throwsStateError,
      );
      expect(calls, 0);
      expect(_api(enabled: false).enabled, isFalse);
    });

    test('unwired transport: honest NOT_WIRED, no fake success', () async {
      await expectLater(
        OpenAiCompatibleApiChannel.listModels(_api()),
        throwsA(
          predicate(
            (e) => e is StateError && e.message.contains('NOT_WIRED'),
          ),
        ),
      );
    });

    test('happy path hits only /models; non-2xx rejected', () async {
      String? seenEndpoint;
      final models = await OpenAiCompatibleApiChannel.listModels(
        _api(),
        transport: (d, {required endpoint}) async {
          seenEndpoint = endpoint;
          return (200, '{"data":[{"id":"m1"}]}');
        },
      );
      expect(models, ['m1']);
      expect(seenEndpoint, 'https://api.example.com/v1/models');
      await expectLater(
        OpenAiCompatibleApiChannel.listModels(
          _api(),
          transport: (d, {required endpoint}) async => (401, 'no'),
        ),
        throwsStateError,
      );
    });

    test('gate epoch flip during transport discards result', () async {
      await expectLater(
        OpenAiCompatibleApiChannel.listModels(
          _api(),
          transport: (d, {required endpoint}) async {
            _flipGate();
            return (200, '{"data":[{"id":"m1"}]}');
          },
        ),
        throwsA(isA<AccountGateClosedException>()),
      );
    });
  });

  group('cli descriptor: stdin prompt, allowlist, no credentials', () {
    CliRootfsDescriptor cli({bool enabled = true}) => CliRootfsDescriptor(
      allowlistedCommands: const {'claude', 'codex'},
      enabled: enabled,
    );

    test('defaults: disabled + empty allowlist runs nothing', () async {
      final d = CliRootfsDescriptor();
      expect(d.enabled, isFalse);
      expect(d.allowlistedCommands, isEmpty);
      expect(d.stdinPromptOnly, isTrue);
      expect(d.credentialsNeverToEngine, isTrue);
      expect(
        () => d.buildRequest(command: 'claude', prompt: 'hi'),
        throwsArgumentError,
      );
    });

    test('allowlist rejects paths/shell forms at construction', () {
      for (final bad in ['/bin/sh', 'sh -c', 'a;b', 'a|b', '../x', '']) {
        expect(
          () => CliRootfsDescriptor(allowlistedCommands: {bad}),
          throwsArgumentError,
          reason: bad,
        );
      }
    });

    test('prompt via stdin only, never argv', () {
      final r = cli().buildRequest(
        command: 'claude',
        prompt: 'secret prompt body',
        fixedArgs: const ['--print'],
      );
      expect(r.argv, ['claude', '--print']);
      expect(r.stdinPrompt, 'secret prompt body');
      expect(r.promptInArgv, isFalse);
      expect(
        () => cli().buildRequest(
          command: 'claude',
          prompt: 'p',
          fixedArgs: const ['p'],
        ),
        throwsArgumentError,
      );
    });

    test('non-allowlisted command / credential args+env / cwd escape rejected', () {
      expect(
        () => cli().buildRequest(command: 'rm', prompt: 'hi'),
        throwsArgumentError,
      );
      for (final arg in ['--api-key=x', '--token', 'password=hunter2']) {
        expect(
          () => cli().buildRequest(
            command: 'claude',
            prompt: 'hi',
            fixedArgs: [arg],
          ),
          throwsArgumentError,
          reason: arg,
        );
      }
      for (final env in [
        {'ANTHROPIC_API_KEY': 'sk-x'},
        {'SESSION_TOKEN': 'x'},
        {'lowercase': 'x'},
      ]) {
        expect(
          () => cli().buildRequest(command: 'claude', prompt: 'hi', env: env),
          throwsArgumentError,
          reason: '$env',
        );
      }
      for (final cwd in ['/etc', '../outside', 'a/../../b', 'a//b', '']) {
        expect(
          () => cli().buildRequest(
            command: 'claude',
            prompt: 'hi',
            workingDirectory: cwd,
          ),
          throwsArgumentError,
          reason: cwd,
        );
      }
      // 非凭据 env 放行。
      expect(
        cli().buildRequest(
          command: 'codex',
          prompt: 'hi',
          env: const {'LANG': 'C.UTF-8'},
          workingDirectory: 'work/sub',
        ).env,
        {'LANG': 'C.UTF-8'},
      );
    });

    test('timeout/output caps bounded', () {
      expect(
        () => CliRootfsDescriptor(timeout: Duration.zero),
        throwsArgumentError,
      );
      expect(
        () => CliRootfsDescriptor(maxOutputBytes: 0),
        throwsArgumentError,
      );
    });

    test('run: disabled/unwired fail-closed, runner never called', () async {
      var calls = 0;
      Future<String> runner(CliRunRequest r) async {
        calls++;
        return 'ok';
      }

      await expectLater(
        CliRootfsChannel.run(
          cli(enabled: false),
          command: 'claude',
          prompt: 'hi',
          runner: runner,
        ),
        throwsStateError,
      );
      await expectLater(
        CliRootfsChannel.run(cli(), command: 'claude', prompt: 'hi'),
        throwsA(
          predicate(
            (e) => e is StateError && e.message.contains('NOT_WIRED'),
          ),
        ),
      );
      expect(calls, 0);
    });

    test('run: epoch flip during runner discards output; oversize rejected', () async {
      await expectLater(
        CliRootfsChannel.run(
          cli(),
          command: 'claude',
          prompt: 'hi',
          runner: (r) async {
            _flipGate();
            return 'late';
          },
        ),
        throwsA(isA<AccountGateClosedException>()),
      );
      final small = CliRootfsDescriptor(
        allowlistedCommands: const {'claude'},
        enabled: true,
        maxOutputBytes: 4,
      );
      await expectLater(
        CliRootfsChannel.run(
          small,
          command: 'claude',
          prompt: 'hi',
          runner: (r) async => 'too long output',
        ),
        throwsStateError,
      );
    });
  });

  group('official API dedupe (D3)', () {
    test('doubao/qwen merge into model channel, account side xiaodou only', () {
      expect(officialApiDedupeDecisions, hasLength(2));
      final doubao = officialApiDedupeFor(OfficialApiProvider.doubaoArk);
      final qwen = officialApiDedupeFor(OfficialApiProvider.qwenDashScope);
      for (final e in [doubao, qwen]) {
        expect(e.decision, OfficialApiDedupeDecision.mergeIntoModelChannel);
        expect(e.modelChannelDefault, isTrue);
        expect(e.createsAccountChannel, isFalse);
        expect(e.createsSeparateAccountSwitch, isFalse);
      }
      expect(doubao.accountSideChannelId, 'xiaodou');
      expect(qwen.accountSideChannelId, isNull);
    });

    test('egress manifest: all default off, api/cli/official covered', () {
      expect(apiCliEgressManifest, hasLength(4));
      expect(apiCliEgressManifest.every((e) => !e.defaultOn), isTrue);
      expect(
        apiCliEgressManifest.map((e) => e.channelId),
        containsAll([
          OpenAiCompatibleApiDescriptor.channelId,
          CliRootfsDescriptor.channelId,
          'doubao-ark-official-api',
          'qwen-dashscope-official-api',
        ]),
      );
    });
  });
}
