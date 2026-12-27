// Fidelity slice C:api/cli/grok/gemini/antigravity/hermes/4f
// 对照 MAAM(protocol_gemini.rs/providers.rs)+ BotArk 对比报告。
// 有意 stub/硬化不回退;此处只锁修复的错误:总门绕过、baseUrl
// 主机/路径绕过、明文 key 冒充引用、CLI env 劫持/timeout/字节
// 上限、Grok 身份与已知 origin、DS Bot/Today 分类、Hermes
// 目标规范形。无网络/子进程:transport/runner 全注入假件。
import 'package:dsh_app/account_agents/channels/api_cli_channels.dart';
import 'package:dsh_app/account_agents/channels/botark_channels_4c.dart';
import 'package:dsh_app/account_agents/channels/gateway_channels_4f.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:flutter_test/flutter_test.dart';

var _epoch = 6100;
void _gate({required bool master, Set<AccountChannel> channels = const {}}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: master,
      channels: channels,
      loaded: true,
      epoch: _epoch,
    ),
  );
}

OpenAiCompatibleApiDescriptor _api() => OpenAiCompatibleApiDescriptor(
  baseUrl: 'https://api.example.com/v1',
  credentialRef: 'vault:api-1',
  enabled: true,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() => _gate(master: false));

  group('api/cli 总开关门(fidelity C)', () {
    test('总关:描述符 enabled 也零 transport/runner 调用', () async {
      _gate(master: false);
      var calls = 0;
      await expectLater(
        OpenAiCompatibleApiChannel.listModels(
          _api(),
          transport: (d, {required endpoint}) async {
            calls++;
            return (200, '{"data":[]}');
          },
        ),
        throwsA(isA<AccountGateClosedException>()),
      );
      await expectLater(
        CliRootfsChannel.run(
          CliRootfsDescriptor(
            allowlistedCommands: const {'claude'},
            enabled: true,
          ),
          command: 'claude',
          prompt: 'hi',
          runner: (r) async {
            calls++;
            return 'ok';
          },
        ),
        throwsA(isA<AccountGateClosedException>()),
      );
      expect(calls, 0);
    });

    test('总开:api /models 与 cli stdin 正常(硬化不误伤)', () async {
      _gate(master: true);
      final models = await OpenAiCompatibleApiChannel.listModels(
        _api(),
        transport: (d, {required endpoint}) async =>
            (200, '{"data":[{"id":"m1"}]}'),
      );
      expect(models, ['m1']);
      final out = await CliRootfsChannel.run(
        CliRootfsDescriptor(
          allowlistedCommands: const {'claude'},
          enabled: true,
        ),
        command: 'claude',
        prompt: 'hi',
        runner: (r) async => 'stdin:${r.stdinPrompt}',
      );
      expect(out, 'stdin:hi');
    });
  });

  group('api baseUrl/引用校验', () {
    test('主机伪装/坏端口/编码穿越/models 段全拒', () {
      for (final bad in [
        'https://api.example.com:0/v1',
        'https://api.example.com:99999/v1',
        'https://*.example.com/v1',
        'https://exam_ple.com/v1',
        'https://api.example.com./v1',
        'https://127.0.0.1.nip.io/v1',
        'https://127-0-0-1.sslip.io/v1',
        'https://10.0.0.1.example.com/v1',
        'https://api.example.com/v1/%2e%2e/admin',
        'https://api.example.com/v1%2fmodels',
        'https://api.example.com/v1/MODELS',
        'https://api.example.com/models/v1',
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

    test('明文 key 形态不得冒充 credentialRef', () {
      for (final bad in ['sk-live12345678', 'ghp_12345678abcd', 'AIzaSy12345678']) {
        expect(
          () => OpenAiCompatibleApiDescriptor(
            baseUrl: 'https://api.example.com/v1',
            credentialRef: bad,
          ),
          throwsArgumentError,
          reason: bad,
        );
      }
    });

    test('parseModelList 超大 body 先拒', () {
      expect(
        () => OpenAiCompatibleApiDescriptor.parseModelList(
          'x' * (8 * 1024 * 1024 + 1),
        ),
        throwsFormatException,
      );
    });
  });

  group('cli env/args/timeout/字节上限', () {
    CliRootfsDescriptor cli({
      Duration timeout = const Duration(minutes: 5),
      int maxOutputBytes = 1024 * 1024,
    }) => CliRootfsDescriptor(
      allowlistedCommands: const {'claude'},
      enabled: true,
      timeout: timeout,
      maxOutputBytes: maxOutputBytes,
    );

    test('env 劫持键与明文凭据值拒,普通 env 放行', () {
      for (final env in [
        {'LD_PRELOAD': '/tmp/x.so'},
        {'PATH': '/tmp/bin'},
        {'HOME': '/tmp/home'},
        {'NODE_OPTIONS': '--require /tmp/x.js'},
        {'XDG_CONFIG_HOME': '/tmp/cfg'},
        {'FOO': 'sk-live12345678'},
      ]) {
        expect(
          () => cli().buildRequest(command: 'claude', prompt: 'hi', env: env),
          throwsArgumentError,
          reason: '$env',
        );
      }
      final ok = cli().buildRequest(
        command: 'claude',
        prompt: 'hi',
        env: const {'LANG': 'C.UTF-8'},
      );
      expect(ok.env['LANG'], 'C.UTF-8');
    });

    test('args 明文凭据/审批绕过旗标拒', () {
      for (final args in [
        ['sk-live12345678'],
        ['--dangerously-skip-permissions'],
        ['--yolo'],
      ]) {
        expect(
          () => cli().buildRequest(
            command: 'claude',
            prompt: 'hi',
            fixedArgs: args,
          ),
          throwsArgumentError,
          reason: '$args',
        );
      }
    });

    test('timeout 真生效;输出上限按 UTF-8 字节', () async {
      _gate(master: true);
      await expectLater(
        CliRootfsChannel.run(
          cli(timeout: const Duration(milliseconds: 50)),
          command: 'claude',
          prompt: 'hi',
          runner: (r) => Future.delayed(
            const Duration(milliseconds: 300),
            () => 'late',
          ),
        ),
        throwsA(
          predicate(
            (e) => e is StateError && e.message.contains('CLI_TIMEOUT'),
          ),
        ),
      );
      // 3 个汉字 UTF-16 length=3,UTF-8=9 字节 > 上限 4。
      await expectLater(
        CliRootfsChannel.run(
          cli(maxOutputBytes: 4),
          command: 'claude',
          prompt: 'hi',
          runner: (r) async => '中文中',
        ),
        throwsA(
          predicate(
            (e) => e is StateError && e.message.contains('CLI_OUTPUT_TOO_LARGE'),
          ),
        ),
      );
    });
  });

  group('4c 身份/origin 如实,stub 不冒充', () {
    test('grok=Cursor bot 非 x.com;已知 origin 写明', () {
      final grok = botArkChannelDescriptors4c[BotArkChannel4c.grok]!;
      expect(grok.outbound.first.destination, contains('api2.cursor.sh'));
      expect(grok.outbound.last.destination, contains('非 x.com'));
      expect(grok.outbound.first.data, contains('多 bot'));
      final anti = botArkChannelDescriptors4c[BotArkChannel4c.antigravity]!;
      expect(
        anti.outbound.first.destination,
        contains('aicode.clients6.google.com'),
      );
      final web = botArkChannelDescriptors4c[BotArkChannel4c.geminiWeb]!;
      expect(web.outbound.first.destination, contains('gemini.google.com/app'));
      expect(web.protocol, contains('Bard'));
      expect(web.protocol, contains('未采用'));
      for (final d in botArkChannelDescriptors4c.values) {
        expect(d.protocolImplemented, isFalse, reason: d.id);
        for (final e in d.outbound) {
          expect(e.defaultEnabled, isFalse, reason: d.id);
        }
      }
    });

    test('gemini-web connect/fetchQuota 同 send 一致 manualOnly', () async {
      _gate(master: true, channels: {AccountChannel.gemini});
      const p = BotArkStubProvider4c(BotArkChannel4c.geminiWeb);
      await expectLater(
        p.connect(),
        throwsA(
          predicate(
            (e) =>
                e is StateError &&
                e.message == 'PROVIDER_MANUAL_ONLY:gemini-web',
          ),
        ),
      );
      await expectLater(
        p.fetchQuotaPercent('a1'),
        throwsA(
          predicate(
            (e) =>
                e is StateError &&
                e.message == 'PROVIDER_MANUAL_ONLY:gemini-web',
          ),
        ),
      );
    });
  });

  group('4f 分类/原型如实', () {
    test('DS Bot/Today/Hermes/Orca 原型与 MCP 依赖逐渠道', () {
      final ds = GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.dsBot);
      expect(ds.transport, GatewayTransportKind.localMcpOrNoiseRelay);
      expect(ds.originalShape, contains('Noise relay'));
      expect(ds.requiresMcpPhase, isTrue);
      final today = GatewayChannelRegistry4f.descriptorFor(
        GatewayChannelId.today,
      );
      expect(today.transport, GatewayTransportKind.remoteApi);
      expect(today.login, GatewayLoginKind.oauthApi);
      expect(today.requiresMcpPhase, isFalse);
      final hermes = GatewayChannelRegistry4f.descriptorFor(
        GatewayChannelId.hermes,
      );
      expect(hermes.originalShape, contains('远程 API Server'));
      expect(hermes.originalShape, contains('审批'));
      expect(hermes.usableNow, isFalse);
      final orca = GatewayChannelRegistry4f.descriptorFor(
        GatewayChannelId.orca,
      );
      expect(orca.requiresMcpPhase, isFalse);
      expect(orca.originalShape, contains('orca CLI'));
    });

    test('Hermes 目标只认规范形 loopback', () {
      for (final bad in [
        '127.000.0.1',
        '0177.0.0.1',
        'localhost:+80',
        'localhost:080',
        '127.0.0.1:00080',
      ]) {
        expect(
          HermesLocalProbeDesign.validateTarget(bad).accepted,
          isFalse,
          reason: bad,
        );
      }
      expect(
        HermesLocalProbeDesign.validateTarget('127.0.0.1:8080').accepted,
        isTrue,
      );
    });
  });
}
