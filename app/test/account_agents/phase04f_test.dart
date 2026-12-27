// Phase4f slice:Hermes/DS Bot/Today/Orca 注册表条目负例。
// D4 默认只做 Hermes(本地探测设计数据),其余 deferred;
// 四渠道默认全关、不可用、ensureUsable/probe 一律抛错零
// 出站,Hermes 目标校验只认 loopback 字面量。无网络/登录:
// 本切片只有描述符与纯字符串校验。
import 'package:dsh_app/account_agents/channels/gateway_channels_4f.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('期4f 注册表完整性', () {
    test('四渠道全量且 id 唯一,顺序同计划 §5', () {
      expect(gatewayChannelDescriptors4f.length, 4);
      expect(
        GatewayChannelId.values.map((c) => c.id),
        ['hermes', 'ds-bot', 'today', 'orca'],
      );
      for (final id in GatewayChannelId.values) {
        final d = GatewayChannelRegistry4f.descriptorFor(id);
        expect(d.channel, id);
        expect(d.deferredReason, isNotEmpty);
        expect(d.nextStep, isNotEmpty);
      }
    });

    test('D4:仅 Hermes designOnlyPartial,其余 deferred', () {
      expect(
        GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.hermes)
            .readiness,
        GatewayChannelReadiness.designOnlyPartial,
      );
      for (final id in [
        GatewayChannelId.dsBot,
        GatewayChannelId.today,
        GatewayChannelId.orca,
      ]) {
        expect(
          GatewayChannelRegistry4f.descriptorFor(id).readiness,
          GatewayChannelReadiness.deferred,
          reason: id.id,
        );
      }
    });

    test('传输分类:Hermes 本地探测/DS Bot 本地MCP或Noise/Today OAuth API/Orca 本地 CLI', () {
      expect(
        GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.hermes)
            .transport,
        GatewayTransportKind.localProbe,
      );
      // fidelity C:DS Bot 原型为本地 MCP/Channel 或 Noise relay,
      // Today 为 OAuth API,此前同标 remoteGateway 与报告不符。
      expect(
        GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.dsBot).transport,
        GatewayTransportKind.localMcpOrNoiseRelay,
      );
      expect(
        GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.today).transport,
        GatewayTransportKind.remoteApi,
      );
      // Orca 并入 CLI 批评估,不在 4f 立项。
      final orca = GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.orca);
      expect(orca.transport, GatewayTransportKind.localCli);
      expect(orca.deferredReason, contains('CLI'));
    });
  });

  group('fail-closed 描述符', () {
    test('四渠道默认关/不可用/执行器未就绪;MCP 依赖逐渠道', () {
      for (final d in GatewayChannelRegistry4f.all) {
        expect(d.defaultEnabled, isFalse, reason: d.channel.id);
        expect(d.usableNow, isFalse, reason: d.channel.id);
        expect(d.executorReady, isFalse, reason: d.channel.id);
        expect(d.experimental, isTrue, reason: d.channel.id);
      }
      // fidelity C:仅 Hermes/DS Bot 依赖 MCP 期,Today/Orca 不依赖。
      expect(GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.hermes).requiresMcpPhase, isTrue);
      expect(GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.dsBot).requiresMcpPhase, isTrue);
      expect(GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.today).requiresMcpPhase, isFalse);
      expect(GatewayChannelRegistry4f.descriptorFor(GatewayChannelId.orca).requiresMcpPhase, isFalse);
      expect(GatewayChannelRegistry4f.enabledByDefault, isEmpty);
    });

    test('能力不冒充:审批 none/额度 unknown/登录如实/代理不支持', () {
      for (final d in GatewayChannelRegistry4f.all) {
        expect(d.approval, ApprovalCapability.none, reason: d.channel.id);
        expect(d.quota, QuotaCapability.unknown, reason: d.channel.id);
        // fidelity C:Today 原型 OAuth API 具名,login 如实 oauthApi。
        expect(
          d.login,
          d.channel == GatewayChannelId.today
              ? GatewayLoginKind.oauthApi
              : GatewayLoginKind.noneYet,
          reason: d.channel.id,
        );
        expect(d.proxy, ProxyCapability.unsupported, reason: d.channel.id);
        // onAccepted 未接线:带受理保证派发不得降级放行。
        expect(d.supportsOnAccepted, isFalse, reason: d.channel.id);
      }
    });

    test('出站清单条目齐全但未实现且默认关', () {
      for (final d in GatewayChannelRegistry4f.all) {
        expect(d.outbound.destination, isNotEmpty, reason: d.channel.id);
        expect(d.outbound.trigger, isNotEmpty, reason: d.channel.id);
        expect(d.outbound.data, isNotEmpty, reason: d.channel.id);
        expect(d.outbound.disableHow, isNotEmpty, reason: d.channel.id);
        expect(d.outbound.defaultOn, isFalse, reason: d.channel.id);
        expect(d.outbound.implemented, isFalse, reason: d.channel.id);
      }
    });

    test('ensureUsable 四渠道一律抛错明示 readiness,不降级不换渠道', () {
      for (final id in GatewayChannelId.values) {
        expect(
          () => GatewayChannelRegistry4f.ensureUsable(id),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              startsWith('GATEWAY_CHANNEL_NOT_READY:${id.id}:'),
            ),
          ),
          reason: id.id,
        );
      }
    });
  });

  group('Hermes 本地探测设计数据', () {
    test('仅 loopback/手动触发/无默认端点/凭据形态未定版/未实现', () {
      expect(HermesLocalProbeDesign.loopbackOnly, isTrue);
      expect(HermesLocalProbeDesign.allowRemote, isFalse);
      expect(HermesLocalProbeDesign.allowLan, isFalse);
      expect(HermesLocalProbeDesign.userInitiatedOnly, isTrue);
      expect(HermesLocalProbeDesign.periodicPolling, isFalse);
      expect(HermesLocalProbeDesign.requiresExplicitUserConfig, isTrue);
      expect(HermesLocalProbeDesign.hasDefaultEndpoint, isFalse);
      expect(HermesLocalProbeDesign.credentialStorageDecided, isFalse);
      expect(HermesLocalProbeDesign.probeImplemented, isFalse);
    });

    test('probe() 抛错,零探测零网络', () {
      expect(
        () => HermesLocalProbeDesign.probe(),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            startsWith('HERMES_PROBE_NOT_IMPLEMENTED'),
          ),
        ),
      );
    });

    test('目标校验接受 loopback 字面量(含端口/括号 IPv6)', () {
      for (final ok in [
        'localhost',
        'LOCALHOST:8080',
        '127.0.0.1',
        '127.0.0.1:18789',
        '127.5.6.7',
        '[::1]',
        '[::1]:9000',
      ]) {
        final v = HermesLocalProbeDesign.validateTarget(ok);
        expect(v.accepted, isTrue, reason: ok);
        expect(v.reason, isNull, reason: ok);
      }
    });

    test('目标校验拒绝远程/LAN/通配/主机名/凭据/坏端口', () {
      final cases = <String, String>{
        '': 'empty',
        '   ': 'empty',
        '8.8.8.8': 'notLoopback',
        '192.168.1.10:8080': 'notLoopback',
        '10.0.0.5': 'notLoopback',
        '0.0.0.0': 'notLoopback',
        '[::]': 'notLoopback',
        // 主机名一律拒:DNS 可解析到任意地址(rebinding)。
        'example.com': 'notLoopback',
        'hermes.local': 'notLoopback',
        '127.0.0.1.evil.com': 'notLoopback',
        'user:pass@127.0.0.1': 'credentialsOrPath',
        '127.0.0.1/admin': 'credentialsOrPath',
        '127.0.0.1:0': 'badPort',
        '127.0.0.1:65536': 'badPort',
        '127.0.0.1:abc': 'badPort',
        '::1': 'malformed', // 裸 IPv6 与端口歧义
        '[::1': 'malformed',
        '127.0.0.999': 'notLoopback',
      };
      cases.forEach((input, reason) {
        final v = HermesLocalProbeDesign.validateTarget(input);
        expect(v.accepted, isFalse, reason: input);
        expect(v.reason, reason, reason: input);
      });
    });
  });
}
