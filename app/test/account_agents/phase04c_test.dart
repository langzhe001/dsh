// Phase4c:Grok+Gemini 双渠道+Antigravity stub 负例。
// 协议未实现:能力如实(未接线/未知额度/无审批/默认关),
// send/connect/fetchQuota 全 fail-closed 拒,无假成功,
// onAccepted 永不触发,出站清单条目齐全且默认关。
import 'package:dsh_app/account_agents/channels/botark_channels_4c.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:flutter_test/flutter_test.dart';

var _epoch = 4400;
void _gate({required bool open}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: open,
      channels: open
          ? {AccountChannel.grok, AccountChannel.gemini}
          : const {},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

void main() {
  group('描述符诚实性', () {
    test('四渠道齐全,id 稳定且互不重复', () {
      expect(botArkChannelDescriptors4c.length, 4);
      final ids = botArkChannelDescriptors4c.values.map((d) => d.id).toList();
      expect(ids, ['grok', 'gemini-web', 'gemini-api', 'antigravity']);
      expect(ids.toSet().length, 4);
    });

    test('协议未实现/默认关/实验性/onAccepted 未接线,全渠道', () {
      for (final d in botArkChannelDescriptors4c.values) {
        expect(d.protocolImplemented, isFalse, reason: d.id);
        expect(d.defaultEnabled, isFalse, reason: d.id);
        expect(d.experimental, isTrue, reason: d.id);
        expect(d.supportsOnAccepted, isFalse, reason: d.id);
        expect(d.approval, ApprovalCapability.none, reason: d.id);
        // 额度抓取未实现:unknown,不冒充 fetched/manual 已确认。
        expect(d.quota, QuotaCapability.unknown, reason: d.id);
      }
    });

    test('代理:可绑未接线 bindableNotWired,gemini-web unsupported', () {
      expect(
        botArkChannelDescriptors4c[BotArkChannel4c.grok]!.proxy,
        ProxyCapability.bindableNotWired,
      );
      expect(
        botArkChannelDescriptors4c[BotArkChannel4c.geminiApi]!.proxy,
        ProxyCapability.bindableNotWired,
      );
      expect(
        botArkChannelDescriptors4c[BotArkChannel4c.antigravity]!.proxy,
        ProxyCapability.bindableNotWired,
      );
      expect(
        botArkChannelDescriptors4c[BotArkChannel4c.geminiWeb]!.proxy,
        ProxyCapability.unsupported,
      );
    });

    test('登录形态:grok/antigravity webview,gemini-web 手动,gemini-api key', () {
      final d = botArkChannelDescriptors4c;
      expect(d[BotArkChannel4c.grok]!.login, LoginCapability.webviewProfile);
      expect(
        d[BotArkChannel4c.antigravity]!.login,
        LoginCapability.webviewProfile,
      );
      expect(d[BotArkChannel4c.geminiWeb]!.login, LoginCapability.manualBrowse);
      expect(d[BotArkChannel4c.geminiWeb]!.manualOnly, isTrue);
      // API key 无现成 LoginCapability:如实 null,不套 webview。
      expect(d[BotArkChannel4c.geminiApi]!.login, isNull);
      expect(d[BotArkChannel4c.geminiApi]!.credentialKind, 'apiKey');
    });

    test('AccountChannel 映射:grok/gemini-web 有位,其余如实 null', () {
      final d = botArkChannelDescriptors4c;
      expect(d[BotArkChannel4c.grok]!.accountChannel, AccountChannel.grok);
      expect(
        d[BotArkChannel4c.geminiWeb]!.accountChannel,
        AccountChannel.gemini,
      );
      expect(d[BotArkChannel4c.geminiApi]!.accountChannel, isNull);
      expect(d[BotArkChannel4c.antigravity]!.accountChannel, isNull);
      // 无位渠道不伪造 registry 描述符;有位者转换不升级能力。
      expect(d[BotArkChannel4c.geminiApi]!.toProviderCapability(), isNull);
      expect(d[BotArkChannel4c.antigravity]!.toProviderCapability(), isNull);
      final grok = d[BotArkChannel4c.grok]!.toProviderCapability()!;
      expect(grok.channel, AccountChannel.grok);
      expect(grok.proxy, ProxyCapability.bindableNotWired);
      expect(grok.supportsOnAccepted, isFalse);
      expect(grok.quota, QuotaCapability.unknown);
    });

    test('出站清单:每渠道至少一条,五字段齐全且默认关', () {
      for (final d in botArkChannelDescriptors4c.values) {
        expect(d.outbound, isNotEmpty, reason: d.id);
        for (final e in d.outbound) {
          expect(e.destination, isNotEmpty, reason: d.id);
          expect(e.trigger, isNotEmpty, reason: d.id);
          expect(e.data, isNotEmpty, reason: d.id);
          expect(e.howToDisable, isNotEmpty, reason: d.id);
          expect(e.defaultEnabled, isFalse, reason: d.id);
        }
      }
    });
  });

  group('fail-closed 发送(无假成功)', () {
    test('门关(默认):有 channel 位渠道 send 抛门关异常', () async {
      _gate(open: false);
      for (final ch in [BotArkChannel4c.grok, BotArkChannel4c.geminiWeb]) {
        await expectLater(
          BotArkStubProvider4c(ch).send('a1', 'hi'),
          throwsA(isA<AccountGateClosedException>()),
          reason: ch.name,
        );
      }
    });

    test('门开:四渠道 send 仍拒(CHANNEL_NOT_WIRED/manual),不假成功', () async {
      _gate(open: true);
      for (final ch in BotArkChannel4c.values) {
        await expectLater(
          BotArkStubProvider4c(ch).send('a1', 'hi'),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              ch == BotArkChannel4c.geminiWeb
                  ? 'PROVIDER_MANUAL_ONLY:gemini-web'
                  : 'CHANNEL_NOT_WIRED:${botArkChannelDescriptors4c[ch]!.id}',
            ),
          ),
          reason: ch.name,
        );
      }
    });

    test('connect/fetchQuota 同样拒,不假装连通/不臆造额度', () async {
      _gate(open: true);
      for (final ch in BotArkChannel4c.values) {
        await expectLater(
          BotArkStubProvider4c(ch).connect(),
          throwsA(isA<StateError>()),
          reason: ch.name,
        );
        await expectLater(
          BotArkStubProvider4c(ch).fetchQuotaPercent('a1'),
          throwsA(isA<StateError>()),
          reason: ch.name,
        );
      }
    });

    test('sendWithAccepted 拒且 onAccepted 永不触发,不降级普通 send', () async {
      _gate(open: true);
      for (final ch in BotArkChannel4c.values) {
        var accepted = 0;
        await expectLater(
          BotArkStubProvider4c(ch).sendWithAccepted(
            'a1',
            'hi',
            onAccepted: () async => accepted++,
          ),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              'PROVIDER_ON_ACCEPTED_UNSUPPORTED:'
              '${botArkChannelDescriptors4c[ch]!.id}',
            ),
          ),
          reason: ch.name,
        );
        expect(accepted, 0, reason: ch.name);
      }
    });
  });
}
