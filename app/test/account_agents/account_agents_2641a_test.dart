// 2.6.41a 负例:DOM epoch 不符结算重捕获/拆失败句柄与孤儿保留/
// 登录墓碑条件化/上限逐变体/分类精确否定/弱 WAF 对等/预算列表放大。
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2641a'}) => AccountRecord(
      id: id,
      channel: c,
      label: 'x',
      profileId: 'p-$id',
      enabled: true,
      authenticated: true,
      authSource: AuthSource.verified,
      authCookieExact: true,
      riskAcknowledgedMs: 1,
      quotaUsedPercent: 10,
      quotaSource: 'manual',
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

void _gate(int epoch, Set<AccountChannel> channels) {
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: true,
    channels: channels,
    loaded: true,
    epoch: epoch,
  ));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dsh/account_profiles');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('分类精确否定:否定之否定停号,精确已解决良性', () {
    final stop = <String, ChannelErrorKind>{
      '{"captcha_not_solved":true}': ChannelErrorKind.captcha,
      '{"captcha_unsolved":true}': ChannelErrorKind.captcha,
      '{"captcha_failed":true}': ChannelErrorKind.captcha,
      '{"captcha_solved":false}': ChannelErrorKind.captcha,
      '{"human_verified":false}': ChannelErrorKind.captcha,
      '{"verification_failed":true}': ChannelErrorKind.captcha,
      '{"quota_not_done":true}': ChannelErrorKind.quotaExhausted,
      '{"quota_done":false}': ChannelErrorKind.quotaExhausted,
      '{"quota_failed":true}': ChannelErrorKind.quotaExhausted,
      '{"x":"quota_not_done"}': ChannelErrorKind.quotaExhausted,
      '{"x":"captcha_not_solved"}': ChannelErrorKind.captcha,
      '{"auth_not_verified":true}': ChannelErrorKind.auth,
      '{"captcha_not_required":false}': ChannelErrorKind.captcha,
    };
    stop.forEach((body, kind) {
      expect(ChannelFlow.classifyResponse(200, body), kind, reason: body);
    });
    for (final body in [
      '{"captcha_solved":true}',
      '{"captcha_solved_at":123}',
      '{"quota_done":true}',
      '{"human_verified":true}',
      '{"captcha_not_required":true}',
      '{"verification_not_required":true}',
      '{"captcha_not_solved":false}',
      '{"done":false}',
      '{"success":true,"done":false}',
    ]) {
      expect(ChannelFlow.classifyResponse(200, body),
          ChannelErrorKind.unknown,
          reason: body);
    }
    expect(ChannelFlow.classify(null, 'quota_not_done'),
        ChannelErrorKind.quotaExhausted);
    expect(ChannelFlow.classifyNativeError('QUOTA_NOT_DONE'),
        ChannelErrorKind.quotaExhausted);
  });

  test('弱WAF标量/字段/裸体 Dart停风控', () {
    for (final body in [
      '"request blocked"',
      '"just moment"',
      '"just a moment"',
      '"cf_ray"',
      '{"cf_ray":null}',
      '{"cf_ray":false}',
      '{"meta":{"ray_id":null}}',
      '{"challenge_platform":null}',
      '{"x":"request blocked"}',
      '{"x":"just moment"}',
      'just moment',
      'request blocked',
      'waf',
      'captcha',
      'blocked',
      'cloudflare',
    ]) {
      final kind = ChannelFlow.classifyResponse(200, body);
      expect(kind, isNot(ChannelErrorKind.unknown), reason: body);
      expect(kind, isNot(ChannelErrorKind.network), reason: body);
    }
    expect(ChannelFlow.classifyResponse(200, '{"cf_ray":null}'),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyResponse(200, '"just moment"'),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyResponse(200, 'captcha'),
        ChannelErrorKind.captcha);
    // 正常正文谈及不误杀。
    expect(
        ChannelFlow.classifyResponse(
            200, '{"text":"the captcha_solved flag and cf_ray header"}'),
        ChannelErrorKind.unknown);
  });

  test('预算列表放大共享/直上限fail-closed/大正常列表不假停', () {
    // 顶层列表 512 元素共享预算,末元素验证码仍检出。
    final list = [
      for (var i = 0; i < 511; i++) {'id': i, 'status': 'ok'},
      {'captcha': true},
    ];
    expect(ChannelFlow.classifyResponse(200, jsonEncode(list)),
        ChannelErrorKind.captcha);
    // 超 512 直达上限:协议停,不放行扫描外元素冒充成功。
    final over = [
      for (var i = 0; i < 600; i++) {'id': i},
    ];
    expect(ChannelFlow.classifyResponse(200, jsonEncode(over)),
        ChannelErrorKind.protocolChanged);
    // 未知键大列表标量逐项扣预算,预算耗尽协议停不挂死。
    final unknownList = {
      'x': [for (var i = 0; i < 512; i++) 'item$i']
    };
    expect(ChannelFlow.classifyResponse(200, jsonEncode(unknownList)),
        ChannelErrorKind.unknown);
    final big = {
      'data': [for (var i = 0; i < 5000; i++) {'id': i, 'name': 'item$i'}]
    };
    expect(ChannelFlow.classifyResponse(200, jsonEncode(big)),
        ChannelErrorKind.unknown);
  });

  test('epoch不符结算重捕获当前epoch重试,不死锁新scope', () async {
    final destroyEpochs = <int>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'destroyWebViews') {
        final epoch = (call.arguments as Map)['gateEpoch'] as int;
        destroyEpochs.add(epoch);
        // 原生旧 epoch 墓碑/待结算对旧 epoch 回 false,
        // 重捕获新 epoch 结算才确认。
        return epoch >= 4102;
      }
      return null;
    });
    _gate(4101, {AccountChannel.grok});
    final acc = _rec(AccountChannel.grok, id: 'epoch2641a');
    AccountProfileStoreBridge.loginViewParams(acc);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isTrue);
    _gate(4102, {AccountChannel.grok}); // 翻转重开
    expect(await AccountProfileStoreBridge.settlePendingDestroys(), isTrue);
    expect(destroyEpochs, containsAllInOrder([4101, 4102]));
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isFalse);
    // 新 scope 可登记,不被旧待结算永久堵死。
    AccountProfileStoreBridge.loginViewParams(acc);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isTrue);
    expect(
        await AccountProfileStoreBridge.destroyWebViewScope('login', acc.id),
        isTrue);
  });

  test('DOM zone epoch不符拒登记不建孤儿scope', () async {
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    _gate(4103, {AccountChannel.grok});
    final acc = _rec(AccountChannel.grok, id: 'zone2641a');
    await expectLater(
      runZoned(
        () => AccountProfileStoreBridge.domSend(acc, prompt: 'hi'),
        zoneValues: {#accountGateEpoch: 4101},
      ),
      throwsA(isA<StateError>()
          .having((e) => e.message, 'message', 'PRE_GATE_CLOSED')),
    );
    expect(AccountProfileStoreBridge.hasScope('dom', acc.id), isFalse);
  });

  test('DOM裸WAF/验证码/cf_ray不当成功,正常回复放行', () async {
    var reply = 'waf';
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'domSend') return reply;
      return true;
    });
    _gate(4104, {AccountChannel.grok});
    final acc = _rec(AccountChannel.grok, id: 'dom2641a');
    for (final wall in [
      'waf',
      'captcha',
      'just moment',
      'request blocked',
      '{"cf_ray":null}',
      '"request blocked"',
      'quota_not_done',
    ]) {
      reply = wall;
      await expectLater(
        AccountProfileStoreBridge.domSend(acc, prompt: 'hi'),
        throwsA(isA<StateError>()),
        reason: wall,
      );
      expect(AccountProfileStoreBridge.hasScope('dom', acc.id), isFalse,
          reason: wall);
    }
    reply = 'hello world';
    expect(await AccountProfileStoreBridge.domSend(acc, prompt: 'hi'),
        'hello world');
  });

  test('原生静态核:孤儿句柄/墓碑条件/上限变体/同表词', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains('registerOrphan'));
    expect(kt, contains('orphanedWebViews'));
    expect(kt, contains('pendingBaseTombstone = { markLoginDestroyedBase() }'));
    expect(kt, contains('tombGroup'));
    expect(kt, contains('negatedResolvedHint'));
    expect(kt, contains('exactResolvedSubjectHint'));
    expect(kt, contains('"cf ray", "ray id", "challenge platform"'));
    expect(kt, contains('just moment'));
    // 待结算不再上限逐出。
    expect(kt, isNot(contains('pendingDestroys.remove(pendingDestroys.keys.first())')));
    expect(kt, isNot(contains('destroyedKeys.remove(destroyedKeys.first())')));
  });
}
