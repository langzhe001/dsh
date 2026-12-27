// Phase0/1 slice C 负例:代理 1:1 fail-closed 绑定契约。
// 核心断言:未绑/读不出/不可用一律抛错不出站,无直连结果;
// 同出口 IP/同节点/池超额分配期告警;绑定变更留审计。
import 'dart:convert';

import 'package:dsh_app/account_agents/proxy/proxy_binding.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';

ProxyBinding _single(String id, String ref, {String? ip}) =>
    ProxyBinding.single(accountId: id, endpointRef: ref, boundAtMs: 1, observedEgressIp: ip);
ProxyBinding _pool(String id, String pool, String node, {String? ip}) =>
    ProxyBinding.poolNode(accountId: id, poolId: pool, nodeId: node, boundAtMs: 1, observedEgressIp: ip);
ProxyStickyTemplate _tpl({String user = 'u-{account}-{provider}'}) => ProxyStickyTemplate(
    templateId: 'tpl1', endpointRef: 'resin-ep', usernameTemplate: user);
ProxyBinding _sticky(String id, {ProxyStickyTemplate? t, String? ip}) => ProxyBinding.sticky(
    accountId: id, template: t ?? _tpl(), provider: 'hark', boundAtMs: 1, observedEgressIp: ip);

bool _throwsCode(void Function() f, ProxyBindingError e) {
  try {
    f();
    return false;
  } on ProxyBindingException catch (x) {
    return x.error == e;
  }
}

void main() {
  group('fail-closed 解析:绝不直连', () {
    test('三种来源正常解析,粘性渲染用户名', () {
      final cfg = ProxyBindingConfig.of([_single('a1', 'ep1'), _pool('a2', 'p1', 'n1'), _sticky('a3')]);
      expect(requireEgress(cfg, 'a1', availableRefs: {'ep1'}).egressKey, 'single:ep1');
      expect(requireEgress(cfg, 'a2', availableRefs: {'p1/n1'}).egressKey, 'pool:p1/n1');
      final s = requireEgress(cfg, 'a3', availableRefs: {'resin-ep'});
      expect(s.stickyUsername, 'u-a3-hark');
    });
    test('未绑抛 unbound,不产出出口', () {
      final cfg = ProxyBindingConfig.of([_single('a1', 'ep1')]);
      expect(_throwsCode(() => requireEgress(cfg, 'a2'), ProxyBindingError.unbound), isTrue);
      expect(_throwsCode(() => requireEgress(ProxyBindingConfig.parse(null), 'a1'),
          ProxyBindingError.unbound), isTrue);
    });
    test('配置损坏整份 unreadable:坏 JSON/非数组/一条坏全停', () {
      for (final raw in ['{bad', '{"a":1}', '[{"accountId":"a1"}]', '["x"]']) {
        final cfg = ProxyBindingConfig.parse(raw);
        expect(cfg.readable, isFalse, reason: raw);
        expect(_throwsCode(() => requireEgress(cfg, 'a1'),
            ProxyBindingError.configUnreadable), isTrue, reason: raw);
      }
      final mixed = jsonEncode([_single('a1', 'ep1').toJson(), {'accountId': 'a2', 'sourceType': 'direct', 'boundAtMs': 1}]);
      expect(ProxyBindingConfig.parse(mixed).readable, isFalse); // 未知来源 direct 不认
    });
    test('已探测不可用抛 unavailable,不换节点不直连', () {
      final cfg = ProxyBindingConfig.of([_pool('a1', 'p1', 'n1'), _single('a2', 'ep1')]);
      expect(_throwsCode(() => requireEgress(cfg, 'a1', availableRefs: {'p1/n2'}),
          ProxyBindingError.unavailable), isTrue);
      expect(_throwsCode(() => requireEgress(cfg, 'a2', availableRefs: <String>{}),
          ProxyBindingError.unavailable), isTrue);
    });
    test('同账号两条绑定违反 1:1', () {
      expect(_throwsCode(() => ProxyBindingConfig.of([_single('a1', 'ep1'), _pool('a1', 'p', 'n')]),
          ProxyBindingError.duplicateAccountBinding), isTrue);
      final raw = jsonEncode([_single('a1', 'ep1').toJson(), _single('a1', 'ep2').toJson()]);
      expect(_throwsCode(() => ProxyBindingConfig.parse(raw),
          ProxyBindingError.duplicateAccountBinding), isTrue);
    });
  });

  group('绑定建模校验', () {
    test('引用不得是 URL/含凭据形', () {
      for (final ref in ['socks5://u:p@h:1', 'u:p@h', '', 'a b']) {
        expect(() => _single('a1', ref), throwsArgumentError, reason: ref);
      }
    });
    test('粘性模板无账号占位/未知占位拒绝', () {
      expect(() => _tpl(user: 'u-{provider}'), throwsArgumentError);
      expect(() => _tpl(user: 'u-{account}-{region}'), throwsArgumentError);
      expect(() => _tpl(user: 'fixed-user'), throwsArgumentError);
      expect(_tpl(user: 'u-{short_uuid}').renderUsername(accountId: 'abcdefghij', provider: 'x'),
          'u-abcdefgh');
    });
    test('fromJson 秘密形多余字段拒绝,合法往返', () {
      final j = _sticky('a1', ip: '1.2.3.4').toJson();
      expect(ProxyBinding.fromJson(j), _sticky('a1', ip: '1.2.3.4'));
      expect(_throwsCode(() => ProxyBinding.fromJson({...j, 'proxyUrl': 'socks5://x'}),
          ProxyBindingError.configUnreadable), isTrue);
      expect(_throwsCode(() => ProxyBinding.fromJson({...j, 'observedEgressIp': '999.1.1.1'}),
          ProxyBindingError.configUnreadable), isTrue);
    });
  });

  group('同出口查重告警', () {
    test('同观测 IP 告警(不同代理也撞)', () {
      final w = detectDuplicateEgress([_single('a1', 'ep1', ip: '1.2.3.4'), _pool('a2', 'p', 'n1', ip: '1.2.3.4'), _single('a3', 'ep2', ip: '5.6.7.8')]);
      expect(w.length, 1);
      expect(w.single.kind, ProxyEgressWarningKind.sameObservedIp);
      expect(w.single.accountIds, ['a1', 'a2']);
    });
    test('同单代理/同池节点分配期告警,粘性同模板不同账号不撞', () {
      final w = detectDuplicateEgress(
          [_single('a1', 'ep1'), _single('a2', 'ep1'), _pool('a3', 'p', 'n1'), _pool('a4', 'p', 'n1'), _sticky('a5'), _sticky('a6')]);
      expect(w.map((x) => x.detail), containsAll(['single:ep1', 'pool:p/n1']));
      expect(w.length, 2);
    });
    test('账号数>池节点数必然撞节点告警;节点数未知不臆造', () {
      final bs = [_pool('a1', 'p', 'n1'), _pool('a2', 'p', 'n2'), _pool('a3', 'p', 'n3')];
      final w = detectDuplicateEgress(bs, poolNodeCounts: {'p': 2});
      expect(w.single.kind, ProxyEgressWarningKind.poolOverSubscribed);
      expect(w.single.accountIds, ['a1', 'a2', 'a3']);
      expect(detectDuplicateEgress(bs), isEmpty);
      expect(detectDuplicateEgress(bs, poolNodeCounts: {'p': 3}), isEmpty);
    });
    test('anti_ban 策略入口同口径', () {
      final bs = [_single('a1', 'ep1', ip: '1.1.1.1'), _single('a2', 'ep2', ip: '1.1.1.1')];
      expect(AntiBanPolicy.hasSameEgressWarning(bs), isTrue);
      expect(AntiBanPolicy.sameEgressWarnings([_single('a1', 'ep1')]), isEmpty);
    });
  });

  group('绑定变更审计', () {
    test('换出口+换 IP 留痕且为风险事件;相同无记录', () {
      final old = _single('a1', 'ep1', ip: '1.2.3.4');
      expect(diffBinding(old, old, changedAtMs: 2, reason: 'rebind'), isNull);
      final c = diffBinding(old, _pool('a1', 'p', 'n1', ip: '5.6.7.8'),
          changedAtMs: 99, reason: 'failover-confirmed')!;
      expect(c.ipChanged, isTrue);
      expect(c.isRiskEvent, isTrue);
      expect(c.toJson()['oldEgressIp'], '1.2.3.4');
      expect(c.toJson().keys.any((k) => k.toLowerCase().contains('password') || k.contains('Url')), isFalse);
    });
    test('初绑/unbind 留痕;同绑定 IP 漂移检出', () {
      final b = _single('a1', 'ep1', ip: '1.2.3.4');
      expect(diffBinding(null, b, changedAtMs: 1, reason: 'bind')!.isRiskEvent, isFalse);
      expect(diffBinding(b, null, changedAtMs: 2, reason: 'unbind')!.newEgressKey, isNull);
      final drift = diffBinding(b, b.withObservation('9.9.9.9', 3),
          changedAtMs: 3, reason: 'ip-observed')!;
      expect(drift.ipChanged, isTrue);
      expect(drift.egressChanged, isFalse);
    });
  });
}
