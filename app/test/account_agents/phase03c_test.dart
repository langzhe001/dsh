// 期 3 Slice C 负例:代理池降级形态(sing-box 不集成)。
// 核心断言:无直连/无 sing-box 来源、TLS 降级恒禁、钉定稳定且
// 不可用不静默换、超额分配期告警、故障转移未确认拒绝/确认必
// 显式信号 IP 变化。
import 'package:dsh_app/account_agents/proxy/proxy_binding.dart';
import 'package:dsh_app/account_agents/proxy/proxy_pool.dart';
import 'package:flutter_test/flutter_test.dart';

ProxyStickyTemplate _tpl({String user = 'u-{account}-{provider}'}) =>
    ProxyStickyTemplate(
      templateId: 'tpl1',
      endpointRef: 'resin-ep',
      usernameTemplate: user,
    );

ProxyPool _stickyPool({int? capacity, ProxyStickyTemplate? t}) => ProxyPool(
  StickyTemplatePoolSource(
    poolId: 'resin',
    template: t ?? _tpl(),
    declaredCapacity: capacity,
  ),
);

ProxyPoolNode _node(String id, {bool healthy = true, String? ip}) =>
    ProxyPoolNode(
      nodeId: id,
      endpointRef: 'ep-$id',
      healthy: healthy,
      observedEgressIp: ip,
    );

ProxyPool _nodePool(
  List<ProxyPoolNode> nodes, {
  ProxyNodePinning pinning = ProxyNodePinning.hash,
  Map<String, String> manualPins = const {},
}) => ProxyPool(
  NodeListPoolSource(
    poolId: 'pool1',
    nodes: nodes,
    pinning: pinning,
    manualPins: manualPins,
  ),
);

bool _throwsPool(void Function() f, ProxyPoolError e) {
  try {
    f();
    return false;
  } on ProxyPoolException catch (x) {
    return x.error == e;
  }
}

void main() {
  group('降级 verdict:无直连/无 sing-box/TLS 降级恒禁', () {
    test('来源枚举只有粘性模板与节点清单', () {
      expect(ProxyPoolSourceKind.values.map((k) => k.name), [
        'stickyTemplate',
        'nodeList',
      ]);
    });
    test('directFallbackAllowed/tlsDowngradeForbidden 恒定不可配置', () {
      for (final pool in [
        _stickyPool(),
        _nodePool([_node('n1')]),
      ]) {
        expect(pool.directFallbackAllowed, isFalse);
        expect(pool.tlsDowngradeForbidden, isTrue);
        expect(pool.source.tlsDowngradeForbidden, isTrue);
        final a = pool.assign('a1', provider: 'hark');
        expect(a.directFallbackAllowed, isFalse);
        expect(a.tlsDowngradeForbidden, isTrue);
        expect(a.toJson()['directFallbackAllowed'], isFalse);
        expect(a.toJson()['tlsDowngradeForbidden'], isTrue);
      }
    });
    test('TLS 守卫:降级请求/未验证一律抛,验证通过才放行', () {
      final pool = _stickyPool();
      expect(
        _throwsPool(
          () => pool.requireSecureFetch(
            tlsVerified: true,
            downgradeRequested: true,
          ),
          ProxyPoolError.tlsDowngradeForbidden,
        ),
        isTrue,
      );
      expect(
        _throwsPool(
          () => pool.requireSecureFetch(tlsVerified: false),
          ProxyPoolError.tlsDowngradeForbidden,
        ),
        isTrue,
      );
      pool.requireSecureFetch(tlsVerified: true); // 不抛
    });
  });

  group('粘性模板来源:{account}/{provider} 替换', () {
    test('渲染用户名,不同账号不同出口键,落绑定契约一致', () {
      final pool = _stickyPool();
      final a1 = pool.assign('a1', provider: 'hark');
      final a2 = pool.assign('a2', provider: 'hark');
      expect(a1.stickyUsername, 'u-a1-hark');
      expect(a1.egressKey, 'sticky:resin-ep:u-a1-hark');
      expect(a1.egressKey, isNot(a2.egressKey));
      expect(a1.bindingAt(7).sourceType, ProxySourceType.stickyTemplate);
      expect(a1.availabilityKey, 'resin-ep');
      expect(pool.warningsFor([a1, a2]), isEmpty); // 同模板不同账号不撞
    });
    test('缺 provider 不凑出口;非法账号抛错', () {
      final pool = _stickyPool();
      expect(
        _throwsPool(() => pool.assign('a1'), ProxyPoolError.invalidConfig),
        isTrue,
      );
      expect(
        _throwsPool(
          () => pool.assign('a1', provider: 'x y'),
          ProxyPoolError.invalidConfig,
        ),
        isTrue,
      );
      expect(
        _throwsPool(
          () => pool.assign('../evil', provider: 'hark'),
          ProxyPoolError.invalidAccount,
        ),
        isTrue,
      );
    });
    test('模板无账号占位/未知占位建模期拒绝(期 1 口径)', () {
      expect(() => _tpl(user: 'u-{provider}'), throwsArgumentError);
      expect(() => _tpl(user: 'u-{account}-{region}'), throwsArgumentError);
      expect(() => _stickyPool(capacity: 0), throwsArgumentError);
    });
    test('声明容量超额告警;未声明容量不臆造', () {
      final capped = _stickyPool(capacity: 2);
      final as = capped.assignAll(['a1', 'a2', 'a3'], provider: 'hark');
      final w = capped.warningsFor(as);
      expect(w.single.kind, ProxyEgressWarningKind.poolOverSubscribed);
      expect(w.single.accountIds, ['a1', 'a2', 'a3']);
      expect(w.single.detail, 'resin:3>2');
      final uncapped = _stickyPool();
      expect(
        uncapped.warningsFor(
          uncapped.assignAll(['a1', 'a2', 'a3'], provider: 'hark'),
        ),
        isEmpty,
      );
    });
  });

  group('节点清单:哈希/手动钉定', () {
    test('哈希钉定稳定且与清单输入序无关,并能分散到多节点', () {
      final nodes = [_node('n1'), _node('n2'), _node('n3'), _node('n4')];
      final p1 = _nodePool(nodes);
      final p2 = _nodePool(nodes.reversed.toList());
      final hit = <String>{};
      for (var i = 1; i <= 40; i++) {
        final id = 'acct$i';
        final a = p1.assign(id);
        expect(a.nodeId, p1.assign(id).nodeId, reason: id); // 重复分配不变
        expect(a.nodeId, p2.assign(id).nodeId, reason: id); // 输入序无关
        expect(a.pinning, ProxyNodePinning.hash);
        expect(a.egressKey, 'pool:pool1/${a.nodeId}');
        hit.add(a.nodeId!);
      }
      expect(hit.length, greaterThan(1)); // 非全挤一节点
    });
    test('手动钉定按钉走;无钉/钉清单外节点拒绝,不哈希兜底', () {
      final pool = _nodePool(
        [_node('n1'), _node('n2')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n2'},
      );
      expect(pool.assign('a1').nodeId, 'n2');
      expect(
        _throwsPool(() => pool.assign('a2'), ProxyPoolError.manualPinMissing),
        isTrue,
      );
      expect(
        _throwsPool(
          () => _nodePool(
            [_node('n1')],
            pinning: ProxyNodePinning.manual,
            manualPins: {'a1': 'ghost'},
          ),
          ProxyPoolError.manualPinUnknownNode,
        ),
        isTrue,
      );
    });
    test('空池/重复节点/凭据形引用建模期拒绝', () {
      expect(
        _throwsPool(() => _nodePool([]), ProxyPoolError.emptyPool),
        isTrue,
      );
      expect(
        _throwsPool(
          () => _nodePool([_node('n1'), _node('n1')]),
          ProxyPoolError.duplicateNode,
        ),
        isTrue,
      );
      expect(
        () => ProxyPoolNode(nodeId: 'n1', endpointRef: 'socks5://u:p@h:1'),
        throwsArgumentError,
      );
      expect(() => _node('n1', ip: '999.1.1.1'), throwsArgumentError);
    });
    test('钉定节点不可用抛 nodeUnavailable,不静默换节点不直连', () {
      final manual = _nodePool(
        [_node('n1', healthy: false), _node('n2')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1'},
      );
      expect(
        _throwsPool(() => manual.assign('a1'), ProxyPoolError.nodeUnavailable),
        isTrue,
      );
      final hash = _nodePool([_node('n1', healthy: false)]);
      expect(
        _throwsPool(() => hash.assign('a1'), ProxyPoolError.nodeUnavailable),
        isTrue,
      );
    });
    test('批量分配同账号重复抛;任一失败整批抛', () {
      final pool = _nodePool([_node('n1'), _node('n2')]);
      expect(
        _throwsPool(
          () => pool.assignAll(['a1', 'a1']),
          ProxyPoolError.duplicateAccount,
        ),
        isTrue,
      );
      final manual = _nodePool(
        [_node('n1')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1'},
      );
      expect(
        _throwsPool(
          () => manual.assignAll(['a1', 'a2']),
          ProxyPoolError.manualPinMissing,
        ),
        isTrue,
      );
    });
  });

  group('超额告警:账号数>节点数', () {
    test('3 账号 2 节点分配期告警且撞节点同报;不超额无超额告警', () {
      final pool = _nodePool(
        [_node('n1'), _node('n2')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1', 'a2': 'n2', 'a3': 'n1'},
      );
      final w = pool.warningsFor(pool.assignAll(['a1', 'a2', 'a3']));
      final over = w.where(
        (x) => x.kind == ProxyEgressWarningKind.poolOverSubscribed,
      );
      expect(over.single.detail, 'pool1:3>2');
      expect(over.single.accountIds, ['a1', 'a2', 'a3']);
      expect(
        w.any((x) => x.kind == ProxyEgressWarningKind.sameEgressKey),
        isTrue,
      );
      final ok = pool.warningsFor(pool.assignAll(['a1', 'a2']));
      expect(
        ok.where((x) => x.kind == ProxyEgressWarningKind.poolOverSubscribed),
        isEmpty,
      );
      expect(ok, isEmpty);
    });
    test('同观测 IP 不同节点也告警;异池分配混入拒绝', () {
      final pool = _nodePool(
        [_node('n1', ip: '1.2.3.4'), _node('n2', ip: '1.2.3.4')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1', 'a2': 'n2'},
      );
      final w = pool.warningsFor(pool.assignAll(['a1', 'a2']));
      expect(w.single.kind, ProxyEgressWarningKind.sameObservedIp);
      final foreign = _stickyPool().assign('a9', provider: 'hark');
      expect(
        _throwsPool(
          () => pool.warningsFor([foreign]),
          ProxyPoolError.invalidConfig,
        ),
        isTrue,
      );
    });
  });

  group('故障转移:显式信号 IP 变化', () {
    ProxyPool manualPool() => _nodePool(
      [_node('n1', ip: '1.2.3.4'), _node('n2', ip: '5.6.7.8'), _node('n3')],
      pinning: ProxyNodePinning.manual,
      manualPins: {'a1': 'n1'},
    );

    test('未确认 IP 变化拒绝转移', () {
      final pool = manualPool();
      final cur = pool.assign('a1');
      expect(
        _throwsPool(
          () => pool.failover(cur, confirmedIpChange: false, changedAtMs: 99),
          ProxyPoolError.failoverNotConfirmed,
        ),
        isTrue,
      );
    });
    test('确认后转移:换节点+信号恒真+审计风险事件+IP 变化检出', () {
      final pool = manualPool();
      final cur = pool.assign('a1');
      final f = pool.failover(cur, confirmedIpChange: true, changedAtMs: 99);
      expect(f.next.nodeId, 'n2'); // 排序环上下一个健康节点,确定性
      expect(f.ipChangeSignalled, isTrue);
      expect(f.ipChanged, isTrue);
      expect(f.isRiskEvent, isTrue);
      expect(f.change.reason, 'failover-confirmed');
      expect(f.change.oldEgressKey, 'pool:pool1/n1');
      expect(f.change.newEgressKey, 'pool:pool1/n2');
      expect(f.change.toJson()['ipChanged'], isTrue);
      // 提案不改来源钉定:持久化新绑定前,resolve 仍是旧钉。
      expect(pool.assign('a1').nodeId, 'n1');
    });
    test('观测 IP 未知仍信号 IP 将变;跳过不健康节点', () {
      final pool = _nodePool(
        [_node('n1'), _node('n2', healthy: false), _node('n3')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1'},
      );
      final f = pool.failover(
        pool.assign('a1'),
        confirmedIpChange: true,
        changedAtMs: 1,
      );
      expect(f.next.nodeId, 'n3');
      expect(f.ipChangeSignalled, isTrue);
      expect(f.ipChanged, isFalse); // 未知不臆造已变,靠信号提示
      expect(f.isRiskEvent, isTrue); // 换出口本身即风险事件
    });
    test('无其他健康节点抛 noHealthyNode,不直连不原地假装', () {
      final single = _nodePool(
        [_node('n1')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1'},
      );
      expect(
        _throwsPool(
          () => single.failover(
            single.assign('a1'),
            confirmedIpChange: true,
            changedAtMs: 1,
          ),
          ProxyPoolError.noHealthyNode,
        ),
        isTrue,
      );
      final restDown = _nodePool(
        [_node('n1'), _node('n2', healthy: false)],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1'},
      );
      expect(
        _throwsPool(
          () => restDown.failover(
            restDown.assign('a1'),
            confirmedIpChange: true,
            changedAtMs: 1,
          ),
          ProxyPoolError.noHealthyNode,
        ),
        isTrue,
      );
    });
    test('粘性来源不支持池内转移;异池分配拒绝', () {
      final sticky = _stickyPool();
      final a = sticky.assign('a1', provider: 'hark');
      expect(
        _throwsPool(
          () => sticky.failover(a, confirmedIpChange: true, changedAtMs: 1),
          ProxyPoolError.failoverUnsupported,
        ),
        isTrue,
      );
      expect(
        _throwsPool(
          () =>
              manualPool().failover(a, confirmedIpChange: true, changedAtMs: 1),
          ProxyPoolError.invalidConfig,
        ),
        isTrue,
      );
    });
  });

  test('分配 JSON 无凭据形字段', () {
    final a = _stickyPool().assign('a1', provider: 'hark');
    expect(
      a.toJson().keys.any(
        (k) =>
            k.toLowerCase().contains('password') ||
            k.contains('Url') ||
            k.contains('secret'),
      ),
      isFalse,
    );
  });
}
