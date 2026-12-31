// 期 3 Slice C:代理池「降级裁决」实现——sing-box 二进制不集成。
//
// 降级 verdict(依据 reports/phase0-spike.md §5 + 统一计划 §4/D2):
// - sing-box/libbox 为 GPL-3.0-or-later,静态链接进 APK 即整包 GPL
//   分发义务,与 DSH 现许可形态兼容性未经裁决,是期 3 出口一票否决项;
// - libbox 未裁剪约 60MB/ABI,进包须 arm64-only+裁剪 build tags+
//   分 ABI,精确体积未实测,不可接受地先行引入;
// - 供应链:MAAM 形态为构建时下载预编译二进制且未见 checksum 校验,
//   DSH 不得照抄;合格形态须源码自建+版本/commit 钉死+可复现构建+
//   产物哈希进签名更新链,三关未就绪。
// 故本期维持「粘性模板+节点清单」降级形态:池功能由外部 Resin 类
// 服务/单代理承接,本层只做纯 Dart 分配逻辑(无网络、无订阅拉取、
// 无测速、无原生二进制),sing-box 池后置到期 3 出口评审三关
// (GPL 兼容裁决→裁剪体积实测→自建供应链)全过再议,不静默引入。
//
// 不变量(与 proxy_binding.dart 期 1 契约同口径):
// - 无直连结果类型:池空/节点不可用/手动钉缺失一律抛错,不出站,
//   绝不降级直连(directFallbackAllowed 恒 false,不可配置);
// - TLS 降级恒禁止(tlsDowngradeForbidden 恒 true,不可配置):
//   订阅/端点拉取失败即报错,不得降级明文或跳过证书校验;
// - 节点钉定:哈希钉定(账号 uuid 稳定哈希,节点序无关)或手动固定;
//   钉定节点不可用不静默换节点——故障转移是显式动作,必须先确认
//   「IP 将变」并产出审计记录,未确认一律拒绝转移;
// - 账号数>节点数(超额)分配期即告警,必然撞节点不静默;
// - 只存不透明引用(nodeId/endpointRef/templateId),代理凭据真值
//   只进 vault,永不进本模型/审计/日志。
import 'dart:convert';

import '../gate/account_channel_gate.dart' show isValidAccountId;
import 'proxy_binding.dart';

/// 池来源类型。刻意没有 direct(直连不是来源),也没有 singBox
/// (二进制未集成,见文件头降级 verdict;评审三关全过前不得新增)。
enum ProxyPoolSourceKind { stickyTemplate, nodeList }

/// 节点钉定方式:哈希钉定或手动固定,二者必居其一,无随机漂移。
enum ProxyNodePinning { hash, manual }

enum ProxyPoolError {
  emptyPool, // 节点清单为空,无出口可分配
  duplicateNode, // 同 nodeId 两条,清单畸形
  nodeUnavailable, // 钉定节点已探测不可用(fail-closed,不换不直连)
  manualPinMissing, // 手动钉定模式下账号无钉
  manualPinUnknownNode, // 手动钉指向清单外节点
  duplicateAccount, // 同账号重复分配,违反 1:1
  duplicateEgress, // 同出口分配给多账号,assignAll 拒绝
  invalidAccount, // 账号 id 不合法
  invalidConfig, // 来源配置畸形(引用形/容量等)
  tlsDowngradeForbidden, // 试图降级 TLS/跳过校验
  failoverNotConfirmed, // 未确认 IP 变化就要求转移
  failoverUnsupported, // 该来源不支持池内转移(粘性模板)
  noHealthyNode, // 转移时无其他健康节点
}

class ProxyPoolException implements Exception {
  const ProxyPoolException(this.error, [this.accountId]);
  final ProxyPoolError error;
  final String? accountId;
  String get code => 'PROXY_POOL_${error.name.toUpperCase()}';
  @override
  String toString() => 'ProxyPoolException($code, account=$accountId)';
}

// 与 proxy_binding 同口径:引用只许不透明 id 字符集,斜杠/
// 冒号/等号形明文与拼键歧义一律拒绝(phase06b)。
bool _validRef(String? r) =>
    r != null &&
    r.isNotEmpty &&
    r.length <= 256 &&
    RegExp(r'^[A-Za-z0-9][A-Za-z0-9._~-]*$').hasMatch(r);

bool _validIp(String ip) => normalizeEgressIp(ip) != null;

/// FNV-1a 32 位稳定哈希:跨进程/跨版本确定,不用 String.hashCode
/// (其稳定性无保证),钉定结果重启后不变。
int _stableHash(String s) {
  var h = 0x811c9dc5;
  for (final b in utf8.encode(s)) {
    h ^= b;
    h = (h * 0x01000193) & 0xffffffff;
  }
  return h;
}

/// 池节点(节点清单来源):只含引用与探测注入的观测态,无凭据。
class ProxyPoolNode {
  ProxyPoolNode({
    required this.nodeId,
    required this.endpointRef,
    this.observedEgressIp,
    this.healthy = true,
  }) {
    if (!_validRef(nodeId) || !_validRef(endpointRef)) {
      throw ArgumentError('PROXY_POOL_NODE_REF_INVALID');
    }
    if (observedEgressIp != null && !_validIp(observedEgressIp!)) {
      throw ArgumentError('PROXY_POOL_NODE_IP_INVALID');
    }
  }

  final String nodeId;
  final String endpointRef;
  final String? observedEgressIp; // 探测注入,未探测为 null
  final bool healthy; // 探测注入;false=已知不可用

  ProxyPoolNode withHealth(bool healthy, {String? observedEgressIp}) =>
      ProxyPoolNode(
        nodeId: nodeId,
        endpointRef: endpointRef,
        observedEgressIp: observedEgressIp ?? this.observedEgressIp,
        healthy: healthy,
      );
}

/// 一次分配结果。只能由池来源 resolve 产出(构造私有),不存在
/// 「直连分配」;toBinding 落到期 1 的 1:1 绑定契约。
class ProxyPoolAssignment {
  const ProxyPoolAssignment._({
    required this.accountId,
    required this.poolId,
    required this.sourceKind,
    required this.pinning,
    this.nodeId,
    this.endpointRef,
    this.template,
    this.provider,
    this.stickyUsername,
    this.observedEgressIp,
  });

  final String accountId;
  final String poolId;
  final ProxyPoolSourceKind sourceKind;
  final ProxyNodePinning? pinning; // nodeList 才有;粘性为 null
  final String? nodeId; // nodeList
  final String? endpointRef; // nodeList 节点端点引用(出口身份一部分)
  final ProxyStickyTemplate? template; // stickyTemplate
  final String? provider; // stickyTemplate 渲染用
  final String? stickyUsername; // {account}/{provider} 渲染结果
  final String? observedEgressIp;

  /// 恒 false 且不可配置:出口不可用只能抛错,绝不直连。
  bool get directFallbackAllowed => false;

  /// 恒 true 且不可配置:订阅/端点拉取不得降级 TLS。
  bool get tlsDowngradeForbidden => true;

  /// 出口身份键与可用性键:经期 1 绑定契约单源派生,不另立口径。
  ProxyBinding bindingAt(int boundAtMs) => switch (sourceKind) {
    ProxyPoolSourceKind.nodeList => ProxyBinding.poolNode(
      accountId: accountId,
      poolId: poolId,
      nodeId: nodeId!,
      boundAtMs: boundAtMs,
      observedEgressIp: observedEgressIp,
    ),
    ProxyPoolSourceKind.stickyTemplate => ProxyBinding.sticky(
      accountId: accountId,
      template: template!,
      provider: provider!,
      boundAtMs: boundAtMs,
      observedEgressIp: observedEgressIp,
    ),
  };

  /// 出口身份含 endpointRef:同 nodeId 换端点/异 nodeId 同端点
  /// 不得同键或异键冒充不同出口。粘性键已含模板 endpointRef。
  String get egressKey => switch (sourceKind) {
    ProxyPoolSourceKind.nodeList => 'pool:$poolId/$nodeId@$endpointRef',
    ProxyPoolSourceKind.stickyTemplate => bindingAt(0).egressKey,
  };
  String get availabilityKey => bindingAt(0).availabilityKey;

  Map<String, Object?> toJson() => {
    'accountId': accountId,
    'poolId': poolId,
    'sourceKind': sourceKind.name,
    if (pinning != null) 'pinning': pinning!.name,
    if (nodeId != null) 'nodeId': nodeId,
    if (endpointRef != null) 'endpointRef': endpointRef,
    if (template != null) ...{
      'templateId': template!.templateId,
      'templateEndpointRef': template!.endpointRef,
      // 渲染用户名不进 JSON/审计:半个凭据,只留模板引用(phase06b)。
      'provider': provider,
    },
    if (observedEgressIp != null) 'observedEgressIp': observedEgressIp,
    'directFallbackAllowed': directFallbackAllowed,
    'tlsDowngradeForbidden': tlsDowngradeForbidden,
  };
}

/// 池来源接口:两种降级来源(粘性模板/节点清单)共用同一分配面。
/// 实现不得产出直连结果,不得在 resolve 内静默换出口。
abstract interface class ProxyPoolSource {
  String get poolId;
  ProxyPoolSourceKind get kind;

  /// 容量(节点数/声明的粘性会话数);未知为 null,不臆造超额判定。
  int? get capacity;

  /// 恒 true:本接口无关闭 TLS 降级禁令的配置面。
  bool get tlsDowngradeForbidden;

  /// 为账号解析出口。失败一律抛 ProxyPoolException/ArgumentError,
  /// 不返回空/直连。stickyTemplate 来源必须给 [provider] 渲染模板。
  ProxyPoolAssignment resolve(String accountId, {String? provider});
}

void _requireAccount(String accountId) {
  if (!isValidAccountId(accountId)) {
    throw ProxyPoolException(ProxyPoolError.invalidAccount, accountId);
  }
}

/// 粘性模板来源:外部 Resin 类服务承接池功能,本层只做
/// {account}/{provider}(及期 1 已支持的 {short_uuid})占位替换。
/// 模板无账号级占位/未知占位在 ProxyStickyTemplate 建模期即拒绝。
class StickyTemplatePoolSource implements ProxyPoolSource {
  StickyTemplatePoolSource({
    required this.poolId,
    required this.template,
    this.declaredCapacity,
  }) {
    if (!_validRef(poolId)) throw ArgumentError('PROXY_POOL_ID_INVALID');
    if (declaredCapacity != null && declaredCapacity! <= 0) {
      throw ArgumentError('PROXY_POOL_CAPACITY_INVALID');
    }
  }

  @override
  final String poolId;
  final ProxyStickyTemplate template;

  /// 外部服务声明的并发粘性会话容量;未声明为 null(不臆造超额)。
  final int? declaredCapacity;

  @override
  ProxyPoolSourceKind get kind => ProxyPoolSourceKind.stickyTemplate;
  @override
  int? get capacity => declaredCapacity;
  @override
  bool get tlsDowngradeForbidden => true;

  @override
  ProxyPoolAssignment resolve(String accountId, {String? provider}) {
    _requireAccount(accountId);
    if (provider == null || !_validRef(provider)) {
      // 缺 provider 渲染不出粘性用户名:抛错,不用空串/默认值凑出口。
      throw ProxyPoolException(ProxyPoolError.invalidConfig, accountId);
    }
    return ProxyPoolAssignment._(
      accountId: accountId,
      poolId: poolId,
      sourceKind: kind,
      pinning: null,
      template: template,
      provider: provider,
      stickyUsername: template.renderUsername(
        accountId: accountId,
        provider: provider,
      ),
    );
  }
}

/// 节点清单来源:显式节点列表+钉定。哈希钉定按 poolId+accountId
/// 稳定哈希落节点(清单输入序无关,内部按 nodeId 排序);手动钉定
/// 按 manualPins 固定。钉定节点不可用抛 nodeUnavailable——
/// 不静默改钉其他节点(换 IP 须走显式 failover+确认)。
class NodeListPoolSource implements ProxyPoolSource {
  NodeListPoolSource({
    required this.poolId,
    required List<ProxyPoolNode> nodes,
    this.pinning = ProxyNodePinning.hash,
    Map<String, String> manualPins = const {},
  }) : nodes = List.unmodifiable(
         [...nodes]..sort((a, b) => a.nodeId.compareTo(b.nodeId)),
       ),
       manualPins = Map.unmodifiable(manualPins) {
    if (!_validRef(poolId)) throw ArgumentError('PROXY_POOL_ID_INVALID');
    if (this.nodes.isEmpty) {
      throw const ProxyPoolException(ProxyPoolError.emptyPool);
    }
    final seen = <String>{};
    for (final n in this.nodes) {
      if (!seen.add(n.nodeId)) {
        throw const ProxyPoolException(ProxyPoolError.duplicateNode);
      }
    }
    for (final e in this.manualPins.entries) {
      if (!isValidAccountId(e.key)) {
        throw ProxyPoolException(ProxyPoolError.invalidAccount, e.key);
      }
      // 钉指向清单外节点在建模期即拒绝,不等分配时才爆/被忽略。
      if (!seen.contains(e.value)) {
        throw ProxyPoolException(ProxyPoolError.manualPinUnknownNode, e.key);
      }
    }
  }

  @override
  final String poolId;
  final List<ProxyPoolNode> nodes; // 按 nodeId 排序,不可变
  final ProxyNodePinning pinning;
  final Map<String, String> manualPins; // accountId -> nodeId

  @override
  ProxyPoolSourceKind get kind => ProxyPoolSourceKind.nodeList;
  @override
  int? get capacity => nodes.length;
  @override
  bool get tlsDowngradeForbidden => true;

  ProxyPoolNode _pinnedNode(String accountId) => switch (pinning) {
    ProxyNodePinning.hash =>
      nodes[_stableHash('$poolId/$accountId') % nodes.length],
    ProxyNodePinning.manual => _manualNode(accountId),
  };

  ProxyPoolNode _manualNode(String accountId) {
    final nodeId = manualPins[accountId];
    if (nodeId == null) {
      // 无钉不自动哈希兜底:手动模式下未钉=未配置,fail-closed。
      throw ProxyPoolException(ProxyPoolError.manualPinMissing, accountId);
    }
    return nodes.firstWhere((n) => n.nodeId == nodeId);
  }

  ProxyPoolAssignment _assignment(String accountId, ProxyPoolNode node) =>
      ProxyPoolAssignment._(
        accountId: accountId,
        poolId: poolId,
        sourceKind: kind,
        pinning: pinning,
        nodeId: node.nodeId,
        endpointRef: node.endpointRef,
        observedEgressIp: node.observedEgressIp,
      );

  @override
  ProxyPoolAssignment resolve(String accountId, {String? provider}) {
    _requireAccount(accountId);
    final node = _pinnedNode(accountId);
    if (!node.healthy) {
      throw ProxyPoolException(ProxyPoolError.nodeUnavailable, accountId);
    }
    return _assignment(accountId, node);
  }
}

/// 故障转移结果:ipChangeSignalled 恒 true——转移必然可能换出口
/// IP,调用方必须把这一信号提示用户并落审计,不得静默生效。
/// 本结果只是「已确认的转移提案」:不改来源钉定,调用方须把
/// next.bindingAt(...) 持久化为新绑定后才算生效。
class ProxyPoolFailover {
  const ProxyPoolFailover._(this.previous, this.next, this.change);
  final ProxyPoolAssignment previous;
  final ProxyPoolAssignment next;
  final ProxyBindingChange change; // reason=failover-confirmed

  /// 恒 true:转移即显式信号 IP 已变/将变,与观测 IP 是否已知无关。
  bool get ipChangeSignalled => true;

  /// 观测 IP 双知且不同才为 true;未知时靠 ipChangeSignalled 提示。
  bool get ipChanged => change.ipChanged;
  bool get isRiskEvent => change.isRiskEvent;
}

/// 代理池:在来源之上做批量分配、超额/撞出口告警、TLS 守卫与
/// 显式故障转移。纯逻辑无 IO:健康态/IP 观测由调用方注入来源。
class ProxyPool {
  const ProxyPool(this.source);
  final ProxyPoolSource source;

  String get poolId => source.poolId;
  bool get directFallbackAllowed => false;
  bool get tlsDowngradeForbidden => true;

  ProxyPoolAssignment assign(String accountId, {String? provider}) =>
      source.resolve(accountId, provider: provider);

  /// 批量分配:同账号重复即抛(1:1),任一账号失败整批抛错,
  /// 不产出「部分账号有出口、其余直连」的半成品。同出口
  /// (同 egressKey,或 nodeList 同 endpointRef)分给多账号
  /// 直接拒绝,不只告警后照常供数。
  List<ProxyPoolAssignment> assignAll(
    List<String> accountIds, {
    String? provider,
    String? Function(String accountId)? providerOf,
  }) {
    final seen = <String>{};
    for (final id in accountIds) {
      if (!seen.add(id))
        throw ProxyPoolException(ProxyPoolError.duplicateAccount, id);
    }
    final assignments = [
      for (final id in accountIds)
        assign(id, provider: providerOf?.call(id) ?? provider),
    ];
    final egressSeen = <String>{};
    for (final a in assignments) {
      final dupKey = !egressSeen.add(a.egressKey);
      final dupEndpoint = a.sourceKind == ProxyPoolSourceKind.nodeList &&
          !egressSeen.add('endpoint:${a.endpointRef}');
      if (dupKey || dupEndpoint) {
        throw ProxyPoolException(ProxyPoolError.duplicateEgress, a.accountId);
      }
    }
    return assignments;
  }

  /// 超额+撞出口告警(分配期):账号数>容量必然撞节点/会话;
  /// 同节点/同观测 IP 经期 1 detectDuplicateEgress 同口径判定。
  /// 容量未知(粘性未声明)不臆造超额,但撞出口仍判定。
  List<ProxyEgressWarning> warningsFor(List<ProxyPoolAssignment> assignments) {
    final seen = <String>{};
    for (final a in assignments) {
      if (a.poolId != poolId) {
        throw ProxyPoolException(ProxyPoolError.invalidConfig, a.accountId);
      }
      if (!seen.add(a.accountId)) {
        throw ProxyPoolException(ProxyPoolError.duplicateAccount, a.accountId);
      }
    }
    final cap = source.capacity;
    final warnings = detectDuplicateEgress(
      [for (final a in assignments) a.bindingAt(0)],
      poolNodeCounts: {if (cap != null) poolId: cap},
    );
    // detectDuplicateEgress 的超额判定只覆盖 poolNode 绑定;粘性
    // 来源声明容量时在此补同口径告警,避免两套标准。
    if (cap != null &&
        source.kind == ProxyPoolSourceKind.stickyTemplate &&
        assignments.length > cap) {
      warnings.add(
        ProxyEgressWarning(
          ProxyEgressWarningKind.poolOverSubscribed,
          [for (final a in assignments) a.accountId]..sort(),
          '$poolId:${assignments.length}>$cap',
        ),
      );
      warnings.sort((a, b) {
        final k = a.kind.index.compareTo(b.kind.index);
        return k != 0 ? k : a.detail.compareTo(b.detail);
      });
    }
    return warnings;
  }

  /// TLS 守卫:订阅/端点拉取(调用方执行,本层无网络)前调用。
  /// 试图降级明文/跳过校验,或 TLS 未验证通过,一律抛错——
  /// 拉取失败只能报错重试,不得降级(纠正 MAAM 订阅拉取降级)。
  void requireSecureFetch({
    required bool tlsVerified,
    bool downgradeRequested = false,
  }) {
    if (downgradeRequested || !tlsVerified) {
      throw const ProxyPoolException(ProxyPoolError.tlsDowngradeForbidden);
    }
  }

  /// 显式故障转移(仅节点清单来源):未确认 IP 变化一律拒绝;
  /// 目标为排序环上当前节点之后的下一个健康节点(确定性,不随机);
  /// 无其他健康节点抛 noHealthyNode——不出站,不直连,不原地假装。
  ProxyPoolFailover failover(
    ProxyPoolAssignment current, {
    required bool confirmedIpChange,
    required int changedAtMs,
    List<ProxyPoolAssignment> others = const [],
  }) {
    if (current.poolId != poolId || current.sourceKind != source.kind) {
      throw ProxyPoolException(ProxyPoolError.invalidConfig, current.accountId);
    }
    if (!confirmedIpChange) {
      throw ProxyPoolException(
        ProxyPoolError.failoverNotConfirmed,
        current.accountId,
      );
    }
    final src = source;
    if (src is! NodeListPoolSource) {
      // 粘性会话由外部服务持有,池内无节点可换;换出口须走重新
      // 绑定(新模板/新服务)审计,不在此静默模拟转移。
      throw ProxyPoolException(
        ProxyPoolError.failoverUnsupported,
        current.accountId,
      );
    }
    final idx = src.nodes.indexWhere((n) => n.nodeId == current.nodeId);
    if (idx < 0) {
      throw ProxyPoolException(ProxyPoolError.invalidConfig, current.accountId);
    }
    // 转移目标不得与他人现出口撞节点/撞观测 IP(同 IP 多账号
    // 正是抗封要避的形态);全撞则 noHealthyNode 不硬转(phase06b)。
    final otherKeys = {for (final o in others) if (o.accountId != current.accountId) o.egressKey};
    final otherIps = {
      for (final o in others)
        if (o.accountId != current.accountId && o.observedEgressIp != null)
          normalizeEgressIp(o.observedEgressIp!),
    };
    ProxyPoolNode? target;
    for (var step = 1; step < src.nodes.length; step++) {
      final cand = src.nodes[(idx + step) % src.nodes.length];
      if (!cand.healthy) continue;
      final candKey = src._assignment(current.accountId, cand).egressKey;
      final candIp = cand.observedEgressIp == null
          ? null
          : normalizeEgressIp(cand.observedEgressIp!);
      if (otherKeys.contains(candKey) ||
          (candIp != null && otherIps.contains(candIp))) {
        continue;
      }
      target = cand;
      break;
    }
    if (target == null) {
      throw ProxyPoolException(ProxyPoolError.noHealthyNode, current.accountId);
    }
    final next = src._assignment(current.accountId, target);
    final change = diffBinding(
      current.bindingAt(0),
      next.bindingAt(changedAtMs),
      changedAtMs: changedAtMs,
      reason: 'failover-confirmed',
    )!;
    return ProxyPoolFailover._(current, next, change);
  }
}
