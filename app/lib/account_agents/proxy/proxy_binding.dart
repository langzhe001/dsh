// 代理 1:1 fail-closed 绑定契约(统一计划 §4 第一/三件,期1 无池):
// - 每账号显式绑定恰一个出口:单代理 / 池节点 / 粘性模板实例;
// - 本文件不存在「直连」结果类型:未绑、配置读不出、出口不可用
//   一律抛 ProxyBindingException,调用方不得降级直连(BotArk 语义);
// - 绑定只存不透明引用(endpointRef/nodeId/templateId),代理凭据
//   真值只进 vault(kind=proxyUrl 等),永不进本模型/审计/日志;
// - 绑定变更与出口 IP 变化产出审计记录(旧→新+时间点),中途换
//   IP 是风险事件,须提示用户,不静默;
// - 同出口查重:同观测 IP / 同单代理 / 同池节点 / 粘性用户名撞车 /
//   账号数>池节点数必然撞节点,分配期即告警(两边原项目都没有)。
// 纯逻辑无 IO:可用性探测与 IP 观测由调用方注入(gate 放行后才
// 可探测),本层只做判定,便于负例全覆盖。
import 'dart:convert';

import '../gate/account_channel_gate.dart' show isValidAccountId;

/// 出口来源类型。刻意没有 direct/none:无绑定不是一种来源。
enum ProxySourceType { single, poolNode, stickyTemplate }

/// 绑定解析失败码。任一失败都意味着「不出站」,不是「直连」。
enum ProxyBindingError {
  unbound, // 账号无绑定
  configUnreadable, // 配置损坏/畸形/未知形态,读不出
  unavailable, // 已探测且出口不在可用集
  invalidBinding, // 绑定本身不合法(缺字段/模板无账号占位等)
  duplicateAccountBinding, // 同账号两条绑定,违反 1:1
}

class ProxyBindingException implements Exception {
  const ProxyBindingException(this.error, this.accountId);
  final ProxyBindingError error;
  final String accountId;
  String get code => 'PROXY_${error.name.toUpperCase()}';
  @override
  String toString() => 'ProxyBindingException($code, account=$accountId)';
}

bool _validRef(String? r) =>
    r != null &&
    r.isNotEmpty &&
    r.length <= 256 &&
    !r.contains(RegExp(r'[\s\x00-\x1f\x7f]')) &&
    !r.contains('://') && // 引用不是 URL,防凭据真值混入模型
    !r.contains('@');

/// 粘性用户名模板(MAAM 方法):{account}/{provider}/{short_uuid}
/// 占位替换,兼容外部 Resin 类服务。无账号级占位({account} 或
/// {short_uuid})的模板会让所有账号共用同一粘性会话=同出口,
/// 建模期即拒绝;未知占位同样拒绝,不静默原样发出。
class ProxyStickyTemplate {
  ProxyStickyTemplate({
    required this.templateId,
    required this.endpointRef,
    required this.usernameTemplate,
  }) {
    if (!_validRef(templateId) || !_validRef(endpointRef)) {
      throw ArgumentError('PROXY_TEMPLATE_REF_INVALID');
    }
    final placeholders =
        RegExp(r'\{([a-z_]+)\}').allMatches(usernameTemplate).map((m) => m.group(1)!).toSet();
    const known = {'account', 'provider', 'short_uuid'};
    if (placeholders.difference(known).isNotEmpty ||
        usernameTemplate.contains('{') &&
            RegExp(r'\{[^}]*$|\{\}|\{[^a-z_]').hasMatch(usernameTemplate)) {
      throw ArgumentError('PROXY_TEMPLATE_PLACEHOLDER_UNKNOWN');
    }
    if (!placeholders.contains('account') && !placeholders.contains('short_uuid')) {
      throw ArgumentError('PROXY_TEMPLATE_NO_ACCOUNT_PLACEHOLDER');
    }
    // 模板落盘形态校验:只许占位+安全分隔字符,拒绝 URL/@/空白/
    // 控制符/超长——防把代理口令等明文凭据塞进模板落盘。
    if (usernameTemplate.isEmpty || usernameTemplate.length > 256 ||
        usernameTemplate.contains(RegExp(r'[\s\x00-\x1f\x7f@]')) ||
        usernameTemplate.contains('://') ||
        !RegExp(r'^[A-Za-z0-9._~%+\-{}]+$').hasMatch(usernameTemplate)) {
      throw ArgumentError('PROXY_TEMPLATE_PLAINTEXT_OR_INVALID');
    }
  }

  final String templateId;
  final String endpointRef;
  final String usernameTemplate;

  String renderUsername({required String accountId, required String provider}) {
    if (!isValidAccountId(accountId) || !_validRef(provider)) {
      throw ArgumentError('PROXY_TEMPLATE_RENDER_INVALID');
    }
    final shortUuid = accountId.length <= 8 ? accountId : accountId.substring(0, 8);
    final rendered = usernameTemplate
        .replaceAll('{account}', accountId)
        .replaceAll('{provider}', provider)
        .replaceAll('{short_uuid}', shortUuid);
    if (rendered.isEmpty || rendered.length > 256 || rendered.contains(RegExp(r'[\s\x00-\x1f\x7f]'))) {
      throw ArgumentError('PROXY_TEMPLATE_RENDER_INVALID');
    }
    return rendered;
  }
}

/// 一账号一条绑定(1:1)。字段按来源类型互斥校验,多余字段即非法,
/// 防「绑了池节点却残留单代理引用」被误读成另一出口。
class ProxyBinding {
  ProxyBinding._({
    required this.accountId,
    required this.sourceType,
    required this.boundAtMs,
    this.endpointRef,
    this.poolId,
    this.nodeId,
    this.template,
    this.provider,
    this.observedEgressIp,
    this.observedAtMs,
  }) {
    if (!isValidAccountId(accountId) || boundAtMs < 0) {
      throw ArgumentError('PROXY_BINDING_INVALID');
    }
    switch (sourceType) {
      case ProxySourceType.single:
        if (!_validRef(endpointRef) || poolId != null || nodeId != null || template != null) {
          throw ArgumentError('PROXY_BINDING_SINGLE_INVALID');
        }
      case ProxySourceType.poolNode:
        if (!_validRef(poolId) || !_validRef(nodeId) || endpointRef != null || template != null) {
          throw ArgumentError('PROXY_BINDING_POOL_INVALID');
        }
      case ProxySourceType.stickyTemplate:
        if (template == null || !_validRef(provider) || endpointRef != null || poolId != null || nodeId != null) {
          throw ArgumentError('PROXY_BINDING_STICKY_INVALID');
        }
        // 建模期即渲染校验:渲染不出合法粘性用户名不得落绑。
        template!.renderUsername(accountId: accountId, provider: provider!);
    }
    if (observedEgressIp != null && !_validIp(observedEgressIp!)) {
      throw ArgumentError('PROXY_BINDING_IP_INVALID');
    }
  }

  factory ProxyBinding.single({
    required String accountId,
    required String endpointRef,
    required int boundAtMs,
    String? observedEgressIp,
    int? observedAtMs,
  }) =>
      ProxyBinding._(
        accountId: accountId,
        sourceType: ProxySourceType.single,
        boundAtMs: boundAtMs,
        endpointRef: endpointRef,
        observedEgressIp: observedEgressIp,
        observedAtMs: observedAtMs,
      );

  factory ProxyBinding.poolNode({
    required String accountId,
    required String poolId,
    required String nodeId,
    required int boundAtMs,
    String? observedEgressIp,
    int? observedAtMs,
  }) =>
      ProxyBinding._(
        accountId: accountId,
        sourceType: ProxySourceType.poolNode,
        boundAtMs: boundAtMs,
        poolId: poolId,
        nodeId: nodeId,
        observedEgressIp: observedEgressIp,
        observedAtMs: observedAtMs,
      );

  factory ProxyBinding.sticky({
    required String accountId,
    required ProxyStickyTemplate template,
    required String provider,
    required int boundAtMs,
    String? observedEgressIp,
    int? observedAtMs,
  }) =>
      ProxyBinding._(
        accountId: accountId,
        sourceType: ProxySourceType.stickyTemplate,
        boundAtMs: boundAtMs,
        template: template,
        provider: provider,
        observedEgressIp: observedEgressIp,
        observedAtMs: observedAtMs,
      );

  final String accountId;
  final ProxySourceType sourceType;
  final int boundAtMs;
  final String? endpointRef; // single
  final String? poolId; // poolNode
  final String? nodeId; // poolNode
  final ProxyStickyTemplate? template; // stickyTemplate
  final String? provider; // stickyTemplate 渲染用
  final String? observedEgressIp; // 最近观测出口 IP(探测注入)
  final int? observedAtMs;

  /// 出口身份键:查重与可用性判定的单源。粘性以渲染后用户名计,
  /// 同模板不同账号不撞,同渲染名才撞。
  String get egressKey => switch (sourceType) {
        ProxySourceType.single => 'single:$endpointRef',
        ProxySourceType.poolNode => 'pool:$poolId/$nodeId',
        ProxySourceType.stickyTemplate =>
          'sticky:${template!.endpointRef}:${template!.renderUsername(accountId: accountId, provider: provider!)}',
      };

  /// 可用性探测键(availableRefs 的元素形态)。
  String get availabilityKey => switch (sourceType) {
        ProxySourceType.single => endpointRef!,
        ProxySourceType.poolNode => '$poolId/$nodeId',
        ProxySourceType.stickyTemplate => template!.endpointRef,
      };

  ProxyBinding withObservation(String ip, int atMs) => ProxyBinding._(
        accountId: accountId,
        sourceType: sourceType,
        boundAtMs: boundAtMs,
        endpointRef: endpointRef,
        poolId: poolId,
        nodeId: nodeId,
        template: template,
        provider: provider,
        observedEgressIp: ip,
        observedAtMs: atMs,
      );

  Map<String, Object?> toJson() => {
        'accountId': accountId,
        'sourceType': sourceType.name,
        'boundAtMs': boundAtMs,
        if (endpointRef != null) 'endpointRef': endpointRef,
        if (poolId != null) 'poolId': poolId,
        if (nodeId != null) 'nodeId': nodeId,
        if (template != null) ...{
          'templateId': template!.templateId,
          'templateEndpointRef': template!.endpointRef,
          'usernameTemplate': template!.usernameTemplate,
          'provider': provider,
        },
        if (observedEgressIp != null) 'observedEgressIp': observedEgressIp,
        if (observedAtMs != null) 'observedAtMs': observedAtMs,
      };

  /// 严格解析:未知来源/缺字段/多余秘密形字段一律抛
  /// configUnreadable——读不出就停,绝不猜成直连或空绑定。
  factory ProxyBinding.fromJson(Object? raw) {
    ProxyBindingException unreadable(String id) =>
        ProxyBindingException(ProxyBindingError.configUnreadable, id);
    if (raw is! Map) throw unreadable('?');
    final accountId = raw['accountId'];
    final id = accountId is String ? accountId : '?';
    const allowed = {
      'accountId', 'sourceType', 'boundAtMs', 'endpointRef', 'poolId', 'nodeId',
      'templateId', 'templateEndpointRef', 'usernameTemplate', 'provider',
      'observedEgressIp', 'observedAtMs',
    };
    if (raw.keys.any((k) => k is! String || !allowed.contains(k))) throw unreadable(id);
    final type = ProxySourceType.values.where((t) => t.name == raw['sourceType']).firstOrNull;
    final boundAtMs = raw['boundAtMs'];
    if (accountId is! String || type == null || boundAtMs is! int) throw unreadable(id);
    String? str(String k) => raw[k] is String ? raw[k] as String : null;
    bool badStr(String k) => raw.containsKey(k) && raw[k] is! String;
    if (['endpointRef', 'poolId', 'nodeId', 'templateId', 'templateEndpointRef',
         'usernameTemplate', 'provider', 'observedEgressIp'].any(badStr) ||
        (raw.containsKey('observedAtMs') && raw['observedAtMs'] is! int)) {
      throw unreadable(id);
    }
    // 残留字段拒绝:与来源类型不符的字段残留(如 single 带
    // poolId/template/provider)整份 unreadable,防误读另一出口。
    const residual = {
      ProxySourceType.single: {'poolId','nodeId','templateId','templateEndpointRef','usernameTemplate','provider'},
      ProxySourceType.poolNode: {'endpointRef','templateId','templateEndpointRef','usernameTemplate','provider'},
      ProxySourceType.stickyTemplate: {'endpointRef','poolId','nodeId'},
    };
    if (raw.keys.any(residual[type]!.contains)) throw unreadable(id);
    try {
      return switch (type) {
        ProxySourceType.single => ProxyBinding.single(
            accountId: accountId, endpointRef: str('endpointRef') ?? '',
            boundAtMs: boundAtMs, observedEgressIp: str('observedEgressIp'),
            observedAtMs: raw['observedAtMs'] as int?),
        ProxySourceType.poolNode => ProxyBinding.poolNode(
            accountId: accountId, poolId: str('poolId') ?? '', nodeId: str('nodeId') ?? '',
            boundAtMs: boundAtMs, observedEgressIp: str('observedEgressIp'),
            observedAtMs: raw['observedAtMs'] as int?),
        ProxySourceType.stickyTemplate => ProxyBinding.sticky(
            accountId: accountId,
            template: ProxyStickyTemplate(
              templateId: str('templateId') ?? '',
              endpointRef: str('templateEndpointRef') ?? '',
              usernameTemplate: str('usernameTemplate') ?? '',
            ),
            provider: str('provider') ?? '',
            boundAtMs: boundAtMs, observedEgressIp: str('observedEgressIp'),
            observedAtMs: raw['observedAtMs'] as int?),
      };
    } on ArgumentError {
      throw unreadable(id);
    }
  }

  @override
  bool operator ==(Object other) =>
      other is ProxyBinding && jsonEncode(toJson()) == jsonEncode(other.toJson());
  @override
  int get hashCode => jsonEncode(toJson()).hashCode;
}

bool _validIp(String ip) {
  final v4 = RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$').firstMatch(ip);
  if (v4 != null) {
    return [1, 2, 3, 4].every((i) => int.parse(v4.group(i)!) <= 255);
  }
  // IPv6 粗校验:含冒号且只含十六进制/冒号/点,长度有界。
  return ip.contains(':') &&
      ip.length <= 45 &&
      RegExp(r'^[0-9a-fA-F:.]+$').hasMatch(ip);
}

/// 配置快照:readable=false 与「无绑定」严格区分——前者是损坏,
/// 后者是未配置;两者对已要求绑定的账号都 fail-closed,但错误码
/// 不同,UI 提示不得混淆(损坏须修配置,未绑须建绑定)。
class ProxyBindingConfig {
  const ProxyBindingConfig._(this.readable, this.bindings);
  factory ProxyBindingConfig.of(List<ProxyBinding> bindings) {
    final byAccount = <String, ProxyBinding>{};
    for (final b in bindings) {
      if (byAccount.containsKey(b.accountId)) {
        throw ProxyBindingException(
            ProxyBindingError.duplicateAccountBinding, b.accountId);
      }
      byAccount[b.accountId] = b;
    }
    return ProxyBindingConfig._(true, Map.unmodifiable(byAccount));
  }

  /// 解析落盘 JSON(绑定数组)。任一条损坏整份 unreadable:
  /// 部分可读不得让其余账号「看起来没绑定」而直连。
  factory ProxyBindingConfig.parse(String? raw) {
    if (raw == null) return const ProxyBindingConfig._(true, {});
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const ProxyBindingConfig._(false, {});
      return ProxyBindingConfig.of(
          [for (final e in decoded) ProxyBinding.fromJson(e)]);
    } on ProxyBindingException catch (e) {
      if (e.error == ProxyBindingError.duplicateAccountBinding) rethrow;
      return const ProxyBindingConfig._(false, {});
    } catch (_) {
      return const ProxyBindingConfig._(false, {});
    }
  }

  final bool readable;
  final Map<String, ProxyBinding> bindings;
}

/// 解析成功才有的出口凭据:协议流量与登录 WebView 共用同一份,
/// 调用方拿不到本对象就不得出站(类型层面无直连分支)。
class ProxyEgress {
  const ProxyEgress._(this.binding, this.stickyUsername);
  final ProxyBinding binding;
  final String? stickyUsername; // stickyTemplate 渲染结果,其余 null
  String get accountId => binding.accountId;
  String get egressKey => binding.egressKey;
}

/// fail-closed 解析:[availableRefs] 为 null 表示本轮未探测,
/// 未探测不得出站(抛 unavailable);出口不在集内同样抛
/// unavailable,绝不直连、
/// 绝不自动换节点(换 IP 须走绑定变更审计+用户确认)。
ProxyEgress requireEgress(
  ProxyBindingConfig config,
  String accountId, {
  Set<String>? availableRefs,
}) {
  if (!isValidAccountId(accountId)) {
    throw ProxyBindingException(ProxyBindingError.invalidBinding, accountId);
  }
  if (!config.readable) {
    throw ProxyBindingException(ProxyBindingError.configUnreadable, accountId);
  }
  final binding = config.bindings[accountId];
  if (binding == null) {
    throw ProxyBindingException(ProxyBindingError.unbound, accountId);
  }
  if (availableRefs == null || !availableRefs.contains(binding.availabilityKey)) {
    throw ProxyBindingException(ProxyBindingError.unavailable, accountId);
  }
  return ProxyEgress._(
    binding,
    binding.sourceType == ProxySourceType.stickyTemplate
        ? binding.template!
            .renderUsername(accountId: accountId, provider: binding.provider!)
        : null,
  );
}

/// 绑定变更审计记录:只含引用与 IP,不含任何凭据真值。
class ProxyBindingChange {
  const ProxyBindingChange({
    required this.accountId,
    required this.changedAtMs,
    required this.reason,
    this.oldEgressKey,
    this.newEgressKey,
    this.oldEgressIp,
    this.newEgressIp,
  });
  final String accountId;
  final int changedAtMs;
  final String reason; // bind/rebind/unbind/ip-observed/failover-confirmed…
  final String? oldEgressKey;
  final String? newEgressKey;
  final String? oldEgressIp;
  final String? newEgressIp;

  bool get egressChanged => oldEgressKey != newEgressKey;
  bool get ipChanged =>
      oldEgressIp != null && newEgressIp != null && oldEgressIp != newEgressIp;
  /// 中途换 IP/换出口=风险事件,UI 必须提示,不得静默生效。
  bool get isRiskEvent => ipChanged || (oldEgressKey != null && egressChanged);

  Map<String, Object?> toJson() => {
        'accountId': accountId,
        'changedAtMs': changedAtMs,
        'reason': reason,
        'oldEgressKey': oldEgressKey,
        'newEgressKey': newEgressKey,
        'oldEgressIp': oldEgressIp,
        'newEgressIp': newEgressIp,
        'ipChanged': ipChanged,
      };
}

/// 新旧绑定 diff:完全相同返回 null(无审计噪声);任一出口/IP
/// 变化产出记录。unbind(new=null)同样留痕。
ProxyBindingChange? diffBinding(
  ProxyBinding? oldBinding,
  ProxyBinding? newBinding, {
  required int changedAtMs,
  required String reason,
}) {
  if (oldBinding == newBinding) return null;
  final accountId = newBinding?.accountId ?? oldBinding!.accountId;
  if (oldBinding != null && newBinding != null && oldBinding.accountId != newBinding.accountId) {
    throw ArgumentError('PROXY_DIFF_ACCOUNT_MISMATCH');
  }
  return ProxyBindingChange(
    accountId: accountId,
    changedAtMs: changedAtMs,
    reason: reason,
    oldEgressKey: oldBinding?.egressKey,
    newEgressKey: newBinding?.egressKey,
    oldEgressIp: oldBinding?.observedEgressIp,
    newEgressIp: newBinding?.observedEgressIp,
  );
}

enum ProxyEgressWarningKind {
  sameObservedIp, // 两账号实际出口 IP 相同(探测实证)
  sameEgressKey, // 同单代理/同池节点/同粘性渲染名(分配期可判)
  poolOverSubscribed, // 绑池账号数>池节点数,必然撞节点
}

class ProxyEgressWarning {
  const ProxyEgressWarning(this.kind, this.accountIds, this.detail);
  final ProxyEgressWarningKind kind;
  final List<String> accountIds; // 已排序
  final String detail; // IP / egressKey / poolId,无凭据
  String get code => 'PROXY_WARN_${kind.name.toUpperCase()}';
  @override
  String toString() => '$code(${accountIds.join(',')}: $detail)';
}

/// 同出口查重(计划 §4 第三件):分配/绑定/周期探测时调用。
/// [poolNodeCounts] 给出各池可用节点数;缺失的池不做超额判定
/// (未知不臆造),但同节点撞车仍按 egressKey 判定。
/// 结果确定性排序(kind→detail→账号),便于 UI 与测试断言。
List<ProxyEgressWarning> detectDuplicateEgress(
  List<ProxyBinding> bindings, {
  Map<String, int> poolNodeCounts = const {},
}) {
  final seen = <String>{};
  for (final b in bindings) {
    if (!seen.add(b.accountId)) {
      throw ProxyBindingException(
          ProxyBindingError.duplicateAccountBinding, b.accountId);
    }
  }
  final warnings = <ProxyEgressWarning>[];
  void groupBy(String? Function(ProxyBinding) keyOf, ProxyEgressWarningKind kind) {
    final groups = <String, List<String>>{};
    for (final b in bindings) {
      final k = keyOf(b);
      if (k != null) (groups[k] ??= []).add(b.accountId);
    }
    for (final e in groups.entries) {
      if (e.value.length > 1) {
        warnings.add(ProxyEgressWarning(kind, e.value..sort(), e.key));
      }
    }
  }

  groupBy((b) => b.observedEgressIp, ProxyEgressWarningKind.sameObservedIp);
  groupBy((b) => b.egressKey, ProxyEgressWarningKind.sameEgressKey);

  final poolAccounts = <String, List<String>>{};
  for (final b in bindings) {
    if (b.sourceType == ProxySourceType.poolNode) {
      (poolAccounts[b.poolId!] ??= []).add(b.accountId);
    }
  }
  for (final e in poolAccounts.entries) {
    final nodes = poolNodeCounts[e.key];
    if (nodes != null && e.value.length > nodes) {
      warnings.add(ProxyEgressWarning(
        ProxyEgressWarningKind.poolOverSubscribed,
        e.value..sort(),
        '${e.key}:${e.value.length}>$nodes',
      ));
    }
  }
  warnings.sort((a, b) {
    final k = a.kind.index.compareTo(b.kind.index);
    if (k != 0) return k;
    final d = a.detail.compareTo(b.detail);
    return d != 0 ? d : a.accountIds.join().compareTo(b.accountIds.join());
  });
  return warnings;
}
