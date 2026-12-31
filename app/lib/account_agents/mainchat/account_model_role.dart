// 主聊天账号模型角色核心适配(slice 1):把账号渠道成员
// (muse/hark/cue/xiaodou/custom)暴露为与内置 DeepSeek/OpenAI
// 同级的模型角色,角色 id 恒为 account:<channel>:<accountId>。
//
// 诚实边界(fail-closed,不冒充接通):
//  * 只有已接线渠道 muse/hark/cue/xiaodou/custom 可 selectable;
//    dot/gemini/instinct/grok 等未接线/仅手动渠道只进目录标
//    unavailable+原因,永不派发。api/cli 描述符存在时同样只标
//    unavailable(api 仅 /models 列表面、cli 无主聊天命令映射,
//    聊天发送均未接线),不因描述符 enabled 冒充可选。
//  * 纯文本:图片/工具调用/工具结果 part 与 tool 角色消息一律
//    显式拒绝(unsupported_content),不静默丢弃后当纯文本发送。
//  * 派发分流显式:supportsOnAccepted 渠道(muse/hark/cue/
//    xiaodou)走 Orchestrator.dispatchOnce + outbox 幂等,调用方
//    必须给 idempotencyKey(主聊天轮次 id),同键绝不重发;
//    custom 无 onAccepted 接线,走普通 dispatchTargets 且明确
//    不带 outbox——无幂等保证,结果 idempotent=false 明示,
//    不拿普通发送冒充幂等派发。
//  * 单次派发、零自动重试:结局 unknown/submitted 一律如实上抛
//    (mayRetry=false),不重试、不换号。选定角色只发该账号:
//    resolve 选到同渠道兄号时释放并拒绝,不静默改道。
//  * needsApproval 如实上浮(code=approval_required+approvalId),
//    本层永不自动批准。
//
// 命名注:同目录 account_route_registration.dart 已有
// AccountModelRole(id/label 展示型),本文件用 MainChatAccountRole
// 避同名冲突;集成切片按 id/label 一一映射即可。
import '../channels/api_cli_channels.dart'
    show CliRootfsDescriptor, OpenAiCompatibleApiDescriptor;
import '../channels/channel_adapter.dart' show ChannelErrorKind, TurnOutcome;
import '../channels/cue_sender.dart' show registerCueExecutors;
import '../channels/dom_sender.dart' show registerDomExecutors;
import '../channels/hark_sender.dart' show registerHarkExecutors;
import '../channels/muse_sender.dart' show registerMuseExecutors;
import '../channels/quota_fetch.dart' show QuotaFetch;
import '../channels/xiaodou_sender.dart' show registerXiaodouExecutors;
import '../gate/account_channel_gate.dart';
import '../orchestrator/orchestrator.dart';
import '../registry/account_registry.dart';
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';

/// 已接线、可进主聊天选角的账号渠道全集。名单外渠道
/// (dot/gemini/instinct/grok)即使执行器已注册也永不 selectable:
/// dot/gemini 按既有硬名单仅手动,instinct/grok 为 stub 未联调。
const mainChatWiredChannels = <AccountChannel>{
  AccountChannel.muse,
  AccountChannel.hark,
  AccountChannel.cue,
  AccountChannel.xiaodou,
  AccountChannel.custom,
};

/// supportsOnAccepted 已接线渠道(与 registry 描述符/硬白名单
/// 同口径):走 dispatchOnce+outbox。其余已接线渠道仅 custom,
/// 走无 outbox 的普通 dispatchTargets。
const mainChatOnAcceptedChannels = <AccountChannel>{
  AccountChannel.muse,
  AccountChannel.hark,
  AccountChannel.cue,
  AccountChannel.xiaodou,
};

enum MainChatMessageRole { system, user, assistant, tool }

enum MainChatPartKind { text, image, toolCall, toolResult, file }

/// 一段消息内容。非文本 part 只保留 kind 供显式拒绝,
/// 本层不持有图片/工具载荷,不存在误发通道。
class MainChatMessagePart {
  const MainChatMessagePart._(this.kind, this.text);
  const MainChatMessagePart.text(String text)
    : this._(MainChatPartKind.text, text);
  const MainChatMessagePart.image() : this._(MainChatPartKind.image, null);
  const MainChatMessagePart.toolCall()
    : this._(MainChatPartKind.toolCall, null);
  const MainChatMessagePart.toolResult()
    : this._(MainChatPartKind.toolResult, null);
  const MainChatMessagePart.file() : this._(MainChatPartKind.file, null);
  final MainChatPartKind kind;
  final String? text;
}

class MainChatMessage {
  const MainChatMessage({required this.role, required this.parts});
  MainChatMessage.text(this.role, String text)
    : parts = [MainChatMessagePart.text(text)];
  final MainChatMessageRole role;
  final List<MainChatMessagePart> parts;
}

/// 目录中的一个模型角色。selectable=false 时
/// [unavailableReason] 必非空(机器可读原因码),UI 据此禁用
/// 并明示,不把不可用角色渲染成可点。
class MainChatAccountRole {
  const MainChatAccountRole({
    required this.id,
    required this.label,
    required this.selectable,
    this.channel,
    this.accountId,
    this.unavailableReason,
    this.supportsOnAccepted = false,
  });
  final String id;
  final String label;
  final bool selectable;
  final AccountChannel? channel;
  final String? accountId;
  final String? unavailableReason;

  /// true=dispatchOnce+outbox 幂等派发;false(custom/api/cli)
  /// 无幂等保证,调用方不得假设可安全重试。
  final bool supportsOnAccepted;

  /// 账号渠道实验性未真机联调,恒 true 明示。
  bool get experimental => true;

  /// 纯文本角色:图片/工具一律拒绝,恒 true 明示。
  bool get textOnly => true;
}

class MainChatAccountReply {
  const MainChatAccountReply({
    required this.roleId,
    required this.text,
    required this.outcome,
    required this.idempotent,
    this.outboxState,
  });
  final String roleId;
  final String text;

  /// submitted/accepted 等如实结局,不冒充更强保证。
  final String outcome;

  /// true 仅 onAccepted 渠道经 outbox 派发;custom 恒 false。
  final bool idempotent;
  final OutboxState? outboxState;
}

/// 统一错误面:code 机器可读,UI 按 code 呈现/分流;
/// [mayRetry] 仅表示"同请求重发无双发风险"(确知未提交),
/// 不表示应立即重试(限流/冷却须等)。unknown/submitted
/// 结局 mayRetry 恒 false。
class MainChatAccountRoleException implements Exception {
  const MainChatAccountRoleException(
    this.code, {
    this.kind,
    this.outcome,
    this.needsApproval = false,
    this.approvalId,
    this.partialText = '',
    this.mayRetry = false,
    this.detail,
  });
  final String code;
  final ChannelErrorKind? kind;
  final String? outcome;
  final bool needsApproval;
  final String? approvalId;
  final String partialText;
  final bool mayRetry;
  final String? detail;
  @override
  String toString() =>
      'MainChatAccountRoleException($code'
      '${kind == null ? '' : ', kind=${kind!.name}'}'
      '${outcome == null ? '' : ', outcome=$outcome'}'
      '${needsApproval ? ', needsApproval' : ''})';
}

/// 角色目录构建(纯函数,成员由 AccountRegistry 产出)。
abstract final class MainChatAccountRoleCatalog {
  static String roleIdFor(AccountChannel channel, String accountId) =>
      'account:${channel.name}:$accountId';

  /// 解析角色 id。accountId 本身可含 ':'(isValidAccountId
  /// 允许),故只切前两个冒号,余下整段为 accountId。
  /// api/cli 伪渠道段同样解析,由调用方按描述符诚实拒绝。
  /// 畸形一律回 null,不修正放行。
  static ({String channelName, String accountId})? parseRoleId(String roleId) {
    const prefix = 'account:';
    if (!roleId.startsWith(prefix)) return null;
    final rest = roleId.substring(prefix.length);
    final sep = rest.indexOf(':');
    if (sep <= 0 || sep == rest.length - 1) return null;
    final channelName = rest.substring(0, sep);
    final accountId = rest.substring(sep + 1);
    if (!isValidAccountId(accountId)) return null;
    return (channelName: channelName, accountId: accountId);
  }

  /// 不可选原因码(细粒度,UI/桥接 detail 据此明示卡在哪一步,
  /// 不再一律 account_not_selectable 让用户猜):先渠道接线,
  /// 再门,再执行器,再 custom origin,再账号资格。资格序按
  /// "根因/用户可行动优先":needsAuth(必带停用+未认证)先于
  /// account_disabled,认证/风险先于启用开关(开关关着但未
  /// 认证时先登录才有意义),额度未知/耗尽/超警告先于忙碌
  /// (忙是瞬态,额度须人工确认)。与 RegistryMember.selectable
  /// 合取条件一一对应,不新造放行口径。
  static String unavailableReason(RegistryMember member, int nowMs) {
    final channel = member.channel;
    if (channel == null || !mainChatWiredChannels.contains(channel)) {
      return 'channel_not_wired';
    }
    if (!AccountChannelGate.allows(channel)) return 'gate_closed';
    if (!member.executorReady) return 'executor_not_ready';
    if (channel == AccountChannel.custom &&
        !AccountChannelGate.allowsCustomOrigin(
          member.account?.customSiteOrigin,
        )) {
      return 'custom_origin_not_opted_in';
    }
    final a = member.account;
    if (a == null || a.id != member.id || a.channel != channel) {
      return 'account_not_selectable';
    }
    if (a.needsAuth) return 'needs_auth';
    if (!a.authenticated) return 'not_authenticated';
    if (a.authSource != AuthSource.verified || !a.authCookieExact) {
      return 'auth_not_verified';
    }
    if (a.riskAcknowledgedMs <= 0) return 'risk_not_acknowledged';
    if (!a.enabled) return 'account_disabled';
    if (a.hasProxy) return 'proxy_not_wired';
    if (AntiBanPolicy.isQuarantined(channel)) return 'channel_quarantined';
    if (a.cooldownUntilMs > nowMs) return 'cooldown';
    if (a.quotaUsedPercent == null ||
        a.quotaStale(nowMs) ||
        !AntiBanPolicy.validQuotaSource(a)) {
      return 'quota_unknown';
    }
    if (a.quotaUsedPercent! >= AntiBanPolicy.quotaStopPercent) {
      return 'quota_exhausted';
    }
    // muse 无抓取源,>=85 警告线即不可选(registry 同口径);
    // 其余渠道 85-99 仍可选,不在此误报。
    if (channel == AccountChannel.muse &&
        a.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
      return 'quota_at_or_over_warn';
    }
    if (a.busyUntilMs > nowMs ||
        AntiBanPolicy.isQuotaBusy(a.id) ||
        AntiBanPolicy.isQuotaBusyChannel(channel) ||
        AntiBanPolicy.isReserved(a.id, nowMs) ||
        AntiBanPolicy.hasReservationForChannel(channel) ||
        AntiBanPolicy.hasUnresolvedSendPhase(channel)) {
      return 'busy';
    }
    return 'account_not_selectable';
  }

  /// 从注册表成员建目录:只收账号渠道成员(externalApi/
  /// dshBackend/hiveSeat 有各自角色面,不在此冒充账号角色);
  /// 同 roleId 重复只留首个。api/cli 描述符非空时各加一条
  /// unavailable 角色明示未接线,描述符缺席则不出现。
  static List<MainChatAccountRole> build({
    required List<RegistryMember> members,
    required int nowMs,
    OpenAiCompatibleApiDescriptor? apiDescriptor,
    CliRootfsDescriptor? cliDescriptor,
  }) {
    final seen = <String>{};
    final roles = <MainChatAccountRole>[];
    for (final m in members) {
      if (m.kind != MemberKind.accountChannel || m.channel == null) continue;
      final channel = m.channel!;
      final id = roleIdFor(channel, m.id);
      if (!seen.add(id)) continue;
      final wired = mainChatWiredChannels.contains(channel);
      final selectable = wired && m.selectable(nowMs);
      roles.add(
        MainChatAccountRole(
          id: id,
          label: '${channel.name} · ${m.label}',
          selectable: selectable,
          channel: channel,
          accountId: m.id,
          unavailableReason: selectable ? null : unavailableReason(m, nowMs),
          supportsOnAccepted: mainChatOnAcceptedChannels.contains(channel),
        ),
      );
    }
    if (apiDescriptor != null) {
      roles.add(
        MainChatAccountRole(
          id: 'account:api:${OpenAiCompatibleApiDescriptor.channelId}',
          label: 'OpenAI 兼容 API · 仅模型列表,聊天未接线',
          selectable: false,
          accountId: OpenAiCompatibleApiDescriptor.channelId,
          unavailableReason: apiDescriptor.enabled
              ? 'api_chat_not_wired'
              : 'api_channel_disabled',
        ),
      );
    }
    if (cliDescriptor != null) {
      roles.add(
        MainChatAccountRole(
          id: 'account:cli:${CliRootfsDescriptor.channelId}',
          label: 'CLI rootfs · 主聊天未接线',
          selectable: false,
          accountId: CliRootfsDescriptor.channelId,
          unavailableReason:
              cliDescriptor.enabled &&
                  cliDescriptor.allowlistedCommands.isNotEmpty
              ? 'cli_chat_not_wired'
              : 'cli_channel_disabled',
        ),
      );
    }
    return roles;
  }
}

// ---- 注入缝(测试用;生产默认走真实 store/编排器) ----

typedef MainChatLoadAccounts = Future<List<AccountRecord>> Function();
typedef MainChatDispatchOnce =
    Future<({String id, String? text, Object? error, OutboxState? state})>
    Function({
      required Outbox outbox,
      required String idempotencyKey,
      required ResolvedTarget target,
      required String prompt,
    });
typedef MainChatDispatchTargets =
    Future<
      List<
        ({
          String id,
          String? text,
          Object? error,
          String partialText,
          bool needsApproval,
          String? approvalId,
          String? outcome,
          String? kind,
          bool cvmFallback,
        })
      >
    >
    Function(
      List<ResolvedTarget> targets,
      String prompt, {
      GroupMode mode,
      Outbox? outbox,
      String? outboxKeyPrefix,
    });
typedef MainChatQuotaEnsure = Future<bool> Function(AccountRecord account);
typedef MainChatBootstrapExecutors = void Function(
  List<AccountRecord> accounts,
);

class MainChatAccountRoleAdapter {
  MainChatAccountRoleAdapter({
    AccountStore? store,
    MainChatLoadAccounts? loadAccounts,
    MainChatDispatchOnce? dispatchOnce,
    MainChatDispatchTargets? dispatchTargets,
    MainChatQuotaEnsure? quotaEnsure,
    MainChatBootstrapExecutors? bootstrapExecutors,
    Outbox? outbox,
    int Function()? nowMs,
    this.apiDescriptor,
    this.cliDescriptor,
  }) : _store = store,
       _loadAccounts = loadAccounts,
       _dispatchOnce = dispatchOnce ?? Orchestrator.dispatchOnce,
       _dispatchTargets = dispatchTargets ?? Orchestrator.dispatchTargets,
       _quotaEnsure = quotaEnsure,
       _bootstrapExecutors = bootstrapExecutors,
       _outbox = outbox,
       _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch);

  final AccountStore? _store;
  final MainChatLoadAccounts? _loadAccounts;
  final MainChatDispatchOnce _dispatchOnce;
  final MainChatDispatchTargets _dispatchTargets;
  final MainChatQuotaEnsure? _quotaEnsure;
  final MainChatBootstrapExecutors? _bootstrapExecutors;
  final Outbox? _outbox;
  final int Function() _nowMs;
  final OpenAiCompatibleApiDescriptor? apiDescriptor;
  final CliRootfsDescriptor? cliDescriptor;

  /// 执行器 prompt 上限(MemberExecutorRegistry 同口径):
  /// 超限显式拒绝,不截断历史冒充完整上下文发送。
  static const maxPromptLength = 65536;

  /// ChannelErrorKind -> 稳定错误码。unknown 单列
  /// account_unknown_outcome:结局未知,永不自动重试/换号。
  static String codeForKind(ChannelErrorKind kind) => switch (kind) {
    ChannelErrorKind.auth => 'account_auth_required',
    ChannelErrorKind.rateLimited => 'account_rate_limited',
    ChannelErrorKind.captcha => 'account_captcha_required',
    ChannelErrorKind.riskControl => 'account_risk_control',
    ChannelErrorKind.banned => 'account_banned',
    ChannelErrorKind.protocolChanged => 'account_protocol_changed',
    ChannelErrorKind.network => 'account_network_error',
    ChannelErrorKind.quotaExhausted => 'account_quota_exhausted',
    ChannelErrorKind.unknown => 'account_unknown_outcome',
  };

  /// prompt 组装:system + 消息历史拼纯文本,角色段明示。
  /// 非文本 part/tool 角色/空消息/无 user 轮/超长一律抛
  /// [MainChatAccountRoleException],零副作用(派发前调用)。
  static String assemblePrompt({
    String? system,
    required List<MainChatMessage> messages,
  }) {
    final sections = <String>[];
    final sys = system?.trim() ?? '';
    if (sys.isNotEmpty) sections.add('[系统]\n${escapeRoleHeaders(sys)}');
    var hasUser = false;
    for (final m in messages) {
      if (m.role == MainChatMessageRole.tool) {
        throw const MainChatAccountRoleException(
          'unsupported_content',
          detail: 'tool_role',
        );
      }
      final texts = <String>[];
      for (final p in m.parts) {
        if (p.kind != MainChatPartKind.text) {
          throw MainChatAccountRoleException(
            'unsupported_content',
            detail: p.kind.name,
          );
        }
        final t = p.text?.trim() ?? '';
        if (t.isNotEmpty) texts.add(t);
      }
      if (texts.isEmpty) {
        throw const MainChatAccountRoleException('empty_message');
      }
      if (m.role == MainChatMessageRole.user) hasUser = true;
      final tag = switch (m.role) {
        MainChatMessageRole.system => '系统',
        MainChatMessageRole.user => '用户',
        MainChatMessageRole.assistant => '助手',
        MainChatMessageRole.tool => '工具', // 上方已拒,不可达
      };
      sections.add('[$tag]\n${escapeRoleHeaders(texts.join('\n'))}');
    }
    if (!hasUser) {
      throw const MainChatAccountRoleException('prompt_no_user_turn');
    }
    final prompt = sections.join('\n\n');
    if (prompt.length > maxPromptLength) {
      throw const MainChatAccountRoleException('prompt_too_long');
    }
    return prompt;
  }

  /// 转义消息正文里形似角色段头([系统]/[用户]/[助手]/[工具] 或
  /// system:/user: 等行首)的行,防正文伪造系统段。loopback 扁平化
  /// 同口径(account_loopback_server.escapeRoleHeaders)。
  static String escapeRoleHeaders(String text) {
    final header = RegExp(
      r'^(\s*)(\[(?:system|developer|user|assistant|系统|用户|助手|工具)\]|(?:system|developer|user|assistant)\s*:)',
      caseSensitive: false,
      multiLine: true,
    );
    return text.replaceAllMapped(header, (m) => '${m.group(1)}\\${m.group(2)}');
  }

  Future<List<AccountRecord>> _load() async {
    final loader = _loadAccounts;
    if (loader != null) return loader();
    final store = _store;
    if (store == null) {
      throw const MainChatAccountRoleException('store_not_configured');
    }
    return store.list();
  }

  /// 执行器 bootstrap:注册已接线渠道执行器(muse/hark/cue/
  /// xiaodou 协议面 + custom DOM 面;dom 只喂 custom 账号,
  /// 不顺带注册 instinct/grok stub)。无 store 且未注入缝时
  /// 跳过——执行器可能已由设置页注册,未注册则目录如实
  /// executor_not_ready,不冒充就绪。
  void _bootstrap(List<AccountRecord> accounts) {
    final seam = _bootstrapExecutors;
    if (seam != null) {
      seam(accounts);
      return;
    }
    final store = _store;
    if (store == null) return;
    registerMuseExecutors(store, accounts);
    registerHarkExecutors(store, accounts);
    registerCueExecutors(store, accounts);
    registerXiaodouExecutors(store, accounts);
    registerDomExecutors(store, [
      for (final a in accounts)
        if (a.channel == AccountChannel.custom) a,
    ]);
  }

  /// 额度 ensure:cue/xiaodou 额度未知时 dispatch 前先同步
  /// (QuotaFetch.ensureQuotaForDispatch),回 true 表示已同步
  /// 须重读账号。无 store 且未注入缝时跳过,未知额度仍会被
  /// selectable 排除,不放行假额度。
  Future<bool> _ensureQuota(AccountRecord account) async {
    final seam = _quotaEnsure;
    if (seam != null) return seam(account);
    final store = _store;
    if (store == null) return false;
    return QuotaFetch.ensureQuotaForDispatch(store, account);
  }

  /// 角色目录:bootstrap 后按注册表成员建目录(执行器就绪
  /// 只认注册表核实,见 AccountRegistry.fromAccounts)。
  Future<List<MainChatAccountRole>> catalog() async {
    final accounts = await _load();
    _bootstrap(accounts);
    return MainChatAccountRoleCatalog.build(
      members: AccountRegistry.fromAccounts(accounts),
      nowMs: _nowMs(),
      apiDescriptor: apiDescriptor,
      cliDescriptor: cliDescriptor,
    );
  }

  /// 以选定角色发一轮。onAccepted 渠道必须给
  /// [idempotencyKey](主聊天轮次 id,同轮重试同键,绝不重发);
  /// custom 无幂等面,key 即使给了也不用、结果明示
  /// idempotent=false。任何失败抛 [MainChatAccountRoleException],
  /// 本方法至多派发一次,绝不自动重试/换号。
  Future<MainChatAccountReply> send({
    required String roleId,
    String? system,
    required List<MainChatMessage> messages,
    String? idempotencyKey,
  }) async {
    // 1) 纯校验零副作用:角色 id/渠道接线/幂等键/prompt。
    final parsed = MainChatAccountRoleCatalog.parseRoleId(roleId);
    if (parsed == null) {
      throw const MainChatAccountRoleException('role_id_invalid');
    }
    if (parsed.channelName == 'api' || parsed.channelName == 'cli') {
      final present = parsed.channelName == 'api'
          ? apiDescriptor != null
          : cliDescriptor != null;
      throw MainChatAccountRoleException(
        present ? '${parsed.channelName}_chat_not_wired' : 'role_not_found',
      );
    }
    final channel = AccountChannel.values
        .where((c) => c.name == parsed.channelName)
        .firstOrNull;
    if (channel == null) {
      throw const MainChatAccountRoleException('role_not_found');
    }
    if (!mainChatWiredChannels.contains(channel)) {
      throw const MainChatAccountRoleException('channel_not_wired');
    }
    final onAccepted = mainChatOnAcceptedChannels.contains(channel);
    if (onAccepted &&
        (idempotencyKey == null ||
            idempotencyKey.trim().isEmpty ||
            idempotencyKey != idempotencyKey.trim() ||
            idempotencyKey.length > 256)) {
      throw const MainChatAccountRoleException('idempotency_key_required');
    }
    final prompt = assemblePrompt(system: system, messages: messages);

    // 2) 账号定位 + bootstrap + 门 + 额度 ensure。
    var accounts = await _load();
    AccountRecord findAccount(List<AccountRecord> list) {
      final account = list.where((a) => a.id == parsed.accountId).firstOrNull;
      if (account == null) {
        throw const MainChatAccountRoleException('role_not_found');
      }
      if (account.channel != channel) {
        throw const MainChatAccountRoleException('role_account_mismatch');
      }
      return account;
    }

    var account = findAccount(accounts);
    _bootstrap(accounts);
    try {
      AccountChannelGate.requireAt(
        GateInterceptionPoint.request,
        channel,
        targetOrigin: channel == AccountChannel.custom
            ? account.customSiteOrigin
            : null,
      );
    } on AccountGateClosedException catch (e) {
      throw MainChatAccountRoleException(
        channel == AccountChannel.custom && AccountChannelGate.allows(channel)
            ? 'custom_origin_not_opted_in'
            : 'gate_closed',
        mayRetry: true,
        detail: '$e',
      );
    }
    try {
      if (await _ensureQuota(account)) {
        accounts = await _load();
        account = findAccount(accounts);
        _bootstrap(accounts);
      }
    } on MainChatAccountRoleException {
      rethrow;
    } catch (e) {
      // 额度同步失败确知未发送:如实上抛,不带未知额度硬发。
      throw MainChatAccountRoleException(
        'quota_sync_failed',
        mayRetry: true,
        detail: _detail(e),
      );
    }

    // 3) selectable 全查 + 同渠道全成员 resolve(停轮不绕):
    // 只发选定账号,resolve 选到兄号释放并拒绝,不改道。
    final members = AccountRegistry.fromAccounts(accounts)
        .where((m) => m.channel == channel)
        .toList();
    final member = members.where((m) => m.id == account.id).firstOrNull;
    if (member == null) {
      throw const MainChatAccountRoleException('role_not_found');
    }
    final now = _nowMs();
    if (!member.selectable(now)) {
      // send 拒绝码保持 account_not_selectable 稳定面,细粒度
      // 原因进 detail(UI 呈现同 catalog 口径,不让用户猜)。
      throw MainChatAccountRoleException(
        'account_not_selectable',
        mayRetry: true,
        detail: MainChatAccountRoleCatalog.unavailableReason(member, now),
      );
    }
    final targets = Orchestrator.resolveTargets(
      members,
      now,
      stickyByChannel: {channel: account.id},
    );
    ResolvedTarget? mine;
    for (final t in targets) {
      if (t.id == account.id && mine == null) {
        mine = t;
      } else {
        t.release();
      }
    }
    if (mine == null) {
      throw const MainChatAccountRoleException(
        'account_not_selectable',
        detail: 'resolve_empty',
        mayRetry: true,
      );
    }

    // 4) 单次派发分流:onAccepted 走 dispatchOnce+outbox;
    // custom 走普通 dispatchTargets,明确不带 outbox。
    if (onAccepted) {
      final r = await _dispatchOnce(
        outbox: _outbox ?? Outbox(),
        idempotencyKey: idempotencyKey!,
        target: mine,
        prompt: prompt,
      );
      if (r.error != null) throw _mapError(r.error!, outboxState: r.state);
      final text = r.text;
      if (text == null || text.trim().isEmpty) {
        throw MainChatAccountRoleException(
          'account_unknown_outcome',
          kind: ChannelErrorKind.unknown,
          outcome: r.state?.name,
        );
      }
      return MainChatAccountReply(
        roleId: roleId,
        text: text,
        outcome: r.state?.name ?? 'submitted',
        idempotent: true,
        outboxState: r.state,
      );
    }
    final results = await _dispatchTargets(
      [mine],
      prompt,
      // custom 无 onAccepted 接线:显式无 outbox、无幂等保证。
      outbox: null,
      outboxKeyPrefix: null,
    );
    final r = results.firstOrNull;
    if (r == null) {
      throw const MainChatAccountRoleException(
        'account_unknown_outcome',
        kind: ChannelErrorKind.unknown,
      );
    }
    if (r.needsApproval) {
      throw MainChatAccountRoleException(
        'approval_required',
        needsApproval: true,
        approvalId: r.approvalId,
        partialText: r.partialText,
        outcome: r.outcome,
      );
    }
    if (r.error != null) throw _mapError(r.error!);
    final text = r.text;
    if (text == null || text.trim().isEmpty) {
      throw const MainChatAccountRoleException(
        'account_unknown_outcome',
        kind: ChannelErrorKind.unknown,
      );
    }
    return MainChatAccountReply(
      roleId: roleId,
      text: text,
      outcome: r.outcome ?? 'submitted',
      idempotent: false,
    );
  }

  static String _detail(Object e) {
    final s = '$e';
    return s.length > 300 ? s.substring(0, 300) : s;
  }

  /// 派发错误统一映射:needsApproval 优先上浮;渠道 kind
  /// 按 [codeForKind];outbox 不重发单列;门关/已知派发前
  /// 拒绝码透传稳定码。mayRetry 仅确知未提交时 true,
  /// unknown/submitted 恒 false(不重试不换号)。
  static MainChatAccountRoleException _mapError(
    Object e, {
    OutboxState? outboxState,
  }) => mapDispatchError(e, outboxState: outboxState);

  /// 同 [_mapError],公开供桥接/测试复用同一映射口径。
  /// 残差:outbox tombstone 淘汰(maxEntries)后同键重发可能再次
  /// 派发——淘汰策略归 orchestrator 切片,本层只如实映射错误码,
  /// 不在此假装已防住。
  static MainChatAccountRoleException mapDispatchError(
    Object e, {
    OutboxState? outboxState,
  }) {
    if (e is MainChatAccountRoleException) return e;
    if (e is OutboxNotResentException) {
      return MainChatAccountRoleException(
        'already_submitted_no_resend',
        outcome: e.outcome,
        detail: _detail(e),
      );
    }
    if (e is AccountGateClosedException) {
      return MainChatAccountRoleException(
        'gate_closed',
        mayRetry: true,
        detail: _detail(e),
      );
    }
    ChannelErrorKind? kind;
    String? outcome;
    var needsApproval = false;
    String? approvalId;
    var partialText = '';
    try {
      final v = (e as dynamic).kind;
      if (v is ChannelErrorKind) kind = v;
    } catch (_) {}
    try {
      final v = (e as dynamic).outcome;
      if (v is TurnOutcome) {
        outcome = v.name;
      } else if (v != null) {
        outcome = '$v'.split('.').last;
      }
    } catch (_) {}
    try {
      needsApproval = (e as dynamic).needsApproval == true;
      final aid = (e as dynamic).approvalId;
      if (aid is String && aid.isNotEmpty) approvalId = aid;
      final p = (e as dynamic).partialText;
      if (p is String) partialText = p;
    } catch (_) {}
    final notSubmitted = outcome == TurnOutcome.notSubmitted.name;
    if (needsApproval) {
      return MainChatAccountRoleException(
        'approval_required',
        kind: kind,
        outcome: outcome,
        needsApproval: true,
        approvalId: approvalId,
        partialText: partialText,
        detail: _detail(e),
      );
    }
    if (kind != null) {
      return MainChatAccountRoleException(
        codeForKind(kind),
        kind: kind,
        outcome: outcome ?? outboxState?.name,
        partialText: partialText,
        // 确知未提交才许重发;unknown/submitted/无三态一律不许。
        mayRetry: notSubmitted && kind != ChannelErrorKind.unknown,
        detail: _detail(e),
      );
    }
    // OUTBOX_* 全映射(StateError/ArgumentError/FormatException
    // 三种载体):冲突/已接受/未知键/不重发一律 mayRetry=false
    // (结局可能已提交,重发即双发);满/键格式问题确知未提交,
    // mayRetry=true;损坏/落盘失败状态不明,false。
    final rawMessage = switch (e) {
      StateError(:final message) => message,
      ArgumentError(:final message) => '$message',
      FormatException(:final message) => message,
      _ => null,
    };
    if (rawMessage != null) {
      final m = rawMessage;
      const outboxMap = <String, (String, bool)>{
        'OUTBOX_KEY_CONFLICT': ('idempotency_key_conflict', false),
        'OUTBOX_NOT_RESENT': ('already_submitted_no_resend', false),
        'OUTBOX_ACCEPTED_AFTER_NO_REPLY': (
          'already_submitted_no_resend',
          false,
        ),
        'OUTBOX_ACCEPTED_BEFORE_DISPATCH': (
          'already_submitted_no_resend',
          false,
        ),
        'OUTBOX_ACCEPTED_IRREVERSIBLE': ('already_submitted_no_resend', false),
        'OUTBOX_NO_REPLY_BEFORE_DISPATCH': (
          'already_submitted_no_resend',
          false,
        ),
        'OUTBOX_UNKNOWN_KEY': ('outbox_unknown_key', false),
        'OUTBOX_CORRUPT': ('outbox_corrupt', false),
        'OUTBOX_SCHEMA_INVALID': ('outbox_schema_invalid', false),
        'OUTBOX_PERSIST_FAILED': ('outbox_persist_failed', false),
        'OUTBOX_FULL': ('outbox_full', true),
        'OUTBOX_KEY_INVALID': ('outbox_key_invalid', true),
        'OUTBOX_KEY_PREFIX_REQUIRED': ('outbox_key_prefix_required', true),
      };
      for (final entry in outboxMap.entries) {
        if (m.startsWith(entry.key)) {
          return MainChatAccountRoleException(
            entry.value.$1,
            outcome: outcome ?? outboxState?.name,
            partialText: partialText,
            mayRetry: entry.value.$2,
            detail: _detail(e),
          );
        }
      }
      // 未知 OUTBOX_* 前缀:保码(小写)上抛,默认不许重发。
      final outboxPrefix = RegExp(r'^OUTBOX_[A-Z0-9_]+').firstMatch(m);
      if (outboxPrefix != null) {
        return MainChatAccountRoleException(
          outboxPrefix.group(0)!.toLowerCase(),
          outcome: outcome ?? outboxState?.name,
          partialText: partialText,
          mayRetry: false,
          detail: _detail(e),
        );
      }
    }
    if (e is StateError) {
      final m = e.message;
      const passthrough = <String, String>{
        'EXECUTOR_NOT_REGISTERED': 'executor_not_ready',
        'EXECUTOR_ON_ACCEPTED_UNSUPPORTED': 'executor_not_ready',
        'EXECUTOR_CHANNEL_MISMATCH': 'executor_not_ready',
        'ACCOUNT_NOT_ELIGIBLE': 'account_not_selectable',
        'ACCOUNT_NOT_FOUND': 'role_not_found',
        'PROVIDER_MANUAL_ONLY': 'channel_not_wired',
        'PROVIDER_ON_ACCEPTED_UNSUPPORTED': 'channel_not_wired',
        'DISPATCH_QUOTA_SNAPSHOT_STALE': 'account_not_selectable',
        'DISPATCH_CHANNEL_PLACEHOLDER_BUSY': 'account_not_selectable',
        'DISPATCH_STOP_ROUND': 'account_not_selectable',
        'DISPATCH_DUPLICATE_IN_FLIGHT': 'account_busy',
        'DISPATCH_CHANNEL_IN_FLIGHT': 'account_busy',
      };
      for (final entry in passthrough.entries) {
        if (m.startsWith(entry.key)) {
          return MainChatAccountRoleException(
            entry.value,
            outcome: outcome ?? outboxState?.name,
            partialText: partialText,
            mayRetry: true,
            detail: _detail(e),
          );
        }
      }
    }
    // 无分类的派发后错误:结局未知处理,不重试不换号。
    return MainChatAccountRoleException(
      'account_unknown_outcome',
      kind: ChannelErrorKind.unknown,
      outcome: outcome ?? outboxState?.name,
      partialText: partialText,
      detail: _detail(e),
    );
  }
}
