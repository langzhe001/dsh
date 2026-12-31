// 设置 › 账号渠道:门控(默认全关)+账号 CRUD/启用(抗封确认)+
// 隔离 profile 登录面+额度板+密码加密导出/导入入口。
// 凭据只进 vault/原生加密存储,本页不显示任何秘密真值。
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:shared_preferences/shared_preferences.dart';

import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show PlatformViewHitTestBehavior;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../account_agents/channels/channel_adapter.dart';
import '../../account_agents/channels/cue_sender.dart';
import '../../account_agents/channels/dom_sender.dart';
import '../../account_agents/channels/quota_fetch.dart';
import '../../account_agents/channels/hark_sender.dart';
import '../../account_agents/channels/muse_sender.dart';
import '../../account_agents/channels/xiaodou_sender.dart';
import '../../account_agents/gate/account_channel_gate.dart';
import '../../account_agents/mainchat/account_model_role.dart';
import '../../account_agents/orchestrator/orchestrator.dart';
import '../../account_agents/registry/account_registry.dart';
import '../../account_agents/store/account_store.dart';
import '../../account_agents/store/anti_ban_policy.dart';
import '../../account_agents/store/quota_and_export.dart';
import '../../account_agents/vault/account_vault.dart';
import '../../account_agents/webview/account_profiles.dart';
import '../../state/account_mainchat_bridge.dart';
import '../shell/page_frame.dart';
import '../theme/app_icons.dart';
import 'settings_widgets.dart';

const _channelLabels = <AccountChannel, String>{
  AccountChannel.muse: 'Muse',
  AccountChannel.hark: 'Hark',
  AccountChannel.cue: 'Cue / Manus',
  AccountChannel.xiaodou: '小豆 / 豆包',
  AccountChannel.dot: 'Dot / ChatGPT(手动)',
  AccountChannel.custom: '自定义站点',
  AccountChannel.gemini: 'Gemini(仅手动浏览)',
  AccountChannel.instinct: 'Instinct(实验·通用DOM未联调)',
  AccountChannel.grok: 'Grok(实验·通用DOM未联调)',
};

String _newId(String prefix) {
  final r = Random.secure();
  return '$prefix-${List.generate(8, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
}

/// 主聊天角色不可选/开启失败的原因码 -> 人话。bridge start() 失败抛
/// MainChatAccountRoleException(code, detail: 'role:reason,...'),
/// UI 不得把机器码原样甩给用户。
const _roleReasonLabels = <String, String>{
  'account_disabled': '账号未启用',
  'quota_unknown': '额度未知,先人工确认额度',
  'auth_not_verified': '登录态未核实',
  'proxy_not_wired': '代理未接线',
  'executor_not_ready': '执行器未就绪',
  'channel_not_wired': '渠道未接线',
  'gate_closed': '渠道门未打开(先开总开关与对应渠道开关)',
  'needs_auth': '需重新登录',
  'not_authenticated': '未登录确认',
  'risk_not_acknowledged': '未确认封号风险',
  'quota_exhausted': '额度已达停号线',
  'quota_at_or_over_warn': '额度已达警告线(该渠道达警告线即停选)',
  'cooldown': '冷却停号中',
  'busy': '忙碌/发送间隔未到',
  'channel_quarantined': '渠道隔离中',
  'custom_origin_not_opted_in': '自定义站点未逐 origin 开启',
  'account_not_selectable': '账号当前不可选',
  'no_selectable_roles': '没有可选账号角色',
  'start_superseded': '开启已被关闭操作取代',
  'non_local_backend': '当前为远程引擎,账号渠道桥只能注册在本机引擎',
};

String _humanizeRoleReason(String raw) =>
    _roleReasonLabels[raw.trim()] ?? raw.trim();

/// detail 形如 'account:muse:acct-1:quota_unknown,account:hark:acct-2:gate_closed':
/// role id 本身含冒号,故只切最后一个冒号(或 '='),尾段为原因码才翻译,
/// 认不出的条目原样保留,不吞信息。
String _translateRoleDetail(String? detail) {
  if (detail == null || detail.trim().isEmpty) return '';
  final parts = <String>[];
  for (final entry in detail.split(RegExp(r'[,;\n]'))) {
    final e = entry.trim();
    if (e.isEmpty) continue;
    final eq = e.lastIndexOf('=');
    final colon = e.lastIndexOf(':');
    final cut = eq > 0 ? eq : colon;
    if (cut > 0) {
      final reason = e.substring(cut + 1).trim();
      if (RegExp(r'^[a-z][a-z0-9_]*$').hasMatch(reason)) {
        parts.add('${e.substring(0, cut).trim()}:${_humanizeRoleReason(reason)}');
        continue;
      }
    }
    parts.add(e);
  }
  return parts.join(';');
}

/// _guard 统一错误呈现:类型化异常按 code/detail 翻译,已知 store
/// 守卫码给可操作提示,其余原样(不吞未知错误)。
String _humanizeError(Object e) {
  if (e is MainChatAccountRoleException) {
    final detail = _translateRoleDetail(e.detail);
    final suffix = detail.isEmpty ? '' : '($detail)';
    return switch (e.code) {
      'gate_closed' => '无法开启主聊天/蜂巢模型角色:渠道门未打开,先开总开关与对应渠道开关$suffix',
      'no_selectable_roles' => detail.isEmpty
          ? '无法开启主聊天/蜂巢模型角色:没有可选账号角色,请检查账号已启用、登录态已核实、额度已确认且渠道开关已打开'
          : '无法开启主聊天/蜂巢模型角色:没有可选账号角色$suffix',
      _ => '无法开启主聊天/蜂巢模型角色:${_humanizeRoleReason(e.code)}$suffix',
    };
  }
  if (e is AccountGateClosedException) {
    return '渠道门未打开:先开总开关与对应渠道开关'
        '${e.channel == null ? '' : '(${_channelLabels[e.channel] ?? e.channel!.name})'}';
  }
  final raw = '$e';
  if (raw.contains('ACCOUNT_ENABLE_GUARD')) {
    return '未启用:须先确认封号风险并完成登录确认(需重新登录的账号先重新登录)';
  }
  if (raw.contains('QUOTA_MANUAL_NOT_ALLOWED')) {
    return '该渠道额度不走人工确认(Cue/小豆自动抓取,Dot/Gemini 无额度)';
  }
  if (raw.contains('QUOTA_MANUAL_GUARD')) {
    return '人工确认额度被拒:账号状态已变化,请刷新后重试';
  }
  if (raw.contains('QUOTA_VALUE_INVALID')) return '额度须为 0-100 整数';
  return raw;
}

class AccountChannelsPage extends ConsumerStatefulWidget {
  const AccountChannelsPage({super.key});

  @override
  ConsumerState<AccountChannelsPage> createState() => _AccountChannelsPageState();
}

class _AccountChannelsPageState extends ConsumerState<AccountChannelsPage> {
  final _store = AccountStore();
  List<AccountRecord> _accounts = const [];
  bool? _supported;
  bool _exportConsent = false;
  Map<String, String> _lastRounds = const {};
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_reload());
  }

  Future<void> _reload() async {
    try {
      final accounts = await _store.list();
      registerHarkExecutors(_store, accounts);
      registerCueExecutors(_store, accounts);
      registerXiaodouExecutors(_store, accounts);
      registerMuseExecutors(_store, accounts);
      registerDomExecutors(_store, accounts);
      final supported = await AccountProfileStoreBridge.isSupported();
      final consent = await EncryptedExport.exportConsent();
      final prefs = await SharedPreferences.getInstance();
      String? rawRounds;
      try { rawRounds = prefs.getString('account_agents.last_rounds.v1'); } catch (_) { rawRounds = null; }
      final rounds = <String, String>{};
      if (rawRounds != null) {
        try {
          final v = jsonDecode(rawRounds);
          if (v is Map) {
            // 带 epoch:门翻转后旧摘要不供数(待审批停号由持久冷却接管)。
            final ep = v['__epoch'];
            if (ep is int && ep == AccountChannelGate.epoch) {
              for (final e in v.entries) {
                if (e.key != '__epoch' && e.value is String) rounds['${e.key}'] = e.value as String;
              }
            }
          }
        } catch (_) {}
      }
      if (mounted) {
        setState(() {
          _accounts = accounts;
          _supported = supported;
          _exportConsent = consent;
          _lastRounds = rounds;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = '$e'.replaceFirst('Bad state: ', ''));
    }
  }

  void _snack(String msg) {
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _guard(Future<void> Function() op) async {
    try {
      await op();
    } catch (e) {
      _snack(_humanizeError(e));
    } finally {
      // 成功/失败/中途 return 都重读落盘态:开关翻转后 UI 不留旧值
      // (如风险已确认但启用被拒,列表须如实刷新)。
      await _reload();
    }
  }

  Future<bool> _confirmRisk(AccountRecord account) async {
    final descriptor = descriptorForAccount(account);
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('封号风险确认'),
        content: Text(
          '账号「${account.label}」(${_channelLabels[account.channel]})将通过逆向/网页协议自动化。'
          '风险等级:${descriptor?.riskLevel ?? '未知'}。\n\n'
          '请只用小号,主号永不进此工具。隔离 profile 独占不共享;多账号同 IP 出口会被关联。额度 85% 警告、100% 停号;429/验证码/风控命中冷却 120 秒停号,不轮换其他账号续打;单账号并发 1、最小间隔带抖动、粘性选号。确认后才可启用。',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('我已确认风险')),
        ],
      ),
    );
    return ok ?? false;
  }

  Future<void> _toggleEnabled(AccountRecord account, bool enabled) => _guard(() async {
    if (enabled && account.riskAcknowledgedMs <= 0) {
      if (!await _confirmRisk(account)) {
        _snack('未启用:未确认封号风险');
        return;
      }
      account = await _store.acknowledgeRisk(account, DateTime.now().millisecondsSinceEpoch);
    }
    if (enabled && account.needsAuth) {
      _snack('未启用:登录态已失效,先点「登录」重新登录,再点右上角「确认」');
      return;
    }
    if (enabled && !account.authenticated) {
      _snack('未启用:尚未登录确认,先点「登录」登好,再点右上角「确认」');
      return;
    }
    // 启用是本地标记:setEnabled 不再被渠道门挡,门关也可先启用,
    // 但如实提示发送/主聊天角色仍须开门,不假装已可发送。
    await _store.setEnabled(account, enabled);
    if (!enabled) {
      _snack('已停用「${account.label}」');
      return;
    }
    final switches = ref.read(accountChannelGateProvider);
    final hints = <String>[
      if (!switches.master)
        '发送前还须打开总开关与「${_channelLabels[account.channel]}」渠道开关'
      else if (!switches.channels.contains(account.channel))
        '发送前还须打开「${_channelLabels[account.channel]}」渠道开关',
      if (account.channel == AccountChannel.custom &&
          !switches.customOrigins.contains(account.customSiteOrigin))
        '自定义站点还须逐 origin 开启',
      if (account.authSource != AuthSource.verified) '登录态未核实(自证),主聊天角色可能不可选',
      if (account.channel == AccountChannel.muse &&
          (account.quotaUsedPercent == null ||
              account.quotaStale(DateTime.now().millisecondsSinceEpoch)))
        '额度未知,先人工确认额度',
    ];
    _snack(hints.isEmpty ? '已启用「${account.label}」' : '已启用「${account.label}」(本地标记):${hints.join(';')}');
  });

  /// 账号行副标题:启用态明示;Muse 额度未知/过期直接给下一步
  /// (人工确认),不只显「未知/不可用」让用户猜。
  String _accountSubtitle(AccountRecord account, QuotaWindow? quota) {
    final auth = account.needsAuth
        ? '需重新登录'
        : account.authenticated
        ? switch (account.authSource) {
            AuthSource.verified => '已登录(cookie 核实,未服务器核实)',
            AuthSource.userAttested => '已登录(用户自证,未验证)',
            AuthSource.none => '已登录(来源未知,未验证)',
          }
        : '未登录';
    final museQuotaUnknown =
        account.channel == AccountChannel.muse &&
        (account.quotaUsedPercent == null ||
            account.quotaStale(DateTime.now().millisecondsSinceEpoch));
    final quotaText = museQuotaUnknown
        ? '额度未知,先人工确认额度'
        : '额度已用 ${quota == null ? '未知/不可用' : '${quota.usedPercent}%(缓存)'}';
    return '${_channelLabels[account.channel]} · ${account.enabled ? '已启用' : '未启用'} · '
        '$auth · $quotaText'
        '${account.hasProxy ? ' · 代理已配(未接线,拒绝发送防直连)' : ' · 直连出口'}';
  }

  Future<void> _addAccount() async {
    var channel = AccountChannel.muse;
    final label = TextEditingController();
    final origin = TextEditingController();
    final proxy = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, setLocal) => AlertDialog(
          title: const Text('添加账号'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                DropdownButtonFormField<AccountChannel>(
                  initialValue: channel,
                  decoration: const InputDecoration(labelText: '渠道'),
                  items: [
                    for (final c in AccountChannel.values)
                      DropdownMenuItem(value: c, child: Text(_channelLabels[c]!)),
                  ],
                  onChanged: (v) => setLocal(() => channel = v ?? channel),
                ),
                TextField(
                  controller: label,
                  decoration: const InputDecoration(labelText: '备注名'),
                ),
                if (channel == AccountChannel.custom)
                  TextField(
                    controller: origin,
                    decoration: const InputDecoration(labelText: '站点 origin,如 https://example.com'),
                  ),
                TextField(
                  controller: proxy,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: '代理(可选,加密存 vault;发送未接线,配代理账号拒绝发送)'),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
            FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('添加')),
          ],
        ),
      ),
    );
    if (ok != true) return;
    // custom origin 规范化+校验:尾斜杠/大小写主机归一,非法当场
    // 拒绝,不建出登录/capture/逐 origin 开关全死路的账号。
    String? customOrigin;
    if (channel == AccountChannel.custom) {
      var raw = origin.text.trim();
      if (raw.endsWith('/')) raw = raw.substring(0, raw.length - 1);
      final uri = Uri.tryParse(raw);
      if (uri != null && uri.host.isNotEmpty) {
        raw = 'https://${uri.host.toLowerCase()}${uri.hasPort && uri.port != 443 ? ':${uri.port}' : ''}';
      }
      if (!isValidCustomOrigin(raw)) {
        _snack('站点 origin 不合法:须为 https 精确 origin,如 https://example.com');
        return;
      }
      customOrigin = raw;
    }
    await _guard(() async {
      final id = _newId('acct');
      final record = AccountRecord(
        id: id,
        channel: channel,
        label: label.text.trim().isEmpty ? _channelLabels[channel]! : label.text.trim(),
        profileId: _newId('profile'),
        proxyUrl: proxy.text.trim().isEmpty ? null : proxy.text.trim(),
        customSiteOrigin: customOrigin,
        createdMs: DateTime.now().millisecondsSinceEpoch,
      );
      await _store.upsert(record);
      _snack('已添加(默认停用):打开对应渠道开关后点「登录」');
    });
  }

  Future<void> _login(AccountRecord account) async {
    await Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => AccountLoginPage(account: account)));
    await _reload();
  }

  /// 生产派发路径:注册表 -> resolveTargets 抗封预留 ->
  /// Orchestrator.dispatchTargets 透传同一预留派发(不二次占号)。
  /// 主聊天/群编排尚未通电,仅此页实验测试发送,文案明示。
  Future<void> _testSend(AccountRecord account) async {
    final controller = TextEditingController();
    final prompt = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('实验测试发送 · ${account.label}'),
        content: TextField(
          controller: controller,
          maxLines: 3,
          decoration: const InputDecoration(
            labelText: '测试消息(未真机联调,可能失败/停号冷却)',
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, controller.text), child: const Text('发送')),
        ],
      ),
    );
    if (prompt == null || prompt.trim().isEmpty || !mounted) return;
    await _guard(() async {
      var accounts = await _store.list();
      // dispatch 前 quotaUnknown 自动 syncQuota 后重读重 resolve:
      // cue/小豆额度未知不再直接死在选号,先抓一次再判定。
      final targetNow = accounts.where((a) => a.id == account.id).firstOrNull;
      if (targetNow != null) {
        try {
          if (await QuotaFetch.ensureQuotaForDispatch(_store, targetNow)) {
            accounts = await _store.list();
          }
        } catch (_) {
          accounts = await _store.list(); // 同步失败停号已落盘,resolve 如实排除
        }
      }
      registerHarkExecutors(_store, accounts);
      registerCueExecutors(_store, accounts);
      registerXiaodouExecutors(_store, accounts);
      registerMuseExecutors(_store, accounts);
      registerDomExecutors(_store, accounts);
      // 停轮不绕:同渠道全部账号进选号(任一冷却/NeedsAuth 整轮停),
      // 只过滤目标账号会把停轮检查范围滤掉、变相轮换续打。
      final members = AccountRegistry.fromAccounts(accounts)
          .where((m) => m.channel == account.channel)
          .toList();
      final now = DateTime.now().millisecondsSinceEpoch;
      final report = Orchestrator.resolveTargetsReport(
        members,
        now,
        stickyByChannel: {account.channel: account.id},
      );
      final mine = report.targets.where((t) => t.id == account.id).toList();
      if (mine.isEmpty) {
        for (final t in report.targets) {
          t.release();
        }
        _snack('不可发送:门关/未启用/未核实登录/同渠道冷却停轮/忙/间隔/额度/执行器未就绪');
        return;
      }
      final results = await Orchestrator.dispatchTargets(mine, prompt.trim());
      final r = results.first;
      // 最近一轮落盘常驻呈现:partial/审批离页重启不丢,可复制。
      final summary = r.needsApproval
          ? '待人工审批${r.approvalId == null ? '' : '(id:${r.approvalId})'}:去登录页网页端审批,批后勿重发原消息。${r.partialText.isEmpty ? '' : '\n已收到部分回复:${r.partialText}'}'
          : r.error != null
          ? '发送失败:${r.error}${r.partialText.isEmpty ? '' : '\n已收到部分回复:${r.partialText}'}'
          : '回复:${r.text}';
      final prefs = await SharedPreferences.getInstance();
      final next = {..._lastRounds, account.id: summary};
      final encoded = jsonEncode({...next, '__epoch': AccountChannelGate.epoch});
      if (!await prefs.setString('account_agents.last_rounds.v1', encoded) ||
          prefs.getString('account_agents.last_rounds.v1') != encoded) {
        _snack('最近一轮落盘失败:待审批/部分摘要重启可能丢失,账号已持久停号勿重发');
      }
      if (mounted) setState(() => _lastRounds = next);
      _snack(summary);
    });
  }

  /// Muse 额度源:无抓取接口,人工确认已用百分比后落盘;
  /// 未录入=未知拒发,不冒充缓存额度。
  Future<void> _manualQuota(AccountRecord account) async {
    final controller = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('确认额度'),
        content: TextField(
          controller: controller,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(labelText: '已用百分比 0-100(人工确认,无抓取源)'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('确认')),
        ],
      ),
    );
    if (ok != true) return;
    final v = int.tryParse(controller.text.trim());
    if (v == null || v < 0 || v > 100) {
      _snack('额度须为 0-100 整数');
      return;
    }
    await _guard(() async {
      await _store.recordManualQuota(account, v, expectedQuotaUpdatedMs: account.quotaUpdatedMs);
      _snack('额度已人工确认:已用 $v%(24 小时内有效)');
    });
  }

  Future<void> _delete(AccountRecord account) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('删除账号'),
        content: Text('删除「${account.label}」的凭据、隔离 profile、媒体与记录?不可恢复。'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('删除')),
        ],
      ),
    );
    if (ok != true) return;
    await _guard(() async {
      final receipt = await AccountDeletionService(store: _store, vault: AccountVault()).delete(account);
      _snack(receipt.complete ? '已完整删除' : '未完整删除:${receipt.errors.join(';')}');
    });
  }

  Future<String?> _passwordDialog(String title) {
    final controller = TextEditingController();
    return showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: TextField(
          controller: controller,
          obscureText: true,
          decoration: const InputDecoration(labelText: '密码(至少 8 位)'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, controller.text), child: const Text('确定')),
        ],
      ),
    );
  }

  Future<void> _export() => _guard(() async {
    final password = await _passwordDialog('加密导出账号(不含凭据)');
    if (password == null || password.length < 8) return;
    final exported = await EncryptedExport.exportAccounts(_accounts, password);
    await Clipboard.setData(ClipboardData(text: exported));
    _snack('已复制加密导出到剪贴板');
  });

  Future<void> _import() => _guard(() async {
    final controller = TextEditingController();
    final pasted = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('导入账号'),
        content: TextField(
          controller: controller,
          maxLines: 4,
          decoration: const InputDecoration(labelText: '粘贴加密导出'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, controller.text), child: const Text('下一步')),
        ],
      ),
    );
    if (pasted == null || pasted.trim().isEmpty) return;
    final password = await _passwordDialog('导入密码');
    if (password == null || password.isEmpty) return;
    final preview = await EncryptedExport.previewImport(pasted.trim(), password);
    if (!mounted) return;
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('导入预览'),
        content: Text(
          '${preview.records.length} 个账号:${preview.records.map((r) => r.label).join('、')}\n${preview.warnings.join('\n')}',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('导入')),
        ],
      ),
    );
    if (ok != true) return;
    await EncryptedExport.commitImport(preview, newProfileId: (_) => _newId('profile'));
    _snack('已导入(默认停用,须重新登录)');
  });

  @override
  Widget build(BuildContext context) {
    final switches = ref.watch(accountChannelGateProvider);
    final gate = ref.read(accountChannelGateProvider.notifier);
    // bridge 是普通 Provider(内部 running 翻转不通知),靠 _guard 的
    // reload setState 重建时重读;此处 watch 只为拿到同一实例。
    final bridgeRunning = ref.watch(accountMainChatBridgeProvider).running;
    final quota = QuotaBoard.board(_accounts);
    return AppPage.list(
      title: '账号渠道',
      children: [
        const SettingsSection(
          title: '当前范围',
          footer: Text('主聊天/蜂巢模型角色在本页网络门内开启(实验,纯文本,未真机联调,仅 cookie 会话核实账号);本页「测试发送」走同一实验派发路径。Muse 无额度抓取源:须在额度板人工确认已用百分比后才可发送,未知/>=85% 拒发保号。Instinct/Grok 为通用 DOM 选择器未联调。Dot/Gemini 仅手动浏览。代理尚未接线:配了代理的账号发送会被拒绝,不会直连泄漏出口;未配代理走本机直连出口。'),
          children: [ListTile(title: Text('主聊天/蜂巢角色:开总开关+渠道开关,账号启用且额度已知后在下方开启'))],
        ),
        if (AntiBanPolicy.sharedEgressRisk(_accounts))
          const SettingsSection(
            title: '同 IP 关联警告',
            footer: Text('多个启用账号未设独立代理,共用本机出口 IP,平台可关联判定同人多号,封号风险显著上升。建议每账号独立代理/时区/UA;代理接线前配代理账号拒绝发送。'),
            children: [ListTile(title: Text('同出口多账号:关联风险'))],
          ),
        for (final c in AccountChannel.values)
          if (AntiBanPolicy.isQuarantined(c))
            SettingsSection(
              title: '渠道隔离:${_channelLabels[c]}',
              footer: const Text('停号隔离持久保留防换号续打。人工核对账号状态/审批后才可恢复,恢复后仍须满足冷却/认证/额度门。'),
              children: [
                ListTile(
                  title: Text('人工确认恢复本渠道隔离(${AntiBanPolicy.quarantineTokenCount(c)} 个令牌)'),
                  subtitle: Text('只清本渠道非活跃令牌,他渠道隔离不动;'
                      '活跃在飞令牌 ${AntiBanPolicy.activeQuarantineTokenCount(c)} 个保留不清;'
                      '恢复后仍须满足冷却/认证/额度门'),
                  onTap: () => unawaited(_guard(() async {
                    // 先确认再恢复:说明只清非活跃、活跃在飞保留、
                    // 恢复后仍过冷却/认证/额度门,取消不恢复。
                    final ok = await showDialog<bool>(
                      context: context,
                      builder: (context) => AlertDialog(
                        title: Text('恢复${_channelLabels[c]}渠道隔离?'),
                        content: Text('只清本渠道非活跃隔离令牌'
                            '(${AntiBanPolicy.quarantineTokenCount(c) - AntiBanPolicy.activeQuarantineTokenCount(c)} 个),'
                            '活跃在飞令牌(${AntiBanPolicy.activeQuarantineTokenCount(c)} 个,停号落盘中)保留不清,'
                            '他渠道隔离不动。恢复后账号仍须满足冷却/认证/额度门才可发送。'
                            '请先核对账号状态/审批再确认。'),
                        actions: [
                          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
                          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('确认恢复')),
                        ],
                      ),
                    );
                    if (ok != true) return;
                    await AntiBanPolicy.recoverQuarantine(c);
                    // 如实核实:仍隔离报明原因(活跃在飞保留),不谎报已恢复。
                    _snack(AntiBanPolicy.isQuarantined(c)
                        ? '本渠道仍隔离:活跃在飞令牌 ${AntiBanPolicy.activeQuarantineTokenCount(c)} 个保留'
                            '(共 ${AntiBanPolicy.quarantineTokenCount(c)} 个),停号落盘完成后可再恢复'
                        : '本渠道隔离已人工恢复(他渠道隔离不受影响,仍须满足冷却/认证/额度门)');
                  })),
                ),
              ],
            ),
        if (_error != null)
          SettingsSection(
            title: '错误',
            children: [ListTile(title: Text(_error!))],
          ),
        SettingsSection(
          title: '网络门(默认全关)',
          footer: const Text('总开关+渠道开关都开才连接;关=零请求。只用小号。'),
          children: [
            SettingsSwitchTile(
              icon: AppIcons.privacy,
              title: '账号渠道总开关',
              subtitle: _supported == false
                  ? '本机 WebView 不支持多 profile,隔离登录不可用'
                  : switches.master
                  ? '已开启'
                  : '默认关闭',
              value: switches.master,
              onChanged: switches.loaded ? (v) => unawaited(_guard(() => gate.setMaster(v))) : null,
            ),
            SettingsSwitchTile(
              icon: AppIcons.privacy,
              title: '主聊天/蜂巢模型角色',
              subtitle: bridgeRunning
                  ? '已开启:已选账号渠道已注册为与 DeepSeek/OpenAI 同级的模型 route(实验,纯文本;custom 非幂等,重试可能双发)'
                  : !switches.master
                  ? '先开总开关,再开启把已选账号渠道注册为模型 route'
                  : '把已选账号渠道注册为与 DeepSeek/OpenAI 同级的模型 route(实验,纯文本;custom 非幂等,重试可能双发)',
              value: bridgeRunning,
              // 总开关关也允许点:让 start() 的 gate_closed/no_selectable_roles
              // 经 _guard 翻译成可操作提示,而不是灰开关无声拒绝。
              onChanged: switches.loaded
                  ? (v) => unawaited(_guard(() async {
                        final bridge = ref.read(accountMainChatBridgeProvider);
                        if (v) {
                          await bridge.start();
                          _snack('主聊天/蜂巢模型角色已开启');
                        } else {
                          await bridge.stop();
                          _snack('主聊天/蜂巢模型角色已关闭');
                        }
                      }))
                  : null,
            ),
            for (final c in AccountChannel.values)
              SettingsSwitchTile(
                icon: AppIcons.browser,
                title: _channelLabels[c]!,
                subtitle: channelDescriptors[c]?.riskLevel ?? '',
                value: switches.channels.contains(c),
                onChanged: switches.loaded && switches.master
                    ? (v) => unawaited(_guard(() => gate.setChannel(c, v)))
                    : null,
              ),
          ],
        ),
        if (_accounts.any((a) => a.channel == AccountChannel.custom))
          SettingsSection(
            title: '自定义站点逐 origin 开关',
            footer: const Text('custom 渠道开不等于任意站点开:每个站点 origin 须单独 opt-in 才可登录/连接。'),
            children: [
              for (final origin in {
                for (final a in _accounts)
                  if (a.channel == AccountChannel.custom && a.customSiteOrigin != null) a.customSiteOrigin!,
              })
                SettingsSwitchTile(
                  icon: AppIcons.browser,
                  title: origin,
                  subtitle: switches.customOrigins.contains(origin) ? '逐 origin opt-in,已开启' : '逐 origin opt-in,默认关闭',
                  value: switches.customOrigins.contains(origin),
                  onChanged: switches.loaded && switches.master && switches.channels.contains(AccountChannel.custom)
                      ? (v) => unawaited(_guard(() => gate.setCustomOrigin(origin, v)))
                      : null,
                ),
            ],
          ),
        SettingsSection(
          title: '账号',
          footer: const Text('每账号独立隔离,互不共享。登录确认后打开开关启用。'),
          children: [
            for (var i = 0; i < _accounts.length; i++)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 10, 8, 10),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(child: Text(_accounts[i].label, style: Theme.of(context).textTheme.titleMedium)),
                        if (_accounts[i].channel != AccountChannel.gemini)
                          Switch(value: _accounts[i].enabled, onChanged: (v) => unawaited(_toggleEnabled(_accounts[i], v))),
                        IconButton(icon: const Icon(AppIcons.delete), onPressed: () => unawaited(_delete(_accounts[i]))),
                      ],
                    ),
                    Text(
                      _accountSubtitle(_accounts[i], quota[i]),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                    const SizedBox(height: 6),
                    if (_accounts[i].channel == AccountChannel.gemini)
                      const Text('仅手动浏览')
                    else
                      Row(
                        children: [
                          FilledButton.tonal(
                            onPressed: () => unawaited(_login(_accounts[i])),
                            child: Text(_accounts[i].authenticated && !_accounts[i].needsAuth ? '打开登录页' : '登录'),
                          ),
                          if (_accounts[i].channel != AccountChannel.dot) ...[
                            const SizedBox(width: 8),
                            TextButton(
                              onPressed: () => unawaited(_testSend(_accounts[i])),
                              child: const Text('测试发送'),
                            ),
                          ],
                        ],
                      ),
                  ],
                ),
              ),
            ListTile(
              leading: const Icon(AppIcons.add),
              title: const Text('添加账号'),
              onTap: () => unawaited(_addAccount()),
            ),
          ],
        ),
        if (_lastRounds.isNotEmpty && switches.master)
          SettingsSection(
            title: '最近一轮(落盘,重启可恢复)',
            footer: const Text('部分回复/待审批常驻呈现;待审批去登录页网页端批,批后勿重发原消息防重复提交。'),
            children: [
              for (final a in _accounts)
                if (_lastRounds[a.id] != null)
                  ListTile(
                    title: Text(a.label),
                    subtitle: SelectableText(_lastRounds[a.id]!),
                  ),
              ListTile(
                title: const Text('清除最近一轮摘要'),
                onTap: () => unawaited(_guard(() async {
                  final prefs = await SharedPreferences.getInstance();
                  await prefs.remove('account_agents.last_rounds.v1');
                  if (mounted) setState(() => _lastRounds = const {});
                })),
              ),
            ],
          ),
        SettingsSection(
          title: '额度板',
          footer: const Text('Cue/小豆可刷新抓取,其余人工确认。额度未知/过期一律拒发不估算;Muse 已用 ≥85% 拒发保号。'),
          children: [
            for (var i = 0; i < _accounts.length; i++)
              ListTile(
                title: Text(_accounts[i].label),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(quota[i] == null ? '未知/不可用' : '${quota[i]!.usedPercent}%(${quota[i]!.quotaSource == 'fetched' ? '抓取' : '人工'})'),
                    if (!QuotaFetch.supports(_accounts[i].channel) && _accounts[i].channel != AccountChannel.gemini && _accounts[i].channel != AccountChannel.dot)
                      // 人工确认是本地自证落盘,不发请求:总开关/渠道门/
                      // 登录态/冷却都不挡录入(与 store recordManualQuota
                      // 口径一致);显示条件已排除抓取渠道与 Dot/Gemini。
                      TextButton(
                        onPressed: () => unawaited(_manualQuota(_accounts[i])),
                        child: const Text('人工确认额度'),
                      ),
                    if (QuotaFetch.supports(_accounts[i].channel))
                      TextButton(
                        onPressed:
                            !switches.master ||
                                !switches.channels.contains(_accounts[i].channel) ||
                                _accounts[i].authSource != AuthSource.verified ||
                                !_accounts[i].authCookieExact ||
                                !_accounts[i].authenticated ||
                                _accounts[i].needsAuth ||
                                _accounts[i].hasProxy ||
                                _accounts[i].cooldownUntilMs > DateTime.now().millisecondsSinceEpoch ||
                                _accounts[i].busyUntilMs > DateTime.now().millisecondsSinceEpoch ||
                                AntiBanPolicy.isQuarantined(_accounts[i].channel)
                            ? null
                            : () => unawaited(
                          _guard(() async {
                            final used = await QuotaFetch.syncQuota(_store, _accounts[i]);
                            _snack(used == null ? '额度未知,已停发待刷新' : '额度已用 $used%');
                          }),
                        ),
                        child: const Text('刷新'),
                      ),
                  ],
                ),
              ),
            if (_accounts.isEmpty) const ListTile(title: Text('暂无账号')),
          ],
        ),
        SettingsSection(
          title: '加密导出 / 导入',
          footer: const Text('默认关。导出不含任何凭据,密码加密;导入后须重新登录并确认风险。'),
          children: [
            SettingsSwitchTile(
              icon: AppIcons.share,
              title: '允许加密导出/导入',
              subtitle: _exportConsent ? '已开启' : '默认关闭',
              value: _exportConsent,
              onChanged: (v) => unawaited(
                _guard(() async {
                  await EncryptedExport.setExportConsent(v);
                  if (mounted) setState(() => _exportConsent = v);
                }),
              ),
            ),
            ListTile(title: const Text('加密导出(复制到剪贴板)'), onTap: _exportConsent ? () => unawaited(_export()) : null),
            ListTile(title: const Text('导入'), onTap: _exportConsent ? () => unawaited(_import()) : null),
          ],
        ),
      ],
    );
  }
}

/// 隔离 profile 登录面:原生 PlatformView 绑 profile,导航白名单;
/// 登录后点「确认登录态」捕获 cookie(原生加密,只回掩码)并置认证。
class AccountLoginPage extends ConsumerStatefulWidget {
  const AccountLoginPage({super.key, required this.account});
  final AccountRecord account;

  @override
  ConsumerState<AccountLoginPage> createState() => _AccountLoginPageState();
}

class _AccountLoginPageState extends ConsumerState<AccountLoginPage> {
  final _store = AccountStore();
  String? _error;
  Map<String, Object?>? _params;
  bool _busy = false;
  int _epochAtPrepare = -1;

  @override
  void initState() {
    super.initState();
    unawaited(_prepare());
  }

  @override
  void dispose() {
    // 生命周期销毁:离页即摘 login scope 并通知原生销毁 WebView,
    // 不留活面在后台继续加载/持有会话。
    unawaited(AccountProfileStoreBridge.destroyLoginView(widget.account));
    super.dispose();
  }

  Future<void> _prepare() async {
    final epoch0 = AccountChannelGate.epoch;
    try {
      if (!await AccountProfileStoreBridge.isSupported()) {
        throw StateError('这台手机的 WebView 不支持账号隔离,无法安全登录(不会用共享空间凑合)');
      }
      await AccountProfileStoreBridge.create(widget.account);
      if (!mounted || AccountChannelGate.epoch != epoch0 ||
          !AccountChannelGate.allows(widget.account.channel)) {
        await AccountProfileStoreBridge.destroyLoginView(widget.account);
        if (mounted) setState(() => _error = '开关已关闭,登录页已关。回列表打开开关再进。');
        return;
      }
      final params = AccountProfileStoreBridge.loginViewParams(widget.account);
      _epochAtPrepare = epoch0;
      if (mounted) setState(() => _params = params);
    } catch (e) {
      if (mounted) setState(() => _error = '$e'.replaceFirst('Bad state: ', ''));
    }
  }

  Future<void> _confirmLogin() async {
    setState(() => _busy = true);
    try {
      final descriptor = descriptorForAccount(widget.account);
      if (descriptor != null &&
          const {
            AccountChannel.muse,
            AccountChannel.hark,
            AccountChannel.cue,
            AccountChannel.xiaodou,
            AccountChannel.instinct,
            AccountChannel.grok,
            AccountChannel.custom,
          }.contains(widget.account.channel)) {
        final mask = await AccountProfileStoreBridge.captureCookieToVault(
          account: widget.account,
          url: descriptor.loginUrl,
          vault: AccountVault(),
          store: _store,
        );
        if (mask.isEmpty) throw StateError('还没登上:请在页面里完成登录,看到主页后再点「确认」');
      }
      // 捕获渠道非空掩码=verified;无捕获步渠道=用户自证未验证。
      final source =
          const {
            AccountChannel.muse,
            AccountChannel.hark,
            AccountChannel.cue,
            AccountChannel.xiaodou,
            AccountChannel.instinct,
            AccountChannel.grok,
            AccountChannel.custom,
          }.contains(widget.account.channel)
          ? AuthSource.verified
          : AuthSource.userAttested;
      // 新鲜重读决定恢复/首认证,不信页面打开时的过期快照。
      final fresh = (await _store.list()).where((a) => a.id == widget.account.id).firstOrNull;
      if (fresh == null) throw StateError('账号记录不存在');
      if (fresh.needsAuth) {
        await _store.recoverAuth(fresh, loginConfirmed: true, source: source);
      } else {
        await _store.confirmFirstAuth(fresh, loginConfirmed: true, source: source);
      }
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('登录已确认。回列表:打开账号开关启用,再到额度板点「人工确认额度」(填已用%,没用过填0),然后测试发送')));
        Navigator.of(context).pop();
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$e'.replaceFirst('Bad state: ', ''))));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final switches = ref.watch(accountChannelGateProvider);
    final gateOk = switches.allows(widget.account.channel) &&
        (_params == null || switches.epoch == _epochAtPrepare);
    if (!gateOk && _params != null) {
      // 门关/翻转:立即摘面并销毁 scope,旧代际登录面不续活。
      _params = null;
      unawaited(AccountProfileStoreBridge.destroyLoginView(widget.account));
    }
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        // 返回键先退网页历史(OAuth 多步),无历史才离页。
        if (!await AccountProfileStoreBridge.loginGoBack() && context.mounted) {
          Navigator.of(context).pop();
        }
      },
      child: Scaffold(
      appBar: AppBar(
        title: Text('登录 · ${widget.account.label}'),
        actions: [
          TextButton(
            onPressed: _busy || _params == null ? null : () => unawaited(_confirmLogin()),
            child: const Text('确认'),
          ),
        ],
      ),
      body: !gateOk
          ? const Center(
              child: Padding(padding: EdgeInsets.all(24), child: Text('开关已关闭。回列表打开总开关和渠道开关,再点「登录」。')),
            )
          : _error != null
          ? Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(_error!, textAlign: TextAlign.center),
                    const SizedBox(height: 16),
                    FilledButton.tonal(
                      onPressed: () {
                        setState(() => _error = null);
                        unawaited(_prepare());
                      },
                      child: const Text('重试'),
                    ),
                  ],
                ),
              ),
            )
          : _params == null
          ? const Center(child: CircularProgressIndicator())
          : Column(
              children: [
                const MaterialBanner(
                  content: Text('只用小号登录。登好后点右上角「确认」。'),
                  actions: [SizedBox.shrink()],
                ),
                Expanded(
                  // 混合合成(Hybrid Composition):普通 AndroidView 走
                  // 虚拟显示,WebView 在虚拟显示上不渲染(白屏+
                  // FrameEvents updateAcquireFence 找不到帧,2.6.49
                  // 云手机实测)。initExpensiveAndroidView 让原生
                  // View 直接进视图层级合成,WebView 正常出帧。
                  child: PlatformViewLink(
                    viewType: AccountProfileStoreBridge.loginViewType,
                    surfaceFactory: (context, controller) => AndroidViewSurface(
                      controller: controller as AndroidViewController,
                      gestureRecognizers: const <Factory<OneSequenceGestureRecognizer>>{},
                      hitTestBehavior: PlatformViewHitTestBehavior.opaque,
                    ),
                    onCreatePlatformView: (params) {
                      return PlatformViewsService.initExpensiveAndroidView(
                        id: params.id,
                        viewType: AccountProfileStoreBridge.loginViewType,
                        layoutDirection: TextDirection.ltr,
                        creationParams: _params,
                        creationParamsCodec: const StandardMessageCodec(),
                      )
                        ..addOnPlatformViewCreatedListener(params.onPlatformViewCreated)
                        ..create();
                    },
                  ),
                ),
              ],
            ),
      ),
    );
  }
}
