// Slice C UI:主聊天 toggle 位置/可点性、原因翻译、账号启用提示、
// 人工额度按钮口径。无真机/工具链时以源码断言锁住接线形状,
// 防 toggle 再被塞进下拉 items 之类的错位回归。
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  final ui =
      File('lib/ui/settings/account_channels_page.dart').readAsStringSync();

  String section(String start, String end) {
    final a = ui.indexOf(start);
    final b = ui.indexOf(end, a);
    expect(a, greaterThanOrEqualTo(0), reason: 'missing: $start');
    expect(b, greaterThan(a), reason: 'missing after $start: $end');
    return ui.substring(a, b);
  }

  test('主聊天 toggle 不在添加账号下拉 items 内', () {
    final add = section('Future<void> _addAccount()', 'Future<void> _login(');
    expect(add, contains('DropdownButtonFormField<AccountChannel>'));
    expect(add, contains('DropdownMenuItem(value: c'));
    expect(add, isNot(contains('SettingsSwitchTile')));
    expect(add, isNot(contains('accountMainChatBridgeProvider')));
    expect(add, isNot(contains('switches')));
  });

  test('主聊天 toggle 在网络门总开关之后,loaded 即可点(总开关关也 surfaces 原因)',
      () {
    final gate = section("title: '网络门(默认全关)'", "title: '自定义站点逐 origin 开关'");
    final master = gate.indexOf("title: '账号渠道总开关'");
    final mainChat = gate.indexOf("title: '主聊天/蜂巢模型角色'");
    final firstChannel = gate.indexOf('for (final c in AccountChannel.values)');
    expect(master, greaterThanOrEqualTo(0));
    expect(mainChat, greaterThan(master));
    expect(firstChannel, greaterThan(mainChat));
    // onChanged 只被 loaded 挡,不被 master 挡:点下去由 start() 抛
    // gate_closed/no_selectable_roles,再经 _guard 翻译提示。
    expect(gate, contains('value: bridgeRunning'));
    expect(gate, contains('onChanged: switches.loaded'));
    expect(gate, isNot(contains('switches.loaded && switches.master\n                  ? (v) => unawaited(_guard(() async {\n                        final bridge')));
    expect(gate, contains('await bridge.start()'));
    expect(gate, contains('await bridge.stop()'));
    // 副标题三态:已开启 / 先开总开关 / 注册说明。
    expect(gate, contains("'已开启:"));
    expect(gate, contains("'先开总开关,"));
    expect(gate, contains("'把已选账号渠道注册为与 DeepSeek/OpenAI 同级的模型 route"));
  });

  test('bridge provider 与异常类型 import 齐全', () {
    expect(ui, contains("import '../../state/account_mainchat_bridge.dart';"));
    expect(
      ui,
      contains("import '../../account_agents/mainchat/account_model_role.dart';"),
    );
    expect(ui, contains('ref.watch(accountMainChatBridgeProvider).running'));
    expect(ui, contains('ref.read(accountMainChatBridgeProvider)'));
  });

  test('_guard 翻译 gate_closed/no_selectable_roles 与 detail 原因码', () {
    expect(ui, contains('_snack(_humanizeError(e))'));
    expect(ui, contains('e is MainChatAccountRoleException'));
    expect(ui, contains('_translateRoleDetail(e.detail)'));
    expect(ui, contains("'gate_closed' =>"));
    expect(ui, contains("'no_selectable_roles' =>"));
    const reasons = {
      'account_disabled': '账号未启用',
      'quota_unknown': '额度未知,先人工确认额度',
      'auth_not_verified': '登录态未核实',
      'proxy_not_wired': '代理未接线',
      'executor_not_ready': '执行器未就绪',
      'channel_not_wired': '渠道未接线',
      'gate_closed': '渠道门未打开',
      'needs_auth': '需重新登录',
      'not_authenticated': '未登录确认',
      'risk_not_acknowledged': '未确认封号风险',
      'quota_exhausted': '额度已达停号线',
      'cooldown': '冷却停号中',
      'busy': '忙碌/发送间隔未到',
      'channel_quarantined': '渠道隔离中',
      'custom_origin_not_opted_in': '自定义站点未逐 origin 开启',
    };
    for (final e in reasons.entries) {
      expect(ui, contains("'${e.key}': '${e.value}"), reason: e.key);
    }
    // detail 的 role id 含冒号,只切最后一个冒号取原因码。
    expect(ui, contains("e.lastIndexOf(':')"));
  });

  test('_guard 无论成败都 reload,开关翻转不留旧值', () {
    final guard = section('Future<void> _guard(', 'Future<bool> _confirmRisk(');
    expect(guard, contains('} finally {'));
    expect(guard, contains('await _reload();'));
  });

  test('账号启用:风险/登录原因具体,门关可启用但提示发送须开门', () {
    final toggle = section('Future<void> _toggleEnabled(', 'String _accountSubtitle(');
    expect(toggle, contains("'未启用:未确认封号风险'"));
    expect(toggle, contains("'未启用:登录态已失效"));
    expect(toggle, contains("'未启用:尚未登录确认"));
    expect(toggle, contains('await _store.setEnabled(account, enabled)'));
    // 启用前不得再用渠道门挡(本地标记),只在成功后提示。
    final beforeSet = toggle.substring(
      0,
      toggle.indexOf('await _store.setEnabled'),
    );
    expect(beforeSet, isNot(contains('accountChannelGateProvider')));
    expect(toggle, contains('发送前还须打开总开关'));
    expect(toggle, contains('发送前还须打开「'));
    expect(toggle, contains('(本地标记)'));
    expect(toggle, contains("'已停用「"));
  });

  test('人工确认额度按钮:显示即启用,不被门/登录/冷却挡', () {
    final quota = section("title: '额度板'", "title: '加密导出 / 导入'");
    // 显示条件不变:抓取渠道(cue/小豆)与 Dot/Gemini 不显示。
    expect(quota, contains('!QuotaFetch.supports(_accounts[i].channel)'));
    expect(quota, contains('_accounts[i].channel != AccountChannel.gemini'));
    expect(quota, contains('_accounts[i].channel != AccountChannel.dot'));
    final manual = section(
      '人工确认是本地自证落盘',
      "child: const Text('人工确认额度')",
    );
    expect(manual, contains('onPressed: () => unawaited(_manualQuota(_accounts[i]))'));
    expect(manual, isNot(contains('switches.master')));
    expect(manual, isNot(contains('authenticated')));
    expect(manual, isNot(contains('cooldownUntilMs')));
    expect(manual, isNot(contains('isQuarantined')));
    expect(manual, isNot(contains('? null')));
  });

  test('账号副标题明示启用态,Muse 额度未知给人工确认下一步', () {
    final subtitle = section('String _accountSubtitle(', 'Future<void> _addAccount()');
    expect(subtitle, contains("account.enabled ? '已启用' : '未启用'"));
    expect(subtitle, contains('AccountChannel.muse'));
    expect(subtitle, contains("'额度未知,先人工确认额度'"));
    // HEAD 账号行是 Padding/Column+Text(非 ListTile subtitle),断言实际接线形态。
    expect(ui, contains('_accountSubtitle(_accounts[i], quota[i])'));
  });
}
