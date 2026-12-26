// 2.6.38 负例:重定向逐跳/URL归一/iframe API/销毁origin/守卫原子SW/
// 分类对等/cue uid sid/DOM shown/审批salvage/hark序小豆/OAuth。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('分类 type200.5 非整数判protocol不假良性', () {
    expect(ChannelFlow.classifyResponse(200, jsonEncode({'type': 200.5})),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.classifyResponse(200, jsonEncode({'type': [200.5]})),
        ChannelErrorKind.protocolChanged);
  });
  test('分类 success对象递归核查', () {
    expect(
        ChannelFlow.classifyResponse(
            200, jsonEncode({'success': {'code': 429}})),
        ChannelErrorKind.rateLimited);
    expect(
        ChannelFlow.classifyResponse(
            200, jsonEncode({'success': {'message': 'ok', 'status': 'running'}})),
        isNot(ChannelErrorKind.protocolChanged));
  });
  test('分类 error:true+验证码判risk/captcha不降protocol', () {
    final k = ChannelFlow.classifyResponse(
        200, jsonEncode({'error': true, 'message': '请完成安全验证'}));
    expect(k, anyOf(ChannelErrorKind.riskControl, ChannelErrorKind.captcha));
  });
  test('cue 空uid不认任意会话+别名冲突protocol', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc.pushFrame({'sessionId': 's9', 'type': 'agent_error', 'message': 'boom'}, '');
    expect(acc.errorMsg, isNot('boom'));
    final acc2 = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc2.pushFrame(
        {'sessionId': 's1', 'sessionUid': 's2', 'type': 'agent_error', 'message': 'x'},
        's1');
    expect(acc2.structuredKind, ChannelErrorKind.protocolChanged);
  });
  test('小豆 user_type畸形不认bot', () {
    for (final bad in ['2', 2.0, true]) {
      final r = findXiaodouReplyInRecent([
        {'user_type': bad, 'conversation_id': 'c1', 'create_time': 1000, 'content': 'hi'}
      ], questionId: 'q1', conversationId: 'c1', startedSec: 900);
      expect(r, isNull, reason: 'user_type=$bad');
    }
  });
  test('原生守卫静态核:重定向/归一/iframe/SW/验证码', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains("redirect:'error'"));
    expect(kt, contains('GuardedXHR'));
    expect(kt, contains('insertAdjacentElement'));
    expect(kt, contains('WebSocketStream'));
    expect(kt, contains('CAPTCHA_EXACT_HOSTS'));
    expect(kt, contains('__dshCloseLive'));
  });
}
