// 2.6.39 负例:销毁注册表/XHR ES私有重检/iframe/分类整数全递归/
// cue重放缓冲/DOM可见新鲜/hark绑定/小豆待裸/审批salvage。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('分类 200.5 code/status/error/success 非整数全停', () {
    for (final k in ['code', 'status', 'error', 'success']) {
      expect(ChannelFlow.classifyResponse(200, jsonEncode({k: 200.5})),
          isNot(ChannelErrorKind.unknown), reason: k);
    }
    expect(
        ChannelFlow.classifyResponse(
            200, jsonEncode({'unknown_key': 'captcha required'})),
        anyOf(ChannelErrorKind.captcha, ChannelErrorKind.riskControl));
    expect(
        ChannelFlow.classifyResponse(
            200, jsonEncode({'unknown_key': {'success': false, 'code': 429}})),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyResponse(200, jsonEncode({'text': 'captcha'})),
        ChannelErrorKind.unknown);
  });
  test('cue preAck ts<ack 重放不丢+无sid终态不结算', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    Map<String, Object?> ev(Map<String, Object?> e) =>
        {'type': 'event', 'sessionId': 's1', 'event': e};
    acc.pushFrame(ev({'type': 'chatDelta', 'id': 'd1', 'sender': 'assistant',
        'timestamp': 10001, 'targetEventId': 'a1', 'delta': {'content': '早'}}), 's1');
    acc.pushFrame(ev({'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10005}), 's1');
    expect(acc.combinedText, '早');
    final acc2 = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc2.pushFrame({'type': 'agent_error', 'message': 'boom'}, 's1');
    expect(acc2.settled, isFalse);
  });
  test('小豆 qid异cid/窗外不认+裸END错误码停', () {
    expect(findXiaodouReplyInRecent([
      {'user_type': 2, 'conversation_id': 'rotated', 'reply_id': 'q1',
       'create_time': 1001, 'content': '异会话'}
    ], questionId: 'q1', conversationId: 'c1', startedSec: 950), isNull);
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_REPLY_END', '{"code":500}');
    expect(acc.errorCode, 500);
  });
  test('原生静态核:销毁/XHR私有/iframe src setter/shown面积', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains('canonicalOrigin'));
    expect(kt, contains('WebViewScopeRegistry'));
    expect(kt, contains('sanitizeAndScanRoot'));
    expect(kt, contains('HTMLIFrameElement'));
  });
}
