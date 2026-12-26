// 2.6.31 负例:子审计全文残项。
import 'dart:convert';
import 'dart:io';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
  test('分类器别名/良性拆表/数字合并/子串', () {
    expect(ChannelFlow.structuredErrorKind(j('{"error":{"cause":{"code":429}}}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"errno":429}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"errorType":"rate_limited"}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"success":"failed"}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error_code":7,"code":429}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"error":"expired"}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"provisioning"}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"in-progress","code":201}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"type":"delta.generated"}')), isNull);
    expect(ChannelFlow.classifyNativeError('HTTP_302'), ChannelErrorKind.auth);
  });
  test('cue强转安全+ack前status错误', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc.pushFrame({'type':'event','sessionId':'s1','event':{'type':'chat','id':'u1','sender':'user'}}, 's1');
    acc.pushFrame(j('{"type":"event","sessionId":"s1","event":{"type":"statusUpdate","agentStatus":"error","description":"boom","timestamp":"x"}}'), 's1');
    expect(acc.errorMsg, 'boom');
  });
  test('小豆ACK结构+终态吸收+轮询同会话', () {
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_ACK', '{"status_code":429}');
    expect(acc.structuredKind, ChannelErrorKind.rateLimited);
    expect(findXiaodouReplyInRecent([
      {'user_type': 2, 'conversation_id': 'other', 'create_time': 9999999999, 'content': 'x'}
    ], conversationId: 'c1', startedSec: 0), isNull);
  });
  test('原生残项静态核', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
    expect(kt, contains('POST_XIAODOU_HTTP_'));
    expect(kt, contains('fill-failed'));
    expect(kt, contains('shadowRoot'));
    expect(kt, contains('POST_DOM_NEEDS_AUTH'));
  });
}
