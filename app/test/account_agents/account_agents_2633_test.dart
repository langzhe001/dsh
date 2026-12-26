// 2.6.33 负例:子审计残余。
import 'dart:io';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('cue 空uid不认任意会话帧 fail-closed', () {
    // 2.6.38 新规格:空 uid 任意会话帧判 protocol,不采纳其错误文本。
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc.pushFrame({'sessionId': 's9', 'type': 'agent_error', 'message': 'boom'}, '');
    expect(acc.errorMsg, isNot('boom'));
    expect(acc.structuredKind, isNotNull);
  });
  test('小豆qid缺失回退时间窗', () {
    final r = findXiaodouReplyInRecent([
      {'user_type': 2, 'conversation_id': '', 'create_time': 1000, 'content': 'hi'}
    ], questionId: 'q1', conversationId: 'c1', startedSec: 900);
    expect(r, 'hi');
  });
  test('原生门严格+DOM拦截静态核', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
    expect(kt, contains('o.opt("confirmed") == true'));
    expect(kt, contains('shouldInterceptRequest'));
  });
}
