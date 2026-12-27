// 2.6.25 负例:中文分类/claimed/source/看板过期/hark乱序/原生静态核。
import 'dart:convert';
import 'dart:io';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c,{String id='a2625',int? quota=10,String? source,int? stamp})=>AccountRecord(id:id,channel:c,label:'x',profileId:'p-$id',enabled:true,authenticated:true,authSource:AuthSource.verified,authCookieExact:true,riskAcknowledgedMs:1,quotaUsedPercent:quota,quotaSource:source,quotaUpdatedMs:stamp??DateTime.now().millisecondsSinceEpoch,createdMs:1);
void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
 TestWidgetsFlutterBinding.ensureInitialized();
 test('中文 payload 分类',(){
  expect(ChannelFlow.classify(403,'人机验证'),ChannelErrorKind.captcha);
  expect(ChannelFlow.classify(200,'账号已禁用'),ChannelErrorKind.banned);
  expect(ChannelFlow.classifyNativeError('安全验证'),ChannelErrorKind.riskControl);
  expect(ChannelFlow.classifyNativeError('登录失效'),ChannelErrorKind.auth);
  expect(ApprovalRequest.canonicalToolId('转账'), 'payment');
 });
 test('原生 cue 停无第二RPC+cookie精确',(){
  final kt=File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
  expect(kt,contains('cueRpcStop(listStatus, listBody, "CUE")'));
  expect(kt,contains('cueRpcStop(st, body, "QUOTA")'));
  expect(kt,contains('byName[kv[0].trim()]'));
  expect(kt,contains('"guest"'));
 });
 test('claimed 失败不烧+source/muse85',(){
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.hark,AccountChannel.muse},loaded:true,epoch:25));
  final now=DateTime.now().millisecondsSinceEpoch;
  final cool=_rec(AccountChannel.hark).copyWith(cooldownUntilMs:now+60000);
  final r=AntiBanPolicy.reserve(_rec(AccountChannel.hark,id:'h2'),now)!;
  expect(AntiBanPolicy.adoptReservation([cool],r,now,channel:AccountChannel.hark,accountId:'a2625'),isNull);
  expect(AntiBanPolicy.isClaimed(r.token),isFalse);
  AntiBanPolicy.releaseReservation(r.token);
  expect(AntiBanPolicy.validQuotaSource(_rec(AccountChannel.cue,source:'manual')),isFalse);
  expect(AntiBanPolicy.validQuotaSource(_rec(AccountChannel.muse,source:'bogus')),isFalse);
 });
 test('看板过期不供数',(){
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.hark},loaded:true,epoch:26));
  final old=_rec(AccountChannel.hark,stamp:DateTime.now().millisecondsSinceEpoch-25*3600*1000);
  expect(QuotaBoard.board([old]).single,isNull);
  expect(QuotaBoard.board([_rec(AccountChannel.hark)]).single!.quotaSource,'manual');
 });
 test('hark patch 先于 entry 合并+部分',()async{
  var polls=0;
  Future<(int,String)> t(AccountRecord a,{required String method,required String path,Map<String,String> query=const{},String? body})async{
   if(path.endsWith('/conversations/main'))return(200,jsonEncode({'conversationId':'c1'}));
   if(path.endsWith('/messages/send'))return(200,'{}');
   polls++;
   if(polls==1)return(200,jsonEncode({'frames':[{'type':'snapshot','data':{'messages':[{'id':'old','role':'assistant','content':'old','isStreaming':false}]}}]}));
   return(200,jsonEncode({'frames':[{'type':'patches','data':[
     {'op':'message_update','id':'new1','fields':{'delta':'hel','isStreaming':true}},
     {'op':'entry_add','id':'new1','value':{'id':'new1','role':'assistant','content':'','isStreaming':true}},
     {'op':'message_update','id':'new1','fields':{'delta':'lo','isStreaming':false}},
   ]}]}));
  }
  expect(await HarkSender.sendOnce(_rec(AccountChannel.hark),'hi',transport:t,pollInterval:const Duration(milliseconds:1)),'hello');
 });
}
