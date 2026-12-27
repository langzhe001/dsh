// 2.6.27 负例:claimed链/200body/审批持久/部分/hark序/隔离/recover/sync/source/cookie/副标题静态核。
import 'dart:convert';
import 'dart:io';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c,{String id='a2627',String? source='manual',AuthSource auth=AuthSource.verified,bool exact=true})=>AccountRecord(id:id,channel:c,label:'x',profileId:'p-$id',enabled:true,authenticated:true,authSource:auth,authCookieExact:exact,riskAcknowledgedMs:1,quotaUsedPercent:10,quotaSource:source,quotaUpdatedMs:DateTime.now().millisecondsSinceEpoch,createdMs:1);
void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
 TestWidgetsFlutterBinding.ensureInitialized();
 test('claimed 链:orchestrator reserve 不 claim,sender adopt claim',(){
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.hark},loaded:true,epoch:27));
  final now=DateTime.now().millisecondsSinceEpoch;
  final r=AntiBanPolicy.reserve(_rec(AccountChannel.hark),now)!;
  expect(AntiBanPolicy.isClaimed(r.token),isFalse);
  expect(AntiBanPolicy.adoptReservation([_rec(AccountChannel.hark)],r,now,channel:AccountChannel.hark,accountId:'a2627'),isNotNull);
  expect(AntiBanPolicy.isClaimed(r.token),isTrue);
  AntiBanPolicy.releaseReservation(r.token);
 });
 test('200 body 分类+结构化错误',(){
  expect(ChannelFlow.structuredErrorKind(jsonDecode('{"error":{"code":"quota_exceeded"}}') as Map<String,dynamic>),ChannelErrorKind.quotaExhausted);
  expect(ChannelFlow.structuredErrorKind(jsonDecode('{"error":"session_expired"}') as Map<String,dynamic>),ChannelErrorKind.auth);
  expect(ChannelFlow.structuredErrorKind(jsonDecode('{"code":429}') as Map<String,dynamic>),ChannelErrorKind.rateLimited);
  expect(ChannelFlow.structuredErrorKind(jsonDecode('{"text":"captcha banned"}') as Map<String,dynamic>),isNull);
  expect(ChannelFlow.classifyNativeError('账号已禁用'),ChannelErrorKind.banned);
  expect(ChannelFlow.classifyNativeError('操作频繁'),ChannelErrorKind.rateLimited);
  expect(ChannelFlow.classify(200,'额度不足'),ChannelErrorKind.quotaExhausted);
 });
 test('muse 正文不误停+finished 优先审批',()async{
  final acc=MuseStreamAccumulator();
  acc.pushLine(jsonEncode({'event':'message.assistant','text':'about captcha and banned accounts','approval_id':'ap1'}));
  acc.pushLine(jsonEncode({'event':'delta.message_done'}));
  expect(acc.approvalId,isNull);
  expect(acc.finished,isTrue);
  final acc2=MuseStreamAccumulator();
  acc2.pushLine(jsonEncode({'event':'approval_request','approval_id':'ap2'}));
  expect(acc2.approvalId,'ap2');
 });
 test('审批 pending 无 audit consent 仍持久',()async{
  SharedPreferences.setMockInitialValues({});
  final q=ApprovalQueue();
  await q.enqueue(ApprovalRequest(id:'ap2627',accountId:'a2627',toolId:'payment',args:const{},summary:'x',expiryMs:9999999999999));
  final q2=ApprovalQueue();
  await q2.loadAudit();
  expect(q2.pending.map((e)=>e.id),contains('ap2627'));
 });
 test('hark delta先于entry+重复delta+stale不回滚',()async{
  var polls=0;
  Future<(int,String)> t(AccountRecord a,{required String method,required String path,Map<String,String> query=const{},String? body})async{
   if(path.endsWith('/conversations/main'))return(200,jsonEncode({'conversationId':'c1'}));
   if(path.endsWith('/messages/send'))return(200,'{}');
   polls++;
   if(polls==1)return(200,jsonEncode({'frames':[{'type':'snapshot','data':{'messages':[{'id':'old','role':'assistant','content':'old','isStreaming':false}]}}]}));
   return(200,jsonEncode({'frames':[{'type':'patches','data':[
     {'op':'message_update','id':'new1','fields':{'delta':'ha','isStreaming':true}},
     {'op':'entry_add','id':'new1','value':{'id':'new1','role':'assistant','content':'','isStreaming':true}},
     {'op':'message_update','id':'new1','fields':{'delta':'ha','isStreaming':true}},
     {'op':'message_update','id':'new1','fields':{'content':'ha','isStreaming':false}},
   ]}]}));
  }
  expect(await HarkSender.sendOnce(_rec(AccountChannel.hark),'hi',transport:t,pollInterval:const Duration(milliseconds:1)),'haha');
 });
 test('畸形 source+sendOnce 精确门',()async{
  final j=_rec(AccountChannel.hark).toJson()..remove('quotaSource');
  final disk=AccountRecord.fromJson(j);
  expect(disk.quotaSource,'missing');
  expect(AntiBanPolicy.validQuotaSource(disk),isFalse);
  expect(AntiBanPolicy.health(disk,DateTime.now().millisecondsSinceEpoch),AccountHealth.quotaUnknown);
  await expectLater(HarkSender.sendOnce(_rec(AccountChannel.hark,auth:AuthSource.userAttested,exact:false),'hi',transport:(a,{required method,required path,query=const{},body})async=>(200,'{}')),throwsA(anything));
 });
 test('静态核:原生精确/partial/副标题/隔离清',(){
  final kt=File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
  expect(kt,contains('hasSessionCookie(binding.channel, cookie)'));
  expect(kt,contains('hasSessionCookie(bound.second.channel, cookie)'));
  expect(kt,contains('result.error(code, msg, partial)'));
  expect(kt,isNot(contains('listOf("cue_session_id", "session_id")')));
  final ui=File('lib/ui/settings/account_channels_page.dart').readAsStringSync();
  expect(ui,contains('EncryptedExport.exportConsent()'));
  expect(ui,contains('account_agents.last_rounds.v1'));
  expect(ui,contains('来源未知'));
  expect(ui,isNot(contains('未知/门关')));
 });
}
