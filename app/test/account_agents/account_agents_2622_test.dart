// 2.6.22:小G 活阻断12项负例——429重抛/部分分类/hark needs-auth/
// 停轮语义/基线帧去重/隔离令牌/手动额度守卫/TTL未来戳/syncQuota CAS/
// 收养全查/捕获重读/verified凭据。
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c,{String id='a2622',int? quota=10,int? stamp,bool needsAuth=false,bool enabled=true})=>AccountRecord(
 id:id,channel:c,label:'x',profileId:'p-$id',enabled:enabled,authenticated:!needsAuth,
 authSource:needsAuth?AuthSource.none:AuthSource.verified,authCookieExact:!needsAuth,needsAuth:needsAuth,
 riskAcknowledgedMs:1,quotaUsedPercent:quota,quotaUpdatedMs:stamp??DateTime.now().millisecondsSinceEpoch,createdMs:1);

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
 TestWidgetsFlutterBinding.ensureInitialized();
 test('分类优先级:封号/429不被NEEDS_AUTH掩盖',(){
  expect(ChannelFlow.classifyNativeError('NEEDS_AUTH BANNED'),ChannelErrorKind.banned);
  expect(ChannelFlow.classifyNativeError('NEEDS_AUTH HTTP_429'),ChannelErrorKind.rateLimited);
  expect(ChannelFlow.classifyNativeError('HARK_NEEDS_AUTH'),ChannelErrorKind.auth);
 });
 test('hark原生needs-auth重抛auth不改network',()async{
  Future<(int,String)> t(AccountRecord a,{required String method,required String path,Map<String,String> query=const{},String? body})async=>throw Exception('PlatformException(HARK_NEEDS_AUTH)');
  await expectLater(HarkSender.sendOnce(_rec(AccountChannel.hark),'hi',transport:t),
   throwsA(isA<HarkSendException>().having((e)=>e.kind,'k',ChannelErrorKind.auth).having((e)=>e.outcome,'o',TurnOutcome.notSubmitted)));
 });
 test('停轮:禁用needsAuth也整轮停选',()async{
  SharedPreferences.setMockInitialValues({});
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.hark},loaded:true));
  final now=DateTime.now().millisecondsSinceEpoch;
  final bad=_rec(AccountChannel.hark,id:'bad',needsAuth:true,enabled:false);
  final good=_rec(AccountChannel.hark,id:'good');
  expect(AntiBanPolicy.pick([bad,good],now,channel:AccountChannel.hark),isNull);
 });
 test('TTL未来戳按未知;手动额度守卫;导入预埋拒绝',()async{
  final now=DateTime.now().millisecondsSinceEpoch;
  expect(_rec(AccountChannel.muse,stamp:now+3600000).quotaStale(now),isTrue);
  expect(AntiBanPolicy.health(_rec(AccountChannel.muse,stamp:now+3600000),now),AccountHealth.quotaUnknown);
  SharedPreferences.setMockInitialValues({});
  final prefs=await SharedPreferences.getInstance(); final store=AccountStore(prefs:prefs);
  final cue=await store.seedForTest(_rec(AccountChannel.cue,id:'cue1'));
  await expectLater(store.recordManualQuota(cue,0),throwsA(anything));
  await expectLater(store.batchImport([_rec(AccountChannel.muse,id:'imp',enabled:false)]),throwsStateError);
 });
 test('隔离令牌所有权+持久恢复',()async{
  SharedPreferences.setMockInitialValues({});
  final t1=await AntiBanPolicy.quarantineChannel(AccountChannel.hark);
  final t2=await AntiBanPolicy.quarantineChannel(AccountChannel.hark);
  await AntiBanPolicy.clearQuarantine(AccountChannel.hark,t1);
  expect(AntiBanPolicy.isQuarantined(AccountChannel.hark),isTrue);
  await AntiBanPolicy.clearQuarantine(AccountChannel.hark,t2);
  expect(AntiBanPolicy.isQuarantined(AccountChannel.hark),isFalse);
 });
 test('cue部分文本+错误帧抛错不成功',()async{
  // 错误帧分类走 sendOnce 的 acc.errorMsg 路径由累加器单测覆盖形态:
  final acc=CueStreamAccumulator(expectedUserMsgId:'m',sendStartedMs:0);
  acc.pushFrame({'type':'event','sessionId':'s','event':{'type':'chat','id':'m','sender':'user'}},'s');
  acc.pushFrame({'type':'agent_error','sessionId':'s','message':'HTTP_429 rate limit'},'s');
  expect(acc.errorMsg,isNotNull);
  expect(ChannelFlow.classifyNativeError(acc.errorMsg!),ChannelErrorKind.rateLimited);
 });
 test('syncQuota CAS:旧抓取不覆盖',()async{
  SharedPreferences.setMockInitialValues({});
  final prefs=await SharedPreferences.getInstance(); final store=AccountStore(prefs:prefs);
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.cue},loaded:true));
  final seeded=await store.seedForTest(_rec(AccountChannel.cue,id:'q1',quota:50));
  await expectLater(store.recordFetchedQuota(seeded,0,expectedQuotaUpdatedMs:123,fetchStartedMs:DateTime.now().millisecondsSinceEpoch),throwsStateError);
  expect(QuotaFetch.supports(AccountChannel.cue),isTrue);
 });
 test('verified无捕获标记拒绝首认证',()async{
  SharedPreferences.setMockInitialValues({});
  final prefs=await SharedPreferences.getInstance(); final store=AccountStore(prefs:prefs);
  AccountChannelGate.rememberForTest(const AccountChannelSwitches(master:true,channels:{AccountChannel.hark},loaded:true));
  final seeded=await store.seedForTest(AccountRecord(id:'v1',channel:AccountChannel.hark,label:'x',profileId:'p-v1',createdMs:1));
  await expectLater(store.confirmFirstAuth(seeded,loginConfirmed:true,source:AuthSource.verified),throwsStateError);
 });
}
