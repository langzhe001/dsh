// Slice A 真机 SSL 握手修复负例(源码断言,无网络):
// verifiedTlsSocket 多地址回退/显式 TLS+ALPN/SNI+主机名核验
// 保留/握手失败带真实原因;HttpsURLConnection 不换自定义
// 工厂、无 trust-all。
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  final kt = File(
    'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/'
    'account_agents/AccountProfilePlugin.kt',
  ).readAsStringSync();

  // 只截 verifiedTlsSocket 段,避免别处同名字符串误过。
  final start = kt.indexOf('private fun verifiedTlsSocket');
  final end = kt.indexOf('private fun verifyWs101');
  final tls = kt.substring(start, end);

  test('多地址逐个回退:全解析+IPv4优先+总时限,不再单首地址', () {
    expect(start, greaterThanOrEqualTo(0));
    expect(tls, contains('InetAddress.getAllByName(host)'));
    expect(tls, contains('filterIsInstance<java.net.Inet4Address>()'));
    expect(tls, contains('for (address in addresses)'));
    // port 为网关 URL 保留端口(2.6.58,如 :8443),回退每地址同端口,不得写死 443。
    expect(tls, contains('InetSocketAddress(address, port)'));
    // 旧单地址写法不得回归。
    expect(tls, isNot(contains('InetSocketAddress(host,')));
    expect(tls, contains('deadline'));
  });

  test('显式 TLSv1.3/TLSv1.2∩supported + ALPN http/1.1(API29守卫)', () {
    expect(tls, contains('arrayOf("TLSv1.3", "TLSv1.2")'));
    expect(tls, contains('it in socket.supportedProtocols'));
    expect(tls, contains('socket.enabledProtocols = protocols'));
    expect(tls, contains('params.protocols = protocols'));
    // minSdk26:applicationProtocols 为 API29+,无守卫会在旧机
    // NoSuchMethodError,守卫必须在赋值之前。
    final guard = tls.indexOf('Build.VERSION.SDK_INT >= 29');
    final alpn = tls.indexOf('params.applicationProtocols = arrayOf("http/1.1")');
    expect(guard, greaterThanOrEqualTo(0));
    expect(alpn, greaterThan(guard));
  });

  test('SNI+endpointIdentification+主机名核验保留,无 trust-all', () {
    expect(tls, contains('params.endpointIdentificationAlgorithm = "HTTPS"'));
    expect(tls, contains('SNIHostName(host)'));
    expect(tls, contains('createSocket(plain, host, port, true)'));
    expect(tls, contains('getDefaultHostnameVerifier().verify(host, socket.session)'));
    expect(tls, contains('PRE_TLS_HOSTNAME'));
    // 全文件不得出现 trust-all / 自定义工厂 / 放行主机名核验。
    expect(kt, isNot(contains('X509TrustManager')));
    expect(kt, isNot(contains('.sslSocketFactory =')));
    expect(kt, isNot(contains('setHostnameVerifier')));
    expect(kt, isNot(contains('checkServerTrusted')));
  });

  test('握手/证书失败包装 PRE_TLS_HANDSHAKE 带 cause 类名+消息', () {
    expect(kt, contains('"PRE_TLS_HANDSHAKE:\${shown.javaClass.simpleName}"'));
    expect(kt, contains('is java.security.cert.CertificateException'));
    expect(kt, contains('catch (e: javax.net.ssl.SSLHandshakeException)'));
    // 门关立即停,不试下一地址、不被包装吞掉。
    expect(tls, contains('contains("GATE_CLOSED")'));
    // 每地址连前/握手前后复查门。
    expect('gateCheck()'.allMatches(tls).length, greaterThanOrEqualTo(4));
  });

  test('HttpsURLConnection 五处 connect 走 connectHttps 包装', () {
    // hark/xiaodou x2/cue/muse;dot 无原生 https(DOM 面)。
    expect('connectHttps(conn)'.allMatches(kt).length, 5);
    // 唯一裸 conn.connect() 在 connectHttps 本体内,防自递归回归。
    expect('conn.connect()'.allMatches(kt).length, 1);
    final helper = kt.indexOf('private fun connectHttps');
    expect(kt.indexOf('conn.connect()'), greaterThan(helper));
  });
}
