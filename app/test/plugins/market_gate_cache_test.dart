// 社区开关关时缓存也是数据源:三 provider 不读缓存、目录抛门控提示、
// 统计返空;fetch 层门控异常不被任意年龄缓存回退吞掉。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/state/community_services_state.dart';
import 'package:dsh_app/state/market_stats.dart';
import 'package:dsh_app/state/plugins_state.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_plugin_host.dart';

const _statsJson =
    '{"schema":1,"generatedAt":"2026-12-10T08:00:00.000Z",'
    '"plugins":{"@dsh-go/media":{"d":1,"l":2,"t":3,"r":{}}},"workshop":{}}';

/// 过期官方目录缓存 + 过期统计缓存(开关开时本会回退显示)。
Map<String, Object> _expiredCaches() {
  final old = DateTime.now().subtract(const Duration(days: 30)).toUtc().toIso8601String();
  return {
    'market.official': jsonEncode({
      'index': jsonEncode(officialIndexJson()),
      'indexTag': '"i"',
      'sidecar': jsonEncode(officialSidecarJson()),
      'sidecarTag': '"s"',
      'at': old,
    }),
    marketStatsCacheKey: jsonEncode({'text': _statsJson, 'etag': '"t"', 'url': marketStatsUrls.first, 'at': old}),
  };
}

void main() {
  test('开关关/无缓存:目录抛门控、统计返空、fetcher 不被调用', () async {
    SharedPreferences.setMockInitialValues({});
    var calls = 0;
    final container = ProviderContainer(
      overrides: [
        officialMarketFetcherProvider.overrideWithValue(() async {
          calls++;
          throw StateError('must not fetch');
        }),
        communityMarketFetcherProvider.overrideWithValue((source, {refresh = false}) async {
          calls++;
          throw StateError('must not fetch');
        }),
        marketStatsFetcherProvider.overrideWithValue(() async {
          calls++;
          return MarketStatsSnapshot.parseText(_statsJson);
        }),
      ],
    );
    addTearDown(container.dispose);
    await expectLater(
      container.read(officialMarketProvider.future),
      throwsA(isA<MarketFetchException>().having((e) => e.isGate, 'isGate', isTrue)),
    );
    await expectLater(
      container.read(marketCatalogProvider.future),
      throwsA(isA<MarketFetchException>().having((e) => e.isGate, 'isGate', isTrue)),
    );
    expect((await container.read(marketStatsProvider.future)).isEmpty, isTrue);
    expect(calls, 0);
  });

  test('开关关/过期缓存:不读缓存冒充目录与计数', () async {
    SharedPreferences.setMockInitialValues(_expiredCaches());
    var calls = 0;
    final container = ProviderContainer(
      overrides: [
        officialMarketFetcherProvider.overrideWithValue(() async {
          calls++;
          throw StateError('must not fetch');
        }),
        marketStatsFetcherProvider.overrideWithValue(() async {
          calls++;
          return MarketStatsSnapshot.parseText(_statsJson);
        }),
      ],
    );
    addTearDown(container.dispose);
    await expectLater(container.read(officialMarketProvider.future), throwsA(isA<MarketFetchException>()));
    expect((await container.read(marketStatsProvider.future)).isEmpty, isTrue);
    expect(calls, 0);
  });

  test('fetch 层:门控异常不回退过期缓存', () async {
    SharedPreferences.setMockInitialValues(_expiredCaches());
    Future<MarketFile> gate(Uri url, {String? etag}) async => throw const MarketFetchException(communityGateMessage);
    await expectLater(
      fetchOfficialMarket(get: gate),
      throwsA(isA<MarketFetchException>().having((e) => e.isGate, 'isGate', isTrue)),
    );

    final cache = _MemoryCache((
      text: jsonEncode(officialIndexJson()),
      etag: '"i"',
      mirrorUrl: null,
      at: DateTime.now().subtract(const Duration(days: 30)),
    ));
    await expectLater(
      fetchCommunityMarket(CommunityMarketSource.dshMarketPro, get: gate, cache: cache),
      throwsA(isA<MarketFetchException>().having((e) => e.isGate, 'isGate', isTrue)),
    );

    final stats = await fetchMarketStats(
      get: (url, {etag}) async => throw HttpException(communityGateMessage, uri: url),
    );
    expect(stats.isEmpty, isTrue);
  });
}

class _MemoryCache implements CommunityMarketCache {
  _MemoryCache(this.copy);
  CommunityMarketCopy? copy;
  @override
  Future<CommunityMarketCopy?> read(CommunityMarketSourceId id) async => copy;
  @override
  Future<void> write(CommunityMarketSourceId id, CommunityMarketCopy value) async => copy = value;
}
