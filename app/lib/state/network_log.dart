// 联网日志:门控每次放行/拦截都留一条(域名/时间/开关归属),本地保存上限 200 条。

import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

class NetworkLogEntry {
  const NetworkLogEntry({required this.time, required this.host, required this.service, required this.allowed});

  final DateTime time;
  final String host;

  /// 开关归属(CommunityService 名称)。
  final String service;
  final bool allowed;

  Map<String, Object?> toJson() => {
    't': time.toIso8601String(),
    'h': host,
    's': service,
    'a': allowed,
  };

  static NetworkLogEntry? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final time = DateTime.tryParse('${raw['t']}');
    if (time == null) return null;
    return NetworkLogEntry(time: time, host: '${raw['h']}', service: '${raw['s']}', allowed: raw['a'] == true);
  }
}

abstract final class NetworkLog {
  static const _key = 'network_log_v1';
  static const _cap = 200;
  static final List<NetworkLogEntry> _memory = [];
  static bool _loaded = false;

  static Future<void> record(String host, String service, bool allowed) async {
    await _load();
    _memory.insert(0, NetworkLogEntry(time: DateTime.now(), host: host, service: service, allowed: allowed));
    if (_memory.length > _cap) _memory.removeRange(_cap, _memory.length);
    try {
      await (await SharedPreferences.getInstance()).setString(
        _key,
        jsonEncode([for (final e in _memory) e.toJson()]),
      );
    } catch (_) {}
  }

  static Future<List<NetworkLogEntry>> entries() async {
    await _load();
    return List.unmodifiable(_memory);
  }

  static Future<void> clear() async {
    _memory.clear();
    try {
      await (await SharedPreferences.getInstance()).remove(_key);
    } catch (_) {}
  }

  static Future<void> _load() async {
    if (_loaded) return;
    _loaded = true;
    try {
      final raw = (await SharedPreferences.getInstance()).getString(_key);
      if (raw == null) return;
      for (final item in jsonDecode(raw) as List) {
        final entry = NetworkLogEntry.fromJson(item);
        if (entry != null) _memory.add(entry);
      }
    } catch (_) {}
  }
}
