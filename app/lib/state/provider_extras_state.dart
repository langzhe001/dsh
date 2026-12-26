// Multi-key slots, cookie imports and balance probes for model channels.
//
// Method learned from multi-agent-account-manager (preset entry, multi
// account slots, cookie paste, quota board); no code taken from it, and its
// plaintext credential store is explicitly not copied: every key and cookie
// here lives in AppSecureStorage (Keystore-backed), never in preferences.
// Only non-secret balance figures are cached in SharedPreferences.

import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

import '../secrets/secure_storage.dart';
import 'balance_state.dart';
import 'provider_presets.dart';
import 'providers_state.dart';
import 'settings_state.dart';

const _slotsKey = 'lz_provider_key_slots_v1';
const _cookiesKey = 'lz_provider_cookies_v1';
const _balanceCacheKey = 'lz_provider_balance_cache_v1';

/// One spare key for a channel: a label the person gave it and the key.
class KeySlot {
  const KeySlot({required this.id, required this.providerId, required this.label, required this.key, this.group = ''});

  final String id;
  final String providerId;
  final String label;
  final String key;
  final String group;

  String get masked => key.length <= 8 ? '••••' : '${key.substring(0, 4)}••••${key.substring(key.length - 4)}';

  Map<String, Object?> toJson() => {'id': id, 'providerId': providerId, 'label': label, 'key': key, 'group': group};

  static KeySlot? fromJson(Object? json) {
    if (json is! Map) return null;
    final id = json['id'], providerId = json['providerId'], label = json['label'], key = json['key'];
    if (id is! String || providerId is! String || label is! String || key is! String) return null;
    return KeySlot(id: id, providerId: providerId, label: label, key: key, group: json['group'] as String? ?? '');
  }
}

/// A pasted web-session cookie for a site (Gemini/ChatGPT/Claude web etc.).
/// Stored encrypted; only its site and expiry are ever shown.
class CookieImport {
  const CookieImport({required this.id, required this.site, required this.cookie, this.expiresAt, this.label = ''});

  final String id;
  final String site;

  /// `name=value; name2=value2` header form.
  final String cookie;
  final DateTime? expiresAt;
  final String label;

  bool get expired => expiresAt != null && expiresAt!.isBefore(DateTime.now());
  int get pairCount => cookie.split(';').where((p) => p.contains('=')).length;

  Map<String, Object?> toJson() => {
    'id': id,
    'site': site,
    'cookie': cookie,
    'label': label,
    'expiresAt': expiresAt?.toIso8601String(),
  };

  static CookieImport? fromJson(Object? json) {
    if (json is! Map) return null;
    final id = json['id'], site = json['site'], cookie = json['cookie'];
    if (id is! String || site is! String || cookie is! String) return null;
    return CookieImport(
      id: id,
      site: site,
      cookie: cookie,
      label: json['label'] as String? ?? '',
      expiresAt: DateTime.tryParse(json['expiresAt'] as String? ?? ''),
    );
  }
}

/// Parses a pasted cookie in Header, Netscape or JSON form into header form
/// plus the earliest expiry seen. Null when nothing cookie-like is found.
({String cookie, DateTime? expiresAt})? parseCookiePaste(String raw) {
  final text = raw.trim();
  if (text.isEmpty) return null;
  // JSON: [{"name":..,"value":..,"expirationDate":..}] or {"name":"value"}.
  if (text.startsWith('[') || text.startsWith('{')) {
    try {
      final decoded = jsonDecode(text);
      final pairs = <String>[];
      DateTime? expiry;
      void addExpiry(Object? v) {
        final seconds = v is num ? v.toDouble() : double.tryParse('$v');
        if (seconds == null || seconds <= 0) return;
        final at = DateTime.fromMillisecondsSinceEpoch((seconds * 1000).round());
        if (expiry == null || at.isBefore(expiry!)) expiry = at;
      }

      if (decoded is List) {
        for (final entry in decoded.whereType<Map>()) {
          final name = entry['name'], value = entry['value'];
          if (name is String && value != null) pairs.add('$name=$value');
          addExpiry(entry['expirationDate'] ?? entry['expires']);
        }
      } else if (decoded is Map) {
        for (final entry in decoded.entries) {
          if (entry.value is String || entry.value is num) pairs.add('${entry.key}=${entry.value}');
        }
      }
      if (pairs.isNotEmpty) return (cookie: pairs.join('; '), expiresAt: expiry);
    } on FormatException {
      // Fall through to the text forms.
    }
  }
  // Netscape cookies.txt: domain, flag, path, secure, expiry, name, value.
  final netscape = <String>[];
  DateTime? expiry;
  for (final line in text.split('\n')) {
    final trimmed = line.trim();
    if (trimmed.isEmpty || trimmed.startsWith('#')) continue;
    final fields = trimmed.split('\t');
    if (fields.length >= 7) {
      netscape.add('${fields[5]}=${fields.sublist(6).join('\t')}');
      final seconds = int.tryParse(fields[4]);
      if (seconds != null && seconds > 0) {
        final at = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
        if (expiry == null || at.isBefore(expiry)) expiry = at;
      }
    }
  }
  if (netscape.isNotEmpty) return (cookie: netscape.join('; '), expiresAt: expiry);
  // Header form, optionally prefixed with `Cookie:`.
  final header = text.replaceFirst(RegExp(r'^cookie\s*:\s*', caseSensitive: false), '').replaceAll('\n', '; ');
  final pairs = [
    for (final part in header.split(';'))
      if (part.trim().contains('=')) part.trim(),
  ];
  if (pairs.isEmpty) return null;
  return (cookie: pairs.join('; '), expiresAt: null);
}

/// One channel from a batch import.
class BatchChannel {
  const BatchChannel({required this.name, required this.baseUrl, required this.key, this.models = const [], this.api});

  final String name;
  final String baseUrl;
  final String key;
  final List<String> models;
  final ProviderApi? api;
}

/// Parses batch import text: a JSON array of
/// {name, baseUrl|url, key|apiKey, models[], api} objects, or one channel
/// per line as `name | baseUrl | key | model1,model2`.
List<BatchChannel> parseBatchImport(String raw) {
  final text = raw.trim();
  if (text.isEmpty) return const [];
  if (text.startsWith('[')) {
    try {
      final decoded = jsonDecode(text);
      if (decoded is List) {
        return [
          for (final entry in decoded.whereType<Map>())
            if ((entry['baseUrl'] ?? entry['url']) is String && (entry['key'] ?? entry['apiKey']) is String)
              BatchChannel(
                name: entry['name'] as String? ?? '',
                baseUrl: (entry['baseUrl'] ?? entry['url']) as String,
                key: (entry['key'] ?? entry['apiKey']) as String,
                models: [
                  for (final m in (entry['models'] as List? ?? const []))
                    if (m is String) m,
                ],
                api: switch (entry['api']) {
                  'anthropic' => ProviderApi.anthropicMessages,
                  'responses' => ProviderApi.openaiResponses,
                  _ => null,
                },
              ),
        ];
      }
    } on FormatException {
      return const [];
    }
  }
  return [
    for (final line in text.split('\n'))
      if (line.trim().isNotEmpty && !line.trim().startsWith('#'))
        if (line.split('|').map((p) => p.trim()).toList() case final parts when parts.length >= 3)
          BatchChannel(
            name: parts[0],
            baseUrl: parts[1],
            key: parts[2],
            models: parts.length > 3
                ? [for (final m in parts[3].split(',')) if (m.trim().isNotEmpty) m.trim()]
                : const [],
          ),
  ];
}

/// A balance figure for one channel or slot, cached between visits.
class ChannelBalance {
  const ChannelBalance({required this.label, required this.text, required this.checkedAt, this.low = false});

  final String label;
  final String text;
  final DateTime checkedAt;
  final bool low;

  Map<String, Object?> toJson() => {'label': label, 'text': text, 'at': checkedAt.toIso8601String(), 'low': low};

  static ChannelBalance? fromJson(Object? json) {
    if (json is! Map) return null;
    final label = json['label'], text = json['text'], at = DateTime.tryParse(json['at'] as String? ?? '');
    if (label is! String || text is! String || at == null) return null;
    return ChannelBalance(label: label, text: text, checkedAt: at, low: json['low'] == true);
  }
}

class ProviderExtrasState {
  const ProviderExtrasState({this.slots = const [], this.cookies = const [], this.balances = const [], this.loading = true});

  final List<KeySlot> slots;
  final List<CookieImport> cookies;
  final List<ChannelBalance> balances;
  final bool loading;

  List<KeySlot> slotsOf(String providerId) => [for (final s in slots) if (s.providerId == providerId) s];

  ProviderExtrasState copyWith({
    List<KeySlot>? slots,
    List<CookieImport>? cookies,
    List<ChannelBalance>? balances,
    bool? loading,
  }) => ProviderExtrasState(
    slots: slots ?? this.slots,
    cookies: cookies ?? this.cookies,
    balances: balances ?? this.balances,
    loading: loading ?? this.loading,
  );
}

class ProviderExtrasController extends Notifier<ProviderExtrasState> {
  final _storage = const AppSecureStorage();
  var _seq = 0;

  @override
  ProviderExtrasState build() {
    unawaited(_load());
    return const ProviderExtrasState();
  }

  String _newId() => '${DateTime.now().millisecondsSinceEpoch}-${_seq++}';

  Future<void> _load() async {
    var slots = const <KeySlot>[];
    var cookies = const <CookieImport>[];
    var balances = const <ChannelBalance>[];
    try {
      final rawSlots = await _storage.read(key: _slotsKey);
      if (rawSlots != null) {
        slots = [for (final e in jsonDecode(rawSlots) as List) ?KeySlot.fromJson(e)];
      }
      final rawCookies = await _storage.read(key: _cookiesKey);
      if (rawCookies != null) {
        cookies = [for (final e in jsonDecode(rawCookies) as List) ?CookieImport.fromJson(e)];
      }
    } catch (_) {
      // Unreadable secrets read as empty rather than crashing the page.
    }
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(_balanceCacheKey);
      if (raw != null) balances = [for (final e in jsonDecode(raw) as List) ?ChannelBalance.fromJson(e)];
    } catch (_) {}
    if (ref.mounted) {
      state = ProviderExtrasState(slots: slots, cookies: cookies, balances: balances, loading: false);
    }
  }

  Future<void> _persistSlots() =>
      _storage.write(key: _slotsKey, value: jsonEncode([for (final s in state.slots) s.toJson()]));

  Future<void> _persistCookies() =>
      _storage.write(key: _cookiesKey, value: jsonEncode([for (final c in state.cookies) c.toJson()]));

  Future<void> addSlot({required String providerId, required String label, required String key, String group = ''}) async {
    state = state.copyWith(
      slots: [...state.slots, KeySlot(id: _newId(), providerId: providerId, label: label, key: key.trim(), group: group)],
    );
    await _persistSlots();
  }

  Future<void> removeSlot(String id) async {
    state = state.copyWith(slots: [for (final s in state.slots) if (s.id != id) s]);
    await _persistSlots();
  }

  Future<bool> addCookie({required String site, required String pasted, String label = ''}) async {
    final parsed = parseCookiePaste(pasted);
    if (parsed == null) return false;
    state = state.copyWith(
      cookies: [
        ...state.cookies,
        CookieImport(id: _newId(), site: site.trim(), cookie: parsed.cookie, expiresAt: parsed.expiresAt, label: label),
      ],
    );
    await _persistCookies();
    return true;
  }

  Future<void> removeCookie(String id) async {
    state = state.copyWith(cookies: [for (final c in state.cookies) if (c.id != id) c]);
    await _persistCookies();
  }

  /// Asks every probeable balance: the DeepSeek key saved in the app, and
  /// each key slot whose channel matches a preset with a balance endpoint.
  /// Results replace the cached board; failures keep the last figure.
  Future<void> refreshBalances() async {
    final found = <ChannelBalance>[];
    final now = DateTime.now();
    final deepSeekKey = ref.read(settingsProvider).apiKey.trim();
    if (deepSeekKey.isNotEmpty) {
      final result = await fetchDeepSeekBalance(deepSeekKey);
      if (result case BalanceOk(:final balance)) {
        found.add(
          ChannelBalance(
            label: 'DeepSeek',
            text: '${balance.symbol}${balance.total.toStringAsFixed(2)}',
            checkedAt: now,
            low: !balance.available || balance.total < defaultLowBalanceThreshold,
          ),
        );
      }
    }
    final providers = ref.read(customProvidersProvider).value?.providers ?? const <CustomProvider>[];
    for (final slot in state.slots) {
      final provider = providers.where((p) => p.id == slot.providerId).firstOrNull;
      final preset = provider == null ? null : presetOfBaseUrl(provider.baseUrl);
      if (preset == null || preset.balance == BalanceProbe.none) continue;
      final text = await probeBalance(preset.balance, slot.key);
      if (text != null) {
        found.add(ChannelBalance(label: '${preset.name} · ${slot.label}', text: text, checkedAt: now));
      }
    }
    if (found.isEmpty || !ref.mounted) return;
    state = state.copyWith(balances: found);
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(_balanceCacheKey, jsonEncode([for (final b in found) b.toJson()]));
    } catch (_) {}
  }
}

final providerExtrasProvider = NotifierProvider<ProviderExtrasController, ProviderExtrasState>(
  ProviderExtrasController.new,
);

/// One balance probe; null when the vendor cannot answer. The key goes only
/// to the vendor's own official host, over HTTPS.
Future<String?> probeBalance(BalanceProbe probe, String key) async {
  try {
    switch (probe) {
      case BalanceProbe.none:
        return null;
      case BalanceProbe.deepseek:
        final result = await fetchDeepSeekBalance(key);
        return switch (result) {
          BalanceOk(:final balance) => '${balance.symbol}${balance.total.toStringAsFixed(2)}',
          _ => null,
        };
      case BalanceProbe.openrouter:
        final response = await http
            .get(
              Uri.parse('https://openrouter.ai/api/v1/auth/key'),
              headers: {'Authorization': 'Bearer $key'},
            )
            .timeout(const Duration(seconds: 15));
        if (response.statusCode != 200) return null;
        final data = (jsonDecode(response.body) as Map)['data'];
        if (data is! Map) return null;
        final limit = (data['limit'] as num?)?.toDouble();
        final usage = (data['usage'] as num?)?.toDouble();
        if (limit == null) return usage == null ? null : '已用 \$${usage.toStringAsFixed(2)}';
        return '剩余 \$${(limit - (usage ?? 0)).toStringAsFixed(2)}';
      case BalanceProbe.siliconflow:
        final response = await http
            .get(Uri.parse('https://api.siliconflow.cn/v1/user/info'), headers: {'Authorization': 'Bearer $key'})
            .timeout(const Duration(seconds: 15));
        if (response.statusCode != 200) return null;
        final data = (jsonDecode(response.body) as Map)['data'];
        final balance = data is Map ? double.tryParse('${data['totalBalance']}') : null;
        return balance == null ? null : '¥${balance.toStringAsFixed(2)}';
    }
  } catch (_) {
    return null;
  }
}
