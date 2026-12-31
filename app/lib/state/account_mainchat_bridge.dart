// Main-chat / hive wiring for account channels as model roles.
//
// Account channels become a normal DSH model route ("Account Channels")
// on par with DeepSeek/OpenAI: the engine talks OpenAI-completions to a
// loopback-only bridge in this app, and the bridge dispatches through
// the account_agents orchestrator (gate/quota/proxy/approval/outbox
// preserved). Channel credentials never leave account_agents; the only
// key the engine ever sees is the local loopback token.
//
// Gate default off: the bridge server is not started and no route is
// registered until [AccountMainChatBridge.start] is called while the
// account-channel master gate is on. Every request re-checks the gate.
// Hive seats pick the same route/model ids, so hive needs no special
// case beyond the guards in account_route_registration.dart.
//
// Route lifecycle (no stale routes): start reuses an existing account
// route (by id, else by name+loopback/account-models) via
// ProviderActions.save(existing:) instead of minting `custom-...-2`,
// `-3`, ... on every boot; stop deletes the route and its key via
// ProviderActions.delete. Partial failures (profile written, key
// failed; gate closed mid-start) clean up the half-registered route
// and the loopback server. A non-local (remote-host) backend is
// refused when detectable: the loopback token must never be written
// into a remote engine's settings. Start/stop are serialised through
// one queue with a generation counter, so overlapping calls cannot
// interleave half-states.
//
// Idempotency: an engine-supplied per-request nonce (Idempotency-Key /
// X-Request-Id header or body request id, extracted by the loopback
// server) keys the outbox deterministically (role+nonce), so a retry
// — even after an app restart — hits the same outbox tombstone and
// never double-submits; the reply text is also cached in memory
// (bounded) so an in-process replay returns the same answer. Without
// a nonce each request gets a session+turn counter key: distinct
// turns with identical text stay distinct (the old content-hash key
// merged them), but a nonce-less engine retry cannot be told apart
// from a new turn and may re-send — residual, owned by the engine
// sending a request id. Outbox tombstone eviction is likewise a
// residual owned by the orchestrator slice.
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../account_agents/gate/account_channel_gate.dart';
import '../account_agents/mainchat/account_loopback_server.dart';
import '../account_agents/mainchat/account_model_role.dart';
import '../account_agents/mainchat/account_route_registration.dart';
import '../account_agents/orchestrator/orchestrator.dart';
import '../account_agents/store/account_store.dart';
import 'providers_state.dart';

/// Registers (or replaces) the loopback route with the engine.
/// Returns the route id. Injected for tests.
typedef AccountRouteRegister = Future<String> Function(ProviderDraft draft);
typedef AccountRouteUnregister = Future<void> Function(String routeId);
typedef AccountRouteSave = Future<String> Function(
  ProviderDraft draft, {
  CustomProvider? existing,
});
typedef AccountRouteDelete = Future<void> Function(CustomProvider route);
typedef AccountRouteList = Future<List<CustomProvider>> Function();

CustomProvider? pickExistingAccountRoute(List<CustomProvider> routes) {
  for (final r in routes) {
    if (r.id == accountRouteId) return r;
  }
  for (final r in routes) {
    if (r.displayName != accountRouteName) continue;
    if (isLoopbackBaseUrl(r.baseUrl) ||
        r.models.any((m) => isAccountModelId(m.id))) {
      return r;
    }
  }
  return null;
}

class AccountMainChatBridge {
  AccountMainChatBridge({
    AccountRouteRegister? registerRoute,
    AccountRouteUnregister? unregisterRoute,
    AccountRouteSave? saveRoute,
    AccountRouteDelete? deleteRoute,
    AccountRouteList? listRoutes,
    bool Function()? backendIsLocal,
    MainChatAccountRoleAdapter? adapter,
    AccountStore? store,
    Outbox? outbox,
    String Function()? tokenFactory,
  }) : _registerRoute = registerRoute,
       _unregisterRoute = unregisterRoute,
       _saveRoute = saveRoute,
       _deleteRoute = deleteRoute,
       _listRoutes = listRoutes,
       _backendIsLocal = backendIsLocal,
       _adapter =
           adapter ??
           MainChatAccountRoleAdapter(
             store: store ?? AccountStore(),
             outbox: outbox,
           ),
       _tokenFactory = tokenFactory ?? _newToken,
       _bootNonce = _newToken().substring(0, 16);

  final AccountRouteRegister? _registerRoute;
  final AccountRouteUnregister? _unregisterRoute;
  final AccountRouteSave? _saveRoute;
  final AccountRouteDelete? _deleteRoute;
  final AccountRouteList? _listRoutes;
  final bool Function()? _backendIsLocal;
  final String _bootNonce;
  bool _ownsRoute = false;
  Future<void> _opChain = Future<void>.value();
  int _generation = 0;
  int _pendingStops = 0;
  int _turnCounter = 0;
  static const int _replyCacheMax = 128;
  final Map<String, Future<String>> _replyCache = {};
  final MainChatAccountRoleAdapter _adapter;
  final String Function() _tokenFactory;

  AccountLoopbackServer? _server;
  String? _routeId;

  bool get running => _server != null;
  String? get routeId => _routeId;

  static String _newToken() {
    final r = Random.secure();
    return List.generate(
      32,
      (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
  }

  /// Full catalog including unavailable roles with their granular
  /// unavailableReason, so callers/UI can show why each role is
  /// blocked instead of an unexplained empty picker.
  Future<List<MainChatAccountRole>> catalogRoles() => _adapter.catalog();

  /// Selectable roles only: unwired/stub channels and gate-closed or
  /// otherwise unselectable accounts never appear in the picker.
  Future<List<MainChatAccountRole>> selectableRoles() async {
    final roles = await catalogRoles();
    return [for (final r in roles) if (r.selectable) r];
  }

  Future<T> _serialise<T>(Future<T> Function(int generation) op) {
    final generation = ++_generation;
    final result = _opChain.then((_) => op(generation));
    _opChain = result.then((_) {}, onError: (Object _) {});
    return result;
  }

  Future<String> start() => _serialise(_start);

  Future<String> _start(int generation) async {
    if (_server != null) return _routeId!;
    if (!AccountChannelGate.masterAllows) {
      throw const MainChatAccountRoleException('gate_closed');
    }
    if (_backendIsLocal?.call() == false) {
      throw const MainChatAccountRoleException('non_local_backend');
    }
    final all = await catalogRoles();
    final roles = [for (final r in all) if (r.selectable) r];
    if (roles.isEmpty) {
      throw MainChatAccountRoleException(
        'no_selectable_roles',
        detail: all.isEmpty
            ? 'no_roles'
            : all
                  .map((r) => '${r.id}:${r.unavailableReason ?? 'account_not_selectable'}')
                  .join(','),
      );
    }
    final token = _tokenFactory();
    final server = AccountLoopbackServer(
      bearerToken: token,
      gate: () => AccountChannelGate.masterAllows,
      catalog: () async => [
        for (final r in await catalogRoles())
          AccountLoopbackModel(
            id: r.id,
            ownedBy: 'account-agents',
            selectable: r.selectable,
            unavailableReason: r.unavailableReason,
          ),
      ],
      requestHandler: _handleTurn,
    );
    final base = await server.start();
    String? registeredId;
    try {
      final draft = buildAccountRouteDraft(
        port: base.port,
        localToken: token,
        roles: [for (final r in roles) AccountModelRole(id: r.id, label: r.label)],
      );
      final providerDraft = ProviderDraft(
        name: draft.name,
        api: ProviderApi.openaiCompletions,
        baseUrl: draft.baseUrl,
        apiKey: draft.apiKey,
        models: [
          for (final m in draft.models)
            ProviderModelSpec(id: m.id, name: m.name, input: const ['text']),
        ],
        headers: draft.headers,
      );
      final save = _saveRoute;
      if (save != null) {
        registeredId = await save(providerDraft, existing: await _lookupExisting());
      } else {
        registeredId = await _registerRoute!(providerDraft);
      }
      if (!AccountChannelGate.masterAllows) {
        throw const MainChatAccountRoleException('gate_closed');
      }
      if (_pendingStops > 0 && generation < _generation) {
        throw const MainChatAccountRoleException('start_superseded');
      }
    } catch (e) {
      await server.stop(force: true);
      final partialId = registeredId ?? (e is ProviderFailure ? e.savedId : null);
      if (partialId != null) await _deleteRouteById(partialId);
      rethrow;
    }
    _server = server;
    _routeId = registeredId;
    _ownsRoute = true;
    return _routeId!;
  }

  Future<CustomProvider?> _lookupExisting() async {
    final list = _listRoutes;
    if (list == null) return null;
    try {
      return pickExistingAccountRoute(await list());
    } catch (_) {
      return null;
    }
  }

  Future<void> _deleteRouteById(String id) async {
    final delete = _deleteRoute;
    final list = _listRoutes;
    if (delete != null && list != null) {
      try {
        final routes = await list();
        final route = routes.where((r) => r.id == id).firstOrNull ??
            pickExistingAccountRoute(routes);
        if (route != null) await delete(route);
        return;
      } catch (_) {}
    }
    try {
      await _unregisterRoute?.call(id);
    } catch (_) {}
  }

  Future<String> _handleTurn(AccountLoopbackRequestContext context) {
    final nonce = context.requestId;
    if (nonce == null) {
      final turn = ++_turnCounter;
      final key = sha256
          .convert(utf8.encode('${context.roleId}\n$_bootNonce\n$turn\n${context.prompt}'))
          .toString();
      return _dispatch(context.roleId, context.prompt, 'mainchat-$key');
    }
    final key = 'mainchat-${sha256.convert(utf8.encode('${context.roleId}\n$nonce')).toString()}';
    final cached = _replyCache[key];
    if (cached != null) return cached;
    final pending = _dispatch(context.roleId, context.prompt, key);
    _replyCache[key] = pending;
    while (_replyCache.length > _replyCacheMax) {
      _replyCache.remove(_replyCache.keys.first);
    }
    unawaited(pending.then((_) {}, onError: (Object _) {
      if (identical(_replyCache[key], pending)) _replyCache.remove(key);
    }));
    return pending;
  }

  Future<String> _dispatch(String roleId, String prompt, String key) async {
    try {
      final reply = await _adapter.send(
        roleId: roleId,
        messages: [MainChatMessage.text(MainChatMessageRole.user, prompt)],
        idempotencyKey: key,
      );
      return reply.text;
    } on MainChatAccountRoleException catch (e) {
      if (e.needsApproval) {
        throw AccountLoopbackHandlerException(
          'approval_required',
          'Account channel needs approval'
          '${e.approvalId == null ? '' : ' (approvalId: ${e.approvalId})'}'
          ' in the account channels page; not auto-approved.',
        );
      }
      rethrow;
    }
  }

  Future<void> stop() {
    _pendingStops++;
    return _serialise((_) async {
      _pendingStops--;
      await _stop();
    });
  }

  Future<void> _stop() async {
    final server = _server;
    final routeId = _routeId;
    final ownsRoute = _ownsRoute;
    _server = null;
    _routeId = null;
    _ownsRoute = false;
    await server?.stop(force: true);
    if (ownsRoute && routeId != null) await _deleteRouteById(routeId);
  }
}

/// App-wide bridge; route registration goes through the same
/// ProviderActions path as DeepSeek/OpenAI custom routes.
final accountMainChatBridgeProvider = Provider<AccountMainChatBridge>((ref) {
  final bridge = AccountMainChatBridge(
    saveRoute: (draft, {existing}) =>
        ref.read(providerActionsProvider).save(draft, existing: existing),
    deleteRoute: (route) => ref.read(providerActionsProvider).delete(route),
    listRoutes: () async =>
        ref.read(customProvidersProvider).value?.providers ?? const [],
    backendIsLocal: () => ref.read(providerBackendProvider)?.isLocal ?? true,
  );
  ref.onDispose(() => unawaited(bridge.stop()));
  return bridge;
});
