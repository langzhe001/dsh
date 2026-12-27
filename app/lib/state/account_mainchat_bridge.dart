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

class AccountMainChatBridge {
  AccountMainChatBridge({
    required AccountRouteRegister registerRoute,
    AccountRouteUnregister? unregisterRoute,
    MainChatAccountRoleAdapter? adapter,
    AccountStore? store,
    Outbox? outbox,
    String Function()? tokenFactory,
  }) : _registerRoute = registerRoute,
       _unregisterRoute = unregisterRoute,
       _adapter =
           adapter ??
           MainChatAccountRoleAdapter(
             store: store ?? AccountStore(),
             outbox: outbox,
           ),
       _tokenFactory = tokenFactory ?? _newToken;

  final AccountRouteRegister _registerRoute;
  final AccountRouteUnregister? _unregisterRoute;
  Future<String>? _starting;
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

  /// Starts the loopback bridge and registers the model route.
  /// Refuses (fail-closed) when the master gate is off or no role is
  /// selectable; nothing is registered in that case.
  Future<String> start() {
    if (_server != null) return Future.value(_routeId!);
    return _starting ??= _start().whenComplete(() => _starting = null);
  }

  Future<String> _start() async {
    if (!AccountChannelGate.masterAllows) {
      throw const MainChatAccountRoleException('gate_closed');
    }
    final all = await catalogRoles();
    final roles = [for (final r in all) if (r.selectable) r];
    if (roles.isEmpty) {
      // Fail-closed, but say exactly why: detail lists every role
      // as id:reason (e.g. account:muse:m1:account_disabled,
      // account:hark:h1:quota_unknown) so the deadlock step is
      // visible instead of a bare no_selectable_roles.
      throw MainChatAccountRoleException(
        'no_selectable_roles',
        detail: all.isEmpty
            ? 'no_roles'
            : all
                  .map(
                    (r) =>
                        '${r.id}:${r.unavailableReason ?? 'account_not_selectable'}',
                  )
                  .join(','),
      );
    }
    final token = _tokenFactory();
    final server = AccountLoopbackServer(
      bearerToken: token,
      gate: () => AccountChannelGate.masterAllows,
      catalog: () async => [
        for (final r in await selectableRoles())
          AccountLoopbackModel(id: r.id, ownedBy: 'account-agents'),
      ],
      handler: (roleId, prompt) async {
        // Content-hash idempotency for onAccepted channels (outbox key).
        // Custom is explicitly non-idempotent: no outbox, engine retry
        // may double-submit (surfaced in the settings subtitle).
        final key = sha256
            .convert(utf8.encode('$roleId\n$prompt'))
            .toString();
        try {
          final reply = await _adapter.send(
            roleId: roleId,
            messages: [MainChatMessage.text(MainChatMessageRole.user, prompt)],
            idempotencyKey: 'mainchat-$key',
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
      },
    );
    final base = await server.start();
    final port = base.port;
    try {
      final draft = buildAccountRouteDraft(
        port: port,
        localToken: token,
        roles: [
          for (final r in roles) AccountModelRole(id: r.id, label: r.label),
        ],
      );
      _routeId = await _registerRoute(
        ProviderDraft(
          name: draft.name,
          api: ProviderApi.openaiCompletions,
          baseUrl: draft.baseUrl,
          apiKey: draft.apiKey,
          models: [
            for (final m in draft.models)
              ProviderModelSpec(id: m.id, name: m.name, input: const ['text']),
          ],
          headers: draft.headers,
        ),
      );
    } catch (_) {
      await server.stop(force: true);
      rethrow;
    }
    _server = server;
    return _routeId!;
  }

  Future<void> stop() async {
    final server = _server;
    final routeId = _routeId;
    _server = null;
    _routeId = null;
    await server?.stop(force: true);
    // Remove the engine route too: a stopped bridge must not leave a
    // picker entry pointing at a dead loopback port.
    if (routeId != null) await _unregisterRoute?.call(routeId);
  }
}

/// App-wide bridge; route registration goes through the same
/// ProviderActions path as DeepSeek/OpenAI custom routes.
final accountMainChatBridgeProvider = Provider<AccountMainChatBridge>((ref) {
  CustomProvider? existingAccountRoute() {
    final snap = ref.read(customProvidersProvider).value;
    for (final p in snap?.providers ?? const <CustomProvider>[]) {
      if (p.displayName == accountRouteName) return p;
    }
    return null;
  }

  final bridge = AccountMainChatBridge(
    // Reuse the existing Account Channels route on re-start instead of
    // stacking a new dead route each toggle.
    registerRoute: (draft) => ref
        .read(providerActionsProvider)
        .save(draft, existing: existingAccountRoute()),
    unregisterRoute: (routeId) async {
      final existing = existingAccountRoute();
      if (existing != null && existing.id == routeId) {
        await ref.read(providerActionsProvider).delete(existing);
      }
    },
  );
  ref.onDispose(() => unawaited(bridge.stop()));
  return bridge;
});
