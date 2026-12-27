// Slice 3: loopback 'Account Channels' route registration data + hive
// guards (defaults/bypass skip, eligibility-before-spec, members payload).
import 'package:dsh_app/account_agents/mainchat/account_route_registration.dart';
import 'package:flutter_test/flutter_test.dart';

const _roles = [
  AccountModelRole(id: 'muse', label: 'Muse'),
  AccountModelRole(id: 'hark', label: 'Hark'),
  AccountModelRole(id: 'cue', label: ''),
];

AccountRouteDraft _draft() => buildAccountRouteDraft(port: 43117, localToken: 'local-tok-123', roles: _roles);

void main() {
  group('route draft', () {
    test('builds ProviderDraft-compatible loopback data, models from roles', () {
      final draft = _draft();
      expect(draft.name, 'Account Channels');
      expect(draft.name, accountRouteName);
      expect(draft.apiWire, 'openai-completions');
      expect(draft.baseUrl, 'http://127.0.0.1:43117/v1');
      expect(draft.modelIds, ['muse', 'hark', 'cue']);
      expect(draft.models.map((m) => m.name), ['Muse', 'Hark', null]);
      expect(draft.headers, isEmpty);
      expect(accountRouteDraftError(draft), isNull);
      // Slug of the name derives the expected route id (custom-<slug>).
      expect(accountRouteId, 'custom-account-channels');
      expect(RegExp(r'^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$').hasMatch(accountRouteId), isTrue);
    });

    test('apiKey is the local token only and never rendered', () {
      final draft = _draft();
      expect(draft.apiKey, 'local-tok-123');
      expect(draft.toString(), isNot(contains('local-tok-123')));
      expect(draft.toString(), contains('<redacted>'));
    });

    test('adapter receives the validated draft field-for-field', () {
      final adapted = adaptAccountRouteDraft(_draft(), (d) => (
        name: d.name,
        api: d.apiWire,
        baseUrl: d.baseUrl,
        apiKey: d.apiKey,
        models: [for (final m in d.models) (id: m.id, name: m.name)],
        headers: d.headers,
      ));
      expect(adapted.name, 'Account Channels');
      expect(adapted.api, 'openai-completions');
      expect(adapted.baseUrl, 'http://127.0.0.1:43117/v1');
      expect(adapted.apiKey, 'local-tok-123');
      expect(adapted.models, [(id: 'muse', name: 'Muse'), (id: 'hark', name: 'Hark'), (id: 'cue', name: null)]);
      expect(adapted.headers, isEmpty);
    });

    test('adapter refuses a hand-built invalid draft instead of adapting it', () {
      const remote = AccountRouteDraft(
        name: accountRouteName,
        apiWire: accountRouteApiWire,
        baseUrl: 'https://api.example.com/v1',
        apiKey: 'local-tok-123',
        models: [AccountRouteModel(id: 'muse')],
      );
      expect(accountRouteDraftError(remote), contains('loopback'));
      expect(() => adaptAccountRouteDraft(remote, (d) => d), throwsArgumentError);
    });

    test('non-loopback host, wildcard, bad port/token/roles all refuse', () {
      AccountRouteDraft build({
        int port = 43117,
        String token = 'local-tok-123',
        Iterable<AccountModelRole> roles = _roles,
        String host = '127.0.0.1',
      }) => buildAccountRouteDraft(port: port, localToken: token, roles: roles, host: host);

      expect(() => build(host: 'api.example.com'), throwsArgumentError);
      expect(() => build(host: '192.168.1.5'), throwsArgumentError);
      expect(() => build(host: '0.0.0.0'), throwsArgumentError);
      expect(() => build(port: 0), throwsArgumentError);
      expect(() => build(port: 65536), throwsArgumentError);
      expect(() => build(token: ''), throwsArgumentError);
      expect(() => build(token: 'has space'), throwsArgumentError);
      expect(() => build(roles: const []), throwsArgumentError);
      expect(
        () => build(roles: const [AccountModelRole(id: 'muse', label: 'A'), AccountModelRole(id: 'muse', label: 'B')]),
        throwsArgumentError,
      );
      expect(() => build(roles: const [AccountModelRole(id: 'bad id', label: 'A')]), throwsArgumentError);
      expect(() => build(roles: const [AccountModelRole(id: '-lead', label: 'A')]), throwsArgumentError);
    });

    test('loopback host/baseUrl shapes', () {
      expect(isLoopbackHost('127.0.0.1'), isTrue);
      expect(isLoopbackHost('127.5.0.9'), isTrue);
      expect(isLoopbackHost('localhost'), isTrue);
      expect(isLoopbackHost('::1'), isTrue);
      expect(isLoopbackHost('128.0.0.1'), isFalse);
      expect(isLoopbackHost('127.0.0.999'), isFalse);
      expect(isLoopbackBaseUrl('http://127.0.0.1:43117/v1'), isTrue);
      expect(isLoopbackBaseUrl('http://[::1]:43117/v1'), isTrue);
      expect(isLoopbackBaseUrl('https://127.0.0.1:43117/v1'), isFalse);
      expect(isLoopbackBaseUrl('http://127.0.0.1/v1'), isFalse); // no port
      expect(isLoopbackBaseUrl('http://user@127.0.0.1:43117/v1'), isFalse);
      expect(isLoopbackBaseUrl('http://127.0.0.1:43117/v1?x=1'), isFalse);
      final v6 = buildAccountRouteDraft(port: 9, localToken: 't', roles: _roles, host: '::1');
      expect(v6.baseUrl, 'http://[::1]:9/v1');
    });

    test('draft error catches name/api/models/headers drift', () {
      AccountRouteDraft variant({
        String name = accountRouteName,
        String apiWire = accountRouteApiWire,
        List<AccountRouteModel> models = const [AccountRouteModel(id: 'muse')],
        Map<String, String> headers = const {},
      }) => AccountRouteDraft(
        name: name,
        apiWire: apiWire,
        baseUrl: 'http://127.0.0.1:43117/v1',
        apiKey: 'local-tok-123',
        models: models,
        headers: headers,
      );

      expect(accountRouteDraftError(variant()), isNull);
      expect(accountRouteDraftError(variant(name: 'Other')), isNotNull);
      expect(accountRouteDraftError(variant(apiWire: 'anthropic-messages')), isNotNull);
      expect(accountRouteDraftError(variant(models: const [])), isNotNull);
      expect(
        accountRouteDraftError(
          variant(models: const [AccountRouteModel(id: 'muse'), AccountRouteModel(id: 'muse')]),
        ),
        isNotNull,
      );
      // A smuggled Authorization header would duplicate/leak the key.
      expect(accountRouteDraftError(variant(headers: const {'Authorization': 'Bearer x'})), isNotNull);
    });
  });

  group('hive guards', () {
    test('isAccountAgentId: prefix namespace, relay suffix, fail-closed tail', () {
      expect(accountAgentId('muse'), 'account:muse');
      expect(isAccountAgentId('account:muse'), isTrue);
      expect(isAccountAgentId('account:muse@phone'), isTrue);
      expect(accountRoleIdOf('account:muse@phone'), 'muse');
      expect(isAccountAgentId('claude'), isFalse);
      expect(isAccountAgentId('codex'), isFalse);
      expect(isAccountAgentId('acp:agy'), isFalse); // different prefix, not account
      expect(isAccountAgentId('account:'), isFalse);
      expect(isAccountAgentId('account:bad id'), isFalse);
      expect(isAccountAgentId('accountx:muse'), isFalse);
      expect(isAccountAgentId(null), isFalse);
      expect(accountRoleIdOf('claude'), isNull);
      expect(() => accountAgentId('bad id'), throwsArgumentError);
    });

    test('defaults skip account ids, keep the rest in order', () {
      final defaults = <String, ({String? model, String? mode, String? effort})>{
        'claude': (model: 'opus', mode: null, effort: null),
        'account:muse': (model: 'muse', mode: 'bypassPermissions', effort: 'high'),
        'account:hark@phone': (model: 'hark', mode: null, effort: null),
        'codex': (model: null, mode: 'full-access', effort: null),
      };
      expect(shouldSkipHiveDefaults('account:muse'), isTrue);
      expect(shouldSkipHiveDefaults('claude'), isFalse);
      final filtered = filterHiveDefaults(defaults);
      expect(filtered.keys, ['claude', 'codex']);
      expect(filtered['claude']!.model, 'opus');
    });

    test('bypass never attaches to an account seat', () {
      expect(isHiveBypassMode('bypassPermissions'), isTrue);
      expect(isHiveBypassMode('full-access'), isTrue);
      expect(isHiveBypassMode('danger-full-access'), isTrue);
      expect(isHiveBypassMode('default'), isFalse);
      expect(shouldSkipHiveBypass('account:muse'), isTrue);
      expect(hiveBypassModeFor('account:muse', fallbackMode: 'bypassPermissions'), isNull);
      expect(hiveBypassModeFor('claude', fallbackMode: 'bypassPermissions'), 'bypassPermissions');
      expect(guardedHiveSeatMode('account:muse', 'bypassPermissions'), isNull);
      expect(guardedHiveSeatMode('account:muse', 'default'), isNull);
      expect(guardedHiveSeatMode('claude', 'default'), 'default');
    });

    test('eligibility is fail-closed and ordered, before any spec', () {
      HiveAccountEligibility check({
        String agentId = 'account:muse',
        bool route = true,
        bool channel = true,
        bool executor = true,
        Iterable<String> known = const ['muse', 'hark'],
        String? modelId,
      }) => checkAccountHiveEligibility(
        agentId: agentId,
        routeRegistered: route,
        channelEnabled: channel,
        executorReady: executor,
        knownModelIds: known,
        modelId: modelId,
      );

      expect(check().eligible, isTrue);
      expect(check(agentId: 'account:muse@phone').eligible, isTrue);
      expect(check(agentId: 'claude').reason, HiveAccountIneligibility.notAccountAgent);
      expect(check(route: false).reason, HiveAccountIneligibility.routeNotRegistered);
      expect(check(channel: false).reason, HiveAccountIneligibility.channelDisabled);
      expect(check(executor: false).reason, HiveAccountIneligibility.executorNotReady);
      expect(check(known: const ['hark']).reason, HiveAccountIneligibility.unknownModel);
      expect(check(modelId: 'nope').reason, HiveAccountIneligibility.unknownModel);
      expect(check(modelId: 'hark').eligible, isTrue);
      // Earliest failure wins, so the reported reason is the first fix.
      expect(check(route: false, channel: false).reason, HiveAccountIneligibility.routeNotRegistered);
    });

    test('member spec carries model+name, forces members payload, drops mode', () {
      final spec = buildAccountMemberSpec(
        role: _roles.first,
        routeRegistered: true,
        channelEnabled: true,
        executorReady: true,
        knownModelIds: _draft().modelIds,
        requestedMode: 'bypassPermissions',
        first: true,
      );
      expect(spec.agent, 'account:muse');
      expect(spec.name, 'Muse');
      expect(spec.model, 'muse');
      expect(spec.mode, isNull);
      expect(spec.effort, isNull);
      expect(spec.first, isTrue);
      expect(requiresMembersPayload(model: spec.model, name: spec.name), isTrue);
      expect(modelNameForceMembersPayloadNote, contains('members'));
      // Adapter shape mirrors RoomMemberSpec's fields.
      final adapted = ((HiveMemberSpecData d) => (agent: d.agent, name: d.name, model: d.model, mode: d.mode))(spec);
      expect(adapted, (agent: 'account:muse', name: 'Muse', model: 'muse', mode: null));
    });

    test('ineligible account throws instead of producing a spec', () {
      expect(
        () => buildAccountMemberSpec(
          role: _roles.first,
          routeRegistered: false,
          channelEnabled: true,
          executorReady: true,
          knownModelIds: const ['muse'],
        ),
        throwsStateError,
      );
      expect(
        () => buildAccountMemberSpec(
          role: _roles.first,
          routeRegistered: true,
          channelEnabled: true,
          executorReady: true,
          knownModelIds: const ['hark'],
        ),
        throwsStateError,
      );
    });

    test('requiresMembersPayload only when model or name is set', () {
      expect(requiresMembersPayload(), isFalse);
      expect(requiresMembersPayload(model: 'muse'), isTrue);
      expect(requiresMembersPayload(name: 'Muse'), isTrue);
      expect(requiresMembersPayload(model: ' ', name: ''), isFalse);
    });
  });
}
