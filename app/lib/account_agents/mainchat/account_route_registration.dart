// Slice 3: main-chat route registration data + hive guards for account
// channels (Muse / Hark / Cue / ... as model roles on par with the built-in
// DeepSeek/OpenAI routes).
//
// Deliberately import-free: this file must not import the hot state files
// (`state/providers_state.dart` for ProviderDraft, `state/hive_state.dart`
// for the hive surface) — those are edited by other slices and importing
// them here risks a cycle (providers_state -> models/settings state, and
// hive_state already reaches account-adjacent state). Instead this file
// defines its own ProviderDraft-compatible record plus a generic adapter
// function type; the integration slice supplies the one-line adapter that
// turns [AccountRouteDraft] into a real ProviderDraft / RoomMemberSpec:
//
//   ProviderDraft adapt(AccountRouteDraft d) => ProviderDraft(
//     name: d.name,
//     api: ProviderApi.fromWire(d.apiWire)!,
//     baseUrl: d.baseUrl,
//     apiKey: d.apiKey,
//     models: [for (final m in d.models) ProviderModelSpec(id: m.id, name: m.name)],
//     headers: d.headers,
//   );
//
// Security invariants held here, fail-closed:
//  * The route is loopback-only. A non-loopback host/baseUrl is refused at
//    build time and again by [accountRouteDraftError] before registration,
//    so the local token can never be pointed at a remote endpoint.
//  * `apiKey` is the local loopback token ONLY. There is no parameter for a
//    channel credential (cookie / session / provider key) anywhere in this
//    file, so one cannot leak into the provider profile, the credential
//    store, or a settings file by construction. Headers are an explicit
//    empty map (clears any stored map; no Authorization header is added —
//    the engine sends the key itself).
//  * The token is never rendered: [AccountRouteDraft.toString] redacts it.
//  * Hive: account agents never receive global new-chat defaults
//    (model/mode/effort keepDefaults) and never a bypass permission mode;
//    both are meaningless for a web-account channel and a synthetic bypass
//    would silently auto-approve. Eligibility is checked BEFORE a member
//    spec is built, and building one for an ineligible account throws.

/// Display name of the loopback provider route, exactly as registered.
/// ProviderDraft.effectiveName uses this verbatim; `providerSlug` of it is
/// `account-channels`, so `newProviderId` derives [accountRouteId].
const String accountRouteName = 'Account Channels';

/// Route id the registration slice should expect/use. Matches the engine's
/// route pattern (`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`).
const String accountRouteId = 'custom-account-channels';

/// Wire protocol of the local bridge: OpenAI chat-completions shape, i.e.
/// ProviderApi.openaiCompletions (`openai-completions`).
const String accountRouteApiWire = 'openai-completions';

/// Default path of the local bridge under the loopback origin. Kept as a
/// plain base path: providers_state.normalizeBaseUrl for
/// openaiCompletions only strips a trailing `/chat/completions`, so this
/// survives normalization unchanged.
const String accountRouteBasePath = '/v1';

/// One account channel exposed as a model role in the main chat / hive.
///
/// [id] is the model id the engine will send back to the loopback bridge
/// (and the tail of the hive agent id, see [accountAgentId]); it must be a
/// single whitespace-free token, mirroring providers_state.modelIdError.
/// [label] is the picker/seat display name.
class AccountModelRole {
  const AccountModelRole({required this.id, required this.label});

  final String id;
  final String label;

  /// Hive backend id for this role, e.g. `account:muse`.
  String get agentId => accountAgentId(id);

  @override
  bool operator ==(Object other) => other is AccountModelRole && other.id == id && other.label == label;

  @override
  int get hashCode => Object.hash(id, label);

  @override
  String toString() => 'AccountModelRole(id: $id, label: $label)';
}

/// One model entry of [AccountRouteDraft]; field-for-field the subset of
/// ProviderModelSpec this route needs (id + picker name). Context/output
/// sizing is left unset so the route defaults apply.
class AccountRouteModel {
  const AccountRouteModel({required this.id, this.name});

  final String id;
  final String? name;

  @override
  bool operator ==(Object other) => other is AccountRouteModel && other.id == id && other.name == name;

  @override
  int get hashCode => Object.hash(id, name);

  @override
  String toString() => 'AccountRouteModel(id: $id, name: $name)';
}

/// ProviderDraft-compatible registration data for the loopback route.
///
/// Mirrors ProviderDraft's fields one-to-one (name / api / baseUrl / apiKey
/// / models / headers) with `api` carried as its wire string so this file
/// needs no import. Convert with an [AccountRouteDraftAdapter].
class AccountRouteDraft {
  const AccountRouteDraft({
    required this.name,
    required this.apiWire,
    required this.baseUrl,
    required this.apiKey,
    required this.models,
    this.headers = const {},
  });

  /// Always [accountRouteName] for a draft from [buildAccountRouteDraft].
  final String name;

  /// Always [accountRouteApiWire]; ProviderApi.fromWire resolves it.
  final String apiWire;

  /// Normalized loopback base URL, e.g. `http://127.0.0.1:43117/v1`.
  final String baseUrl;

  /// The local loopback token ONLY — never a channel credential.
  final String apiKey;

  /// One entry per role, in role order, ids unique.
  final List<AccountRouteModel> models;

  /// Explicit empty map: clears any stored header map on re-register and
  /// adds no Authorization/User-Agent header of our own.
  final Map<String, String> headers;

  /// Model ids in registration order.
  List<String> get modelIds => [for (final m in models) m.id];

  @override
  String toString() =>
      'AccountRouteDraft(name: $name, apiWire: $apiWire, baseUrl: $baseUrl, '
      'apiKey: <redacted>, models: $models, headers: $headers)';
}

/// Adapter the integration slice supplies to turn [AccountRouteDraft] into
/// the real ProviderDraft (or any registration payload) without this file
/// importing providers_state. See the file header for the canonical body.
typedef AccountRouteDraftAdapter<T> = T Function(AccountRouteDraft draft);

/// Runs [adapter] over [draft] after re-validating it, so a hand-built or
/// stale draft cannot reach registration unchecked. Throws [ArgumentError]
/// with the [accountRouteDraftError] reason when invalid.
T adaptAccountRouteDraft<T>(AccountRouteDraft draft, AccountRouteDraftAdapter<T> adapter) {
  final error = accountRouteDraftError(draft);
  if (error != null) throw ArgumentError(error);
  return adapter(draft);
}

final RegExp _roleIdPattern = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

/// Whether [host] is a loopback literal/name: `localhost`, `::1`, or any
/// 127.0.0.0/8 address. `0.0.0.0` (wildcard) and LAN/public hosts are not.
bool isLoopbackHost(String host) {
  final h = host.trim().toLowerCase();
  if (h == 'localhost' || h == '::1' || h == '[::1]') return true;
  final parts = h.split('.');
  if (parts.length != 4 || parts.first != '127') return false;
  return parts.every((p) => p.isNotEmpty && p.length <= 3 && int.tryParse(p) != null && int.parse(p) <= 255);
}

/// Whether [baseUrl] is a plain-http loopback URL with an explicit port and
/// no query/fragment/userinfo — the only shape the account route may take.
/// (https on loopback is refused: the bridge is a local plain-http server,
/// and accepting https would mask a mis-pointed remote route.)
bool isLoopbackBaseUrl(String baseUrl) {
  final uri = Uri.tryParse(baseUrl.trim());
  if (uri == null) return false;
  return uri.scheme == 'http' &&
      isLoopbackHost(uri.host) &&
      uri.hasPort &&
      uri.port >= 1 &&
      uri.port <= 65535 &&
      uri.userInfo.isEmpty &&
      !uri.hasQuery &&
      !uri.hasFragment;
}

/// Why [draft] must not be registered, or null when it is registrable.
/// Re-checks every invariant [buildAccountRouteDraft] enforces, for drafts
/// that were built elsewhere, persisted, or went stale (e.g. the bridge
/// restarted on a new port — the caller rebuilds rather than reusing).
String? accountRouteDraftError(AccountRouteDraft draft) {
  if (draft.name != accountRouteName) return 'route name must be "$accountRouteName"';
  if (draft.apiWire != accountRouteApiWire) return 'route api must be $accountRouteApiWire';
  if (!isLoopbackBaseUrl(draft.baseUrl)) return 'route baseUrl must be loopback http with a port';
  if (_localTokenError(draft.apiKey) != null) return 'route apiKey must be the non-empty local token';
  if (draft.models.isEmpty) return 'route must declare at least one model role';
  final seen = <String>{};
  for (final model in draft.models) {
    if (!_roleIdPattern.hasMatch(model.id)) return 'invalid model role id: ${model.id}';
    if (!seen.add(model.id)) return 'duplicate model role id: ${model.id}';
  }
  if (draft.headers.isNotEmpty) return 'route headers must be empty (key travels as apiKey only)';
  return null;
}

/// Local-token shape check, mirroring providers_state.providerKeyError's
/// printable-ASCII rule so the engine accepts the key as-is.
String? _localTokenError(String token) {
  if (token.isEmpty) return 'local token is empty';
  if (!RegExp(r'^[\x21-\x7E]+$').hasMatch(token)) return 'local token must be printable ASCII, no whitespace';
  return null;
}

/// Builds the registration draft for the loopback account-channels route.
///
/// [port] is the local bridge's bound port, [localToken] the per-boot token
/// the bridge checks — that token, and nothing else, becomes `apiKey`.
/// [roles] become the route's models in order (label as picker name).
/// Throws [ArgumentError] on a non-loopback [host], bad port/token, empty
/// or duplicate/invalid roles: registration data is never half-built.
AccountRouteDraft buildAccountRouteDraft({
  required int port,
  required String localToken,
  required Iterable<AccountModelRole> roles,
  String host = '127.0.0.1',
  String basePath = accountRouteBasePath,
}) {
  if (!isLoopbackHost(host)) throw ArgumentError('account route host must be loopback: $host');
  if (port < 1 || port > 65535) throw ArgumentError('account route port out of range: $port');
  final tokenError = _localTokenError(localToken);
  if (tokenError != null) throw ArgumentError(tokenError);
  final path = basePath.trim();
  if (path.isNotEmpty && (!path.startsWith('/') || path.contains(RegExp(r'[\s?#]')) || path.endsWith('/'))) {
    throw ArgumentError('account route basePath must be a clean absolute path: $basePath');
  }
  final models = <AccountRouteModel>[];
  final seen = <String>{};
  for (final role in roles) {
    if (!_roleIdPattern.hasMatch(role.id)) throw ArgumentError('invalid model role id: ${role.id}');
    if (!seen.add(role.id)) throw ArgumentError('duplicate model role id: ${role.id}');
    final label = role.label.trim();
    models.add(AccountRouteModel(id: role.id, name: label.isEmpty ? null : label));
  }
  if (models.isEmpty) throw ArgumentError('account route needs at least one model role');
  final authority = host.contains(':') && !host.startsWith('[') ? '[$host]' : host.trim().toLowerCase();
  final draft = AccountRouteDraft(
    name: accountRouteName,
    apiWire: accountRouteApiWire,
    baseUrl: 'http://$authority:$port$path',
    apiKey: localToken,
    models: List.unmodifiable(models),
    headers: const {},
  );
  final error = accountRouteDraftError(draft);
  if (error != null) throw ArgumentError(error);
  return draft;
}

// ── Hive guards ──────────────────────────────────────────────────────────────
//
// Account channels join hive dispatch as seats whose backend id is
// `account:<roleId>` (optionally `<agent>@<host>` once relayed, the shape
// RoomMemberSpec.agent already documents). The guards below are what the
// hive integration slice calls so account seats never inherit behaviour
// that only makes sense for a real local backend (claude/codex/dsh):
// global new-chat defaults and bypass permission modes.

/// Namespace prefix of every account-channel hive agent id. The colon keeps
/// it disjoint from built-in backend ids (`claude`, `codex`, `dsh`,
/// `acp:agy` — note `acp:` is a different prefix and is NOT an account id).
const String accountAgentIdPrefix = 'account:';

/// Hive agent id for a role/channel id: `muse` -> `account:muse`.
/// Throws [ArgumentError] on an id that could not be a role id.
String accountAgentId(String roleId) {
  if (!_roleIdPattern.hasMatch(roleId)) throw ArgumentError('invalid account role id: $roleId');
  return '$accountAgentIdPrefix$roleId';
}

/// The bare agent id with any relay `@host` suffix removed. Account role ids
/// cannot contain `@`, so the first `@` starts the host part.
String accountAgentBaseId(String agentId) {
  final at = agentId.indexOf('@');
  return at < 0 ? agentId : agentId.substring(0, at);
}

/// Whether [agentId] names an account-channel agent, with or without a
/// relay `@host` suffix. Fail-closed: a bare `account:` prefix with an
/// empty/invalid tail is not an account agent (and not a valid seat either;
/// eligibility below refuses it separately via the known-roles check).
bool isAccountAgentId(String? agentId) {
  if (agentId == null) return false;
  final base = accountAgentBaseId(agentId.trim());
  if (!base.startsWith(accountAgentIdPrefix)) return false;
  return _roleIdPattern.hasMatch(base.substring(accountAgentIdPrefix.length));
}

/// Role id inside an account agent id (`account:muse@phone` -> `muse`),
/// or null when [agentId] is not an account agent id.
String? accountRoleIdOf(String? agentId) =>
    isAccountAgentId(agentId) ? accountAgentBaseId(agentId!.trim()).substring(accountAgentIdPrefix.length) : null;

/// Whether [model] names an account-channel role, in any shape a seat or
/// session may carry it: the bare role id (`account:muse:acct-1`), or a
/// route-qualified id (`custom-account-channels/account:muse:acct-1`).
/// A generic backend seat (e.g. `dsh`) whose model is an account role is
/// an account seat for guard purposes even though its agent id is not.
bool isAccountModelId(String? model) {
  if (model == null) return false;
  final m = model.trim();
  if (m.startsWith(accountAgentIdPrefix)) {
    return _roleIdPattern.hasMatch(m.substring(accountAgentIdPrefix.length));
  }
  final slash = m.indexOf('/');
  if (slash <= 0) return false;
  final route = m.substring(0, slash);
  final tail = m.substring(slash + 1);
  return isAccountRouteId(route) ||
      (tail.startsWith(accountAgentIdPrefix) && _roleIdPattern.hasMatch(tail.substring(accountAgentIdPrefix.length)));
}

/// Whether [route] is the account-channels route (by id or display name).
bool isAccountRouteId(String? route) {
  if (route == null) return false;
  final r = route.trim();
  return r == accountRouteId || r == accountRouteName;
}

/// The one guard predicate: a seat is an account seat if ANY of its agent
/// id, its model, or its route says so. Judging by agent id alone missed
/// generic-backend seats seated on the account route/model.
bool isAccountSeat({String? agentId, String? model, String? route}) =>
    isAccountAgentId(agentId) || isAccountModelId(model) || isAccountRouteId(route);

/// Global new-chat defaults (hive_state's keepDefaults: per-agent
/// model/mode/effort picks) must skip account agents: their model is fixed
/// by the seat's role and they have no permission mode or effort knob, so
/// pushing defaults for them would at best be noise and at worst re-point
/// the seat at a model the bridge does not serve. [model]/[route] cover
/// generic-backend seats whose default model is an account role.
bool shouldSkipHiveDefaults(String agentId, {String? model, String? route}) =>
    isAccountSeat(agentId: agentId, model: model, route: route);

/// [defaults] with every account-agent entry removed — the map the hive
/// defaults provider should hand to keepDefaults. Non-account entries pass
/// through untouched and in order. When [modelOf] is given, entries whose
/// picked model is an account role are removed too, whatever the agent id.
Map<String, T> filterHiveDefaults<T>(Map<String, T> defaults, {String? Function(T value)? modelOf}) => {
  for (final entry in defaults.entries)
    if (!shouldSkipHiveDefaults(entry.key, model: modelOf?.call(entry.value))) entry.key: entry.value,
};

/// Bypass permission modes (agent_settings_state.agentModeIsBypass's set).
/// Kept as literals here to stay import-free; keep in sync with that list.
const Set<String> hiveBypassModes = {'bypassPermissions', 'full-access', 'danger-full-access'};

/// Whether [mode] is a bypass (skip-permission-prompts) mode.
bool isHiveBypassMode(String? mode) => mode != null && hiveBypassModes.contains(mode);

/// Bypass escalation must skip account agents entirely: there is no local
/// tool-permission surface behind a web-account channel, and a synthetic
/// host-side auto-approval for one would approve asks nobody reviewed.
bool shouldSkipHiveBypass(String agentId, {String? model, String? route}) =>
    isAccountSeat(agentId: agentId, model: model, route: route);

/// The bypass mode to escalate [agentId] to, or null when escalation must
/// not happen. For non-account agents this returns [fallbackMode] (what
/// agentBypassModeFor computed); for account agents always null, whatever
/// the fallback says. [model]/[route] catch generic-backend seats seated
/// on an account role/route.
String? hiveBypassModeFor(String agentId, {required String fallbackMode, String? model, String? route}) =>
    shouldSkipHiveBypass(agentId, model: model, route: route) ? null : fallbackMode;

/// The permission mode a seat may actually be given: account seats get no
/// mode at all (null — the field is omitted from the spec), so neither a
/// bypass mode nor a stored default mode can attach to them. Non-account
/// seats keep [requestedMode] unchanged.
String? guardedHiveSeatMode(String agentId, String? requestedMode, {String? model, String? route}) =>
    isAccountSeat(agentId: agentId, model: model, route: route) ? null : requestedMode;

/// Why an account seat may not be built, or [eligible] when it may.
enum HiveAccountIneligibility {
  eligible,
  notAccountAgent,
  routeNotRegistered,
  channelDisabled,
  executorNotReady,
  unknownModel,
}

/// Result of [checkAccountHiveEligibility]: check BEFORE building a member
/// spec, so an ineligible account never produces a seat the host would
/// accept and then fail (or worse, silently route elsewhere).
class HiveAccountEligibility {
  const HiveAccountEligibility(this.reason);

  final HiveAccountIneligibility reason;

  bool get eligible => reason == HiveAccountIneligibility.eligible;

  @override
  String toString() => 'HiveAccountEligibility(${reason.name})';
}

/// Fail-closed eligibility for seating an account agent in a hive room.
///
/// All of these must hold: [agentId] is an account agent id, the
/// 'Account Channels' route is currently registered ([routeRegistered] —
/// bridge up and profile written), the channel's gate switch is on
/// ([channelEnabled]), its send executor is verified ready
/// ([executorReady]), and the seat's model is one the route actually
/// serves ([modelId] in [knownModelIds], defaulting to the role id inside
/// [agentId]). Any unknown/false input refuses, in the order above.
HiveAccountEligibility checkAccountHiveEligibility({
  required String agentId,
  required bool routeRegistered,
  required bool channelEnabled,
  required bool executorReady,
  required Iterable<String> knownModelIds,
  String? modelId,
}) {
  if (!isAccountAgentId(agentId)) {
    return const HiveAccountEligibility(HiveAccountIneligibility.notAccountAgent);
  }
  if (!routeRegistered) return const HiveAccountEligibility(HiveAccountIneligibility.routeNotRegistered);
  if (!channelEnabled) return const HiveAccountEligibility(HiveAccountIneligibility.channelDisabled);
  if (!executorReady) return const HiveAccountEligibility(HiveAccountIneligibility.executorNotReady);
  final model = (modelId == null || modelId.trim().isEmpty) ? accountRoleIdOf(agentId)! : modelId.trim();
  if (!knownModelIds.contains(model)) {
    return const HiveAccountEligibility(HiveAccountIneligibility.unknownModel);
  }
  return const HiveAccountEligibility(HiveAccountIneligibility.eligible);
}

/// Note for the hive integration slice, also enforced by
/// [requiresMembersPayload]: a seat's model and display name can ONLY ride
/// the structured `members` payload (RoomMemberSpec). The legacy openRoom
/// shape — `agents: [...]` plus per-agent `modes`/`folders` maps — has no
/// per-seat model or name field, so opening a room with an account seat
/// through the legacy lists would drop its model/name and the host would
/// seat it with defaults. Account seats therefore force the members
/// payload, always carrying both model and name explicitly.
const String modelNameForceMembersPayloadNote =
    'Account seats carry model+name per seat; that forces the structured '
    'members payload (RoomMemberSpec) — the legacy agents/modes lists '
    'cannot express per-seat model or name and would drop both.';

/// Whether seating with this [model]/[name] forces the structured members
/// payload instead of the legacy agents list. True whenever either is set;
/// for account seats both are always set (see [buildAccountMemberSpec]).
bool requiresMembersPayload({String? model, String? name}) =>
    (model != null && model.trim().isNotEmpty) || (name != null && name.trim().isNotEmpty);

/// RoomMemberSpec-compatible seat data (agent/name/model/mode/effort/first),
/// defined locally for the same import-free reason as [AccountRouteDraft].
/// Convert with a [HiveMemberSpecAdapter]; `cwd`/`session` are left to the
/// adapter's defaults (an account seat has neither).
typedef HiveMemberSpecData = ({String agent, String? name, String? model, String? mode, String? effort, bool first});

/// Adapter the integration slice supplies to turn [HiveMemberSpecData] into
/// the real RoomMemberSpec without this file importing dsh_client:
///
///   RoomMemberSpec adapt(HiveMemberSpecData d) => RoomMemberSpec(
///     agent: d.agent, name: d.name, model: d.model,
///     mode: d.mode, effort: d.effort, first: d.first,
///   );
typedef HiveMemberSpecAdapter<T> = T Function(HiveMemberSpecData spec);

/// Builds the member spec for an account seat, eligibility first.
///
/// Runs [checkAccountHiveEligibility] before constructing anything and
/// throws [StateError] when ineligible — a spec for an account that cannot
/// actually serve must never reach openRoom/addSeat. The spec always
/// carries the seat's [name] (role label) and [model] explicitly, which per
/// [modelNameForceMembersPayloadNote] forces the members payload; [mode]
/// and [effort] are forced null (no permission mode, no effort knob — see
/// [guardedHiveSeatMode]), whatever the caller asked for.
HiveMemberSpecData buildAccountMemberSpec({
  required AccountModelRole role,
  required bool routeRegistered,
  required bool channelEnabled,
  required bool executorReady,
  required Iterable<String> knownModelIds,
  String? modelId,
  String? requestedMode,
  bool first = false,
}) {
  final agent = role.agentId;
  final eligibility = checkAccountHiveEligibility(
    agentId: agent,
    routeRegistered: routeRegistered,
    channelEnabled: channelEnabled,
    executorReady: executorReady,
    knownModelIds: knownModelIds,
    modelId: modelId,
  );
  if (!eligibility.eligible) {
    throw StateError('account seat $agent is not eligible: ${eligibility.reason.name}');
  }
  final model = (modelId == null || modelId.trim().isEmpty) ? role.id : modelId.trim();
  final name = role.label.trim().isEmpty ? role.id : role.label.trim();
  // Model+name are always set here, so this seat forces the members
  // payload; assert the invariant rather than trusting the construction.
  assert(requiresMembersPayload(model: model, name: name), modelNameForceMembersPayloadNote);
  return (
    agent: agent,
    name: name,
    model: model,
    mode: guardedHiveSeatMode(agent, requestedMode),
    effort: null,
    first: first,
  );
}
