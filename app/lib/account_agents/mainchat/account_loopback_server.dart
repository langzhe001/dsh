/// Loopback-only OpenAI-compatible endpoint for account-agent roles.
///
/// This exposes the account channels to the in-app main chat / hive
/// dispatcher as if they were ordinary OpenAI models:
///
/// * `GET  /v1/models`           — the role catalog, OpenAI list shape.
/// * `POST /v1/chat/completions` — JSON, or SSE with the whole answer in
///   a single content delta when `stream: true`.
///
/// Security invariants, all enforced here rather than by the caller:
///
/// * The socket binds [InternetAddress.loopbackIPv4] only. There is
///   deliberately no host parameter, so this can never be widened to a
///   LAN/public interface by configuration. Each request's remote
///   address is additionally required to be loopback (defence in depth).
/// * Every request must carry `Authorization: Bearer <token>`. The token
///   is compared in constant time and is never logged, echoed in an
///   error, or included in any `toString`.
/// * A gate callback is consulted on every request and defaults to
///   deny: constructing the server without a gate serves nothing.
///   A gate that throws also denies (fail closed).
/// * Request bodies are capped while streaming, before buffering.
/// * `tools` / `tool_choice` / legacy `functions` / message
///   `tool_calls`, and image (or other non-text) content parts, are
///   rejected: account channels are text-in/text-out roles, and silently
///   dropping tools or images would fake capabilities they do not have.
/// * Nothing is logged anywhere in this file: no credentials, prompts,
///   answers, headers, or exception text (handler/catalog errors are
///   reported to the client as generic OpenAI-shaped errors).
///
/// The actual work is injected: [AccountLoopbackHandler] receives the
/// role id (the request's `model`) and a flattened text prompt and
/// returns the answer text; [AccountLoopbackCatalog] supplies the roles
/// currently on offer. The request-handling core ([handle]) is pure
/// with respect to sockets — it maps an [AccountLoopbackRequest] to an
/// [AccountLoopbackResponse] — so it can be unit-tested without binding
/// a port; [start]/[stop] are a thin `dart:io` shell around it.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

/// Produces the answer for [roleId] given a flattened text [prompt].
///
/// A single-message request passes that message's text verbatim; a
/// multi-message request is flattened as `role: text` blocks separated
/// by blank lines, in request order. Throwing is safe: the client sees
/// a generic `handler_error`, never the exception text.
typedef AccountLoopbackHandler = FutureOr<String> Function(
  String roleId,
  String prompt,
);

/// Supplies the roles currently on offer, consulted fresh on every
/// request (both for `GET /v1/models` and to validate `model`), so
/// roles can appear/disappear without restarting the server.
typedef AccountLoopbackCatalog = FutureOr<List<AccountLoopbackModel>>
    Function();

/// Per-request permission check. Returning `false` — or throwing —
/// denies the request. When omitted, every request is denied.
typedef AccountLoopbackGate = FutureOr<bool> Function();

/// One role in the catalog, presented as an OpenAI model whose `id`
/// is the role id clients pass back as `model`.
class AccountLoopbackModel {
  const AccountLoopbackModel({
    required this.id,
    this.ownedBy = 'account-agents',
    this.created,
  });

  /// Role id, e.g. `muse` or `xiaodou`. Must be non-empty to be listed.
  final String id;

  /// OpenAI `owned_by` value.
  final String ownedBy;

  /// OpenAI `created` epoch seconds; defaults to the server clock.
  final int? created;

  Map<String, Object?> toJson({required int fallbackCreated}) {
    return <String, Object?>{
      'id': id,
      'object': 'model',
      'created': created ?? fallbackCreated,
      'owned_by': ownedBy,
    };
  }

  @override
  bool operator ==(Object other) =>
      other is AccountLoopbackModel &&
      other.id == id &&
      other.ownedBy == ownedBy &&
      other.created == created;

  @override
  int get hashCode => Object.hash(id, ownedBy, created);

  @override
  String toString() => 'AccountLoopbackModel($id)';
}

/// A socket-free view of one HTTP request, for [AccountLoopbackServer.handle].
class AccountLoopbackRequest {
  const AccountLoopbackRequest({
    required this.method,
    required this.uri,
    this.headers = const <String, String>{},
    this.bodyBytes = const <int>[],
    this.remoteIsLoopback = false,
  });

  final String method;
  final Uri uri;

  /// Header names are matched case-insensitively.
  final Map<String, String> headers;
  final List<int> bodyBytes;

  /// Whether the peer address is loopback. Defaults to `false`
  /// (deny) so a hand-built request must opt in explicitly; the
  /// socket layer always passes the real peer check.
  final bool remoteIsLoopback;

  String? header(String name) {
    final wanted = name.toLowerCase();
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == wanted) return entry.value;
    }
    return null;
  }

  /// Method and path only: never headers, body, or query string,
  /// any of which could carry a credential.
  @override
  String toString() => 'AccountLoopbackRequest($method ${uri.path})';
}

/// A socket-free HTTP response produced by [AccountLoopbackServer.handle].
class AccountLoopbackResponse {
  AccountLoopbackResponse({
    required this.statusCode,
    required Map<String, String> headers,
    required List<int> bodyBytes,
  })  : headers = Map<String, String>.unmodifiable(headers),
        bodyBytes = Uint8List.fromList(bodyBytes);

  factory AccountLoopbackResponse.json(
    int statusCode,
    Object? payload, {
    Map<String, String> headers = const <String, String>{},
  }) {
    return AccountLoopbackResponse(
      statusCode: statusCode,
      headers: <String, String>{
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        ...headers,
      },
      bodyBytes: utf8.encode(jsonEncode(payload)),
    );
  }

  /// OpenAI error shape: `{"error": {message, type, param, code}}`.
  factory AccountLoopbackResponse.error({
    required int statusCode,
    required String message,
    required String type,
    required String code,
    String? param,
    Map<String, String> headers = const <String, String>{},
  }) {
    return AccountLoopbackResponse.json(
      statusCode,
      <String, Object?>{
        'error': <String, Object?>{
          'message': message,
          'type': type,
          'param': param,
          'code': code,
        },
      },
      headers: headers,
    );
  }

  final int statusCode;
  final Map<String, String> headers;
  final Uint8List bodyBytes;

  String get body => utf8.decode(bodyBytes);
  String? get contentType => headers['content-type'];

  @override
  String toString() =>
      'AccountLoopbackResponse($statusCode, ${bodyBytes.length} bytes)';
}

/// Safe, client-visible handler failure: only [code]/[message] reach the
/// client. Used e.g. for approval_required so the id is not swallowed.
class AccountLoopbackHandlerException implements Exception {
  const AccountLoopbackHandlerException(this.code, this.message);
  final String code;
  final String message;
}

/// The loopback OpenAI endpoint. See the library doc for invariants.
class AccountLoopbackServer {
  AccountLoopbackServer({
    required String bearerToken,
    required AccountLoopbackHandler handler,
    required AccountLoopbackCatalog catalog,
    AccountLoopbackGate? gate,
    this.maxBodyBytes = defaultMaxBodyBytes,
    this.bodyReadTimeout = const Duration(seconds: 30),
    this.handlerTimeout,
    DateTime Function()? now,
    String Function()? idGenerator,
  })  : _bearerToken = bearerToken,
        _handler = handler,
        _catalog = catalog,
        _gate = gate ?? _denyAll,
        _now = now ?? DateTime.now,
        _idGenerator = idGenerator {
    if (bearerToken.isEmpty ||
        bearerToken.contains(RegExp(r'\s')) ||
        bearerToken.codeUnits.any((unit) => unit < 0x20 || unit == 0x7f)) {
      throw ArgumentError.value(
        '<redacted>',
        'bearerToken',
        'must be non-empty and contain no whitespace or control characters',
      );
    }
    if (maxBodyBytes <= 0) {
      throw ArgumentError.value(maxBodyBytes, 'maxBodyBytes', 'must be > 0');
    }
    if (bodyReadTimeout != null && bodyReadTimeout! <= Duration.zero) {
      throw ArgumentError.value(
        bodyReadTimeout,
        'bodyReadTimeout',
        'must be positive or null',
      );
    }
    if (handlerTimeout != null && handlerTimeout! <= Duration.zero) {
      throw ArgumentError.value(
        handlerTimeout,
        'handlerTimeout',
        'must be positive or null',
      );
    }
  }

  /// Convenience constructor when the catalog is just a list of role
  /// ids, consulted fresh on every request like [AccountLoopbackCatalog].
  AccountLoopbackServer.withRoleIds({
    required String bearerToken,
    required AccountLoopbackHandler handler,
    required FutureOr<List<String>> Function() roleIds,
    String ownedBy = 'account-agents',
    AccountLoopbackGate? gate,
    int maxBodyBytes = defaultMaxBodyBytes,
    Duration? bodyReadTimeout = const Duration(seconds: 30),
    Duration? handlerTimeout,
    DateTime Function()? now,
    String Function()? idGenerator,
  }) : this(
          bearerToken: bearerToken,
          handler: handler,
          catalog: () async => <AccountLoopbackModel>[
            for (final id in await roleIds())
              AccountLoopbackModel(id: id, ownedBy: ownedBy),
          ],
          gate: gate,
          maxBodyBytes: maxBodyBytes,
          bodyReadTimeout: bodyReadTimeout,
          handlerTimeout: handlerTimeout,
          now: now,
          idGenerator: idGenerator,
        );

  /// Default request-body cap: 1 MiB, ample for a flattened prompt
  /// history while bounding what an unauthenticated peer can make us
  /// buffer on loopback.
  static const int defaultMaxBodyBytes = 1024 * 1024;

  static const String modelsPath = '/v1/models';
  static const String chatCompletionsPath = '/v1/chat/completions';

  static const Set<String> _roles = <String>{
    'system',
    'developer',
    'user',
    'assistant',
  };

  static bool _denyAll() => false;

  final String _bearerToken;
  final AccountLoopbackHandler _handler;
  final AccountLoopbackCatalog _catalog;
  final AccountLoopbackGate _gate;
  final DateTime Function() _now;
  final String Function()? _idGenerator;

  /// Maximum accepted request-body size in bytes.
  final int maxBodyBytes;

  /// Idle timeout while streaming a request body off the socket;
  /// `null` waits indefinitely. Does not apply to [handle].
  final Duration? bodyReadTimeout;

  /// Optional cap on how long the handler may take before the client
  /// gets `504 handler_timeout`. The handler itself keeps running;
  /// cancelling account-channel work is the handler's own concern.
  /// `null` (default) waits as long as the channel takes.
  final Duration? handlerTimeout;

  HttpServer? _server;
  StreamSubscription<HttpRequest>? _subscription;
  Future<Uri>? _starting;
  int _idCounter = 0;
  int _inFlight = 0;
  static const int maxConcurrent = 8;

  bool get isRunning => _server != null;
  int? get port => _server?.port;
  InternetAddress? get boundAddress => _server?.address;

  /// `http://127.0.0.1:<port>` while running, else `null`.
  Uri? get uri {
    final boundPort = port;
    if (boundPort == null) return null;
    return Uri(scheme: 'http', host: '127.0.0.1', port: boundPort);
  }

  /// Binds 127.0.0.1:[port] (`0` = ephemeral, the default) and starts
  /// serving. Calling again while running returns the existing [uri],
  /// unless a different explicit [port] is requested.
  Future<Uri> start({int port = 0}) async {
    if (port < 0 || port > 65535) {
      throw ArgumentError.value(port, 'port', 'must be in 0..65535');
    }
    final running = uri;
    if (running != null) {
      if (port != 0 && port != running.port) {
        throw StateError(
          'already running on port ${running.port}; stop() before rebinding',
        );
      }
      return running;
    }
    final starting = _starting ??= _start(port);
    try {
      return await starting;
    } finally {
      if (identical(_starting, starting)) _starting = null;
    }
  }

  Future<Uri> _start(int port) async {
    // Loopback only, by construction: no host parameter exists.
    final server = await HttpServer.bind(
      InternetAddress.loopbackIPv4,
      port,
      shared: false,
    );
    server.serverHeader = null;
    _server = server;
    _subscription = server.listen(
      (request) => unawaited(_serve(request)),
      // Swallow socket-level errors without logging anything about
      // the peer or the request.
      onError: (Object _) {},
    );
    return uri!;
  }

  /// Stops serving and releases the port. Idempotent; the server can
  /// be started again afterwards. With `force: false` (default) this
  /// waits for in-flight requests and idle keep-alive connections;
  /// pass `force: true` to drop them immediately.
  Future<void> stop({bool force = false}) async {
    final starting = _starting;
    if (starting != null) {
      try {
        await starting;
      } catch (_) {
        // A failed start leaves nothing to stop.
      }
    }
    final server = _server;
    final subscription = _subscription;
    _server = null;
    _subscription = null;
    await subscription?.cancel();
    await server?.close(force: force);
  }

  /// Pure request core: maps one request to one response, enforcing
  /// loopback peer, bearer auth, the per-request gate, routing, body
  /// cap, and tools/images rejection. The socket layer is a shell
  /// around this; tests can drive it directly without binding a port.
  Future<AccountLoopbackResponse> handle(
    AccountLoopbackRequest request,
  ) async {
    if (!request.remoteIsLoopback) {
      return _error(
        403,
        message: 'This endpoint only accepts loopback connections.',
        type: 'permission_error',
        code: 'loopback_only',
      );
    }
    if (!_isAuthorized(request)) {
      return _error(
        401,
        message: 'Missing or invalid bearer token.',
        type: 'authentication_error',
        code: 'invalid_api_key',
        headers: const <String, String>{'www-authenticate': 'Bearer'},
      );
    }
    bool allowed;
    try {
      allowed = await _gate();
    } catch (_) {
      allowed = false; // Fail closed; never surface the gate's error.
    }
    if (!allowed) {
      return _error(
        403,
        message: 'The account-channel gate is closed.',
        type: 'permission_error',
        code: 'gate_denied',
      );
    }

    var path = request.uri.path;
    while (path.length > 1 && path.endsWith('/')) {
      path = path.substring(0, path.length - 1);
    }
    final method = request.method.toUpperCase();
    switch (path) {
      case modelsPath:
        if (method != 'GET') return _methodNotAllowed('GET');
        return _models();
      case chatCompletionsPath:
        if (method != 'POST') return _methodNotAllowed('POST');
        return _chatCompletion(request);
      default:
        return _error(
          404,
          message: 'Unknown endpoint.',
          type: 'invalid_request_error',
          code: 'not_found',
        );
    }
  }

  /// Constant-time string equality over UTF-8 bytes: the loop always
  /// runs to the longer length and accumulates differences, so timing
  /// reveals neither the matching prefix nor (beyond total work) the
  /// expected length.
  static bool constantTimeEquals(String a, String b) {
    final aBytes = utf8.encode(a);
    final bBytes = utf8.encode(b);
    var diff = aBytes.length ^ bBytes.length;
    final length = max(aBytes.length, bBytes.length);
    for (var i = 0; i < length; i++) {
      final aByte = i < aBytes.length ? aBytes[i] : 0;
      final bByte = i < bBytes.length ? bBytes[i] : 0;
      diff |= aByte ^ bByte;
    }
    return diff == 0;
  }

  bool _isAuthorized(AccountLoopbackRequest request) {
    final header = request.header('authorization') ?? '';
    final separator = header.indexOf(' ');
    final scheme =
        separator < 0 ? '' : header.substring(0, separator).toLowerCase();
    final presented =
        separator < 0 ? '' : header.substring(separator + 1).trim();
    // Compare even when the scheme is wrong, so the token check is
    // not short-circuited into a timing signal.
    final tokenMatches = constantTimeEquals(presented, _bearerToken);
    return scheme == 'bearer' && tokenMatches;
  }

  Future<AccountLoopbackResponse> _models() async {
    final catalog = await _loadCatalog();
    if (catalog == null) return _catalogError();
    final created = _epochSeconds();
    return AccountLoopbackResponse.json(200, <String, Object?>{
      'object': 'list',
      'data': <Map<String, Object?>>[
        for (final model in catalog)
          model.toJson(fallbackCreated: created),
      ],
    });
  }

  Future<AccountLoopbackResponse> _chatCompletion(
    AccountLoopbackRequest request,
  ) async {
    if (request.bodyBytes.length > maxBodyBytes) {
      return _error(
        413,
        message: 'Request body exceeds the $maxBodyBytes-byte limit.',
        type: 'invalid_request_error',
        code: 'request_too_large',
      );
    }
    final contentType = request.header('content-type');
    final mediaType = contentType?.split(';').first.trim().toLowerCase();
    if (mediaType != 'application/json') {
      return _error(
        415,
        message: 'Content-Type must be application/json.',
        type: 'invalid_request_error',
        code: 'unsupported_media_type',
      );
    }

    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(request.bodyBytes));
    } on FormatException {
      return _invalid('Request body is not valid JSON.', code: 'invalid_json');
    }
    if (decoded is! Map<String, dynamic>) {
      return _invalid('Request body must be a JSON object.');
    }
    final root = decoded;

    final toolsRejection = _rejectTools(root);
    if (toolsRejection != null) return toolsRejection;

    final model = root['model'];
    if (model is! String || model.trim().isEmpty) {
      return _invalid(
        'model must be a non-empty string (the role id).',
        param: 'model',
      );
    }
    final streamValue = root['stream'];
    if (streamValue != null && streamValue is! bool) {
      return _invalid('stream must be a boolean.', param: 'stream');
    }
    final stream = streamValue == true;
    final n = root['n'];
    if (n != null && n != 1) {
      return _error(
        400,
        message: 'Only n=1 is supported.',
        type: 'invalid_request_error',
        code: 'unsupported_parameter',
        param: 'n',
      );
    }

    final parsed = _parseMessages(root['messages']);
    if (parsed.error != null) return parsed.error!;
    final messages = parsed.messages!;
    final prompt = messages.length == 1
        ? messages.single.text
        : messages.map((m) => '${m.role}: ${m.text}').join('\n\n');
    if (prompt.trim().isEmpty) {
      return _invalid('messages must contain some text.', param: 'messages');
    }

    final catalog = await _loadCatalog();
    if (catalog == null) return _catalogError();
    if (!catalog.any((entry) => entry.id == model)) {
      return _error(
        404,
        message: 'The requested model (role) is not available.',
        type: 'invalid_request_error',
        code: 'model_not_found',
        param: 'model',
      );
    }

    final String answer;
    try {
      final pending = Future<String>.sync(() => _handler(model, prompt));
      final timeout = handlerTimeout;
      answer = timeout == null ? await pending : await pending.timeout(timeout);
    } on TimeoutException {
      return _error(
        504,
        message: 'The account channel did not answer in time.',
        type: 'server_error',
        code: 'handler_timeout',
      );
    } on AccountLoopbackHandlerException catch (e) {
      return _error(409, message: e.message, type: 'server_error', code: e.code);
    } catch (_) {
      // Generic on purpose: the exception may embed credentials or
      // channel internals and must not reach the client or any log.
      return _error(
        502,
        message: 'The account channel failed to produce a response.',
        type: 'server_error',
        code: 'handler_error',
      );
    }

    final id = _nextId();
    final created = _epochSeconds();
    if (stream) return _sseResponse(id, created, model, answer);
    return AccountLoopbackResponse.json(200, <String, Object?>{
      'id': id,
      'object': 'chat.completion',
      'created': created,
      'model': model,
      'choices': <Map<String, Object?>>[
        <String, Object?>{
          'index': 0,
          'message': <String, Object?>{
            'role': 'assistant',
            'content': answer,
          },
          'finish_reason': 'stop',
        },
      ],
      // Token usage is not observable through account channels.
      'usage': <String, Object?>{
        'prompt_tokens': 0,
        'completion_tokens': 0,
        'total_tokens': 0,
      },
    });
  }

  /// Whole answer as one content delta, then the standard empty
  /// finish chunk and `[DONE]`. Account channels do not stream
  /// tokens, so this never pretends to.
  AccountLoopbackResponse _sseResponse(
    String id,
    int created,
    String model,
    String answer,
  ) {
    Map<String, Object?> chunk(
      Map<String, Object?> delta,
      String? finishReason,
    ) {
      return <String, Object?>{
        'id': id,
        'object': 'chat.completion.chunk',
        'created': created,
        'model': model,
        'choices': <Map<String, Object?>>[
          <String, Object?>{
            'index': 0,
            'delta': delta,
            'finish_reason': finishReason,
          },
        ],
      };
    }

    final body = StringBuffer()
      ..write(
        'data: ${jsonEncode(chunk(<String, Object?>{
              'role': 'assistant',
              'content': answer,
            }, null))}\n\n',
      )
      ..write(
        'data: ${jsonEncode(chunk(const <String, Object?>{}, 'stop'))}\n\n',
      )
      ..write('data: [DONE]\n\n');
    return AccountLoopbackResponse(
      statusCode: 200,
      headers: const <String, String>{
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-store',
        'x-content-type-options': 'nosniff',
        'x-accel-buffering': 'no',
      },
      bodyBytes: utf8.encode(body.toString()),
    );
  }

  /// Loads and sanitises the catalog: empty ids dropped, duplicates
  /// removed keeping first occurrence. `null` means the catalog
  /// callback threw (reported generically, never logged).
  Future<List<AccountLoopbackModel>?> _loadCatalog() async {
    final List<AccountLoopbackModel> raw;
    try {
      raw = await _catalog();
    } catch (_) {
      return null;
    }
    final seen = <String>{};
    return <AccountLoopbackModel>[
      for (final model in raw)
        if (model.id.trim().isNotEmpty && seen.add(model.id)) model,
    ];
  }

  AccountLoopbackResponse? _rejectTools(Map<String, dynamic> root) {
    for (final key in const <String>[
      'tools',
      'tool_choice',
      'functions',
      'function_call',
    ]) {
      final value = root[key];
      if (value == null || value == 'none') continue;
      if (value is List && value.isEmpty) continue;
      if (value is Map && value.isEmpty) continue;
      return _error(
        400,
        message: 'Tool calling is not supported by account-channel roles.',
        type: 'invalid_request_error',
        code: 'tools_not_supported',
        param: key,
      );
    }
    return null;
  }

  _ParsedMessages _parseMessages(Object? raw) {
    if (raw is! List || raw.isEmpty) {
      return _ParsedMessages.failure(
        _invalid('messages must be a non-empty array.', param: 'messages'),
      );
    }
    final messages = <_ParsedMessage>[];
    for (final entry in raw) {
      if (entry is! Map) {
        return _ParsedMessages.failure(
          _invalid('Each message must be an object.', param: 'messages'),
        );
      }
      final message = entry.cast<String, dynamic>();
      for (final key in const <String>['tool_calls', 'function_call']) {
        final value = message[key];
        if (value != null && !(value is List && value.isEmpty)) {
          return _ParsedMessages.failure(
            _error(
              400,
              message:
                  'Tool calling is not supported by account-channel roles.',
              type: 'invalid_request_error',
              code: 'tools_not_supported',
              param: key,
            ),
          );
        }
      }
      final role = message['role'];
      if (role is! String || !_roles.contains(role)) {
        return _ParsedMessages.failure(
          _invalid(
            'Each message role must be system, developer, user, or assistant.',
            param: 'messages',
          ),
        );
      }
      final content = message['content'];
      if (content is String) {
        messages.add(_ParsedMessage(role, content));
        continue;
      }
      if (content is! List || content.isEmpty) {
        return _ParsedMessages.failure(
          _invalid(
            'Each message content must be text or an array of text parts.',
            param: 'messages',
          ),
        );
      }
      final text = StringBuffer();
      for (final part in content) {
        if (part is! Map) {
          return _ParsedMessages.failure(
            _invalid('Each content part must be an object.', param: 'messages'),
          );
        }
        final partMap = part.cast<String, dynamic>();
        final type = partMap['type'];
        if (type == 'image_url' ||
            type == 'input_image' ||
            type == 'image' ||
            partMap.containsKey('image_url')) {
          return _ParsedMessages.failure(
            _error(
              400,
              message: 'Image input is not supported by account-channel roles.',
              type: 'invalid_request_error',
              code: 'images_not_supported',
              param: 'messages',
            ),
          );
        }
        if (type == 'text' || type == 'input_text' || type == 'output_text') {
          final partText = partMap['text'];
          if (partText is! String) {
            return _ParsedMessages.failure(
              _invalid(
                'Text parts must carry a text string.',
                param: 'messages',
              ),
            );
          }
          text.write(partText);
          continue;
        }
        return _ParsedMessages.failure(
          _error(
            400,
            message: 'Only text content is supported by account-channel roles.',
            type: 'invalid_request_error',
            code: 'unsupported_content',
            param: 'messages',
          ),
        );
      }
      messages.add(_ParsedMessage(role, text.toString()));
    }
    return _ParsedMessages.success(messages);
  }

  Future<void> _serve(HttpRequest httpRequest) async {
    // Pre-auth before buffering any body: loopback peer, bearer, gate,
    // and a concurrency cap, so unauthenticated local processes cannot
    // slow-drip bodies into memory (local DoS) while the gate is closed.
    if (_inFlight >= maxConcurrent) {
      await _writeQuietly(httpRequest.response,
          _error(429, message: 'Too many concurrent requests.', type: 'server_error', code: 'too_many_requests'));
      return;
    }
    _inFlight++;
    try {
      final headers0 = <String, String>{};
      httpRequest.headers.forEach((name, values) { headers0[name] = values.join(', '); });
      final probe = AccountLoopbackRequest(
        method: httpRequest.method, uri: httpRequest.uri, headers: headers0,
        bodyBytes: const [],
        remoteIsLoopback: httpRequest.connectionInfo?.remoteAddress.isLoopback ?? false,
      );
      AccountLoopbackResponse? denied;
      if (!probe.remoteIsLoopback) {
        denied = _error(403, message: 'This endpoint only accepts loopback connections.', type: 'permission_error', code: 'loopback_only');
      } else if (!_isAuthorized(probe)) {
        denied = _error(401, message: 'Missing or invalid bearer token.', type: 'authentication_error', code: 'invalid_api_key', headers: const <String, String>{'www-authenticate': 'Bearer'});
      } else {
        bool allowed;
        try { allowed = await _gate(); } catch (_) { allowed = false; }
        if (!allowed) {
          denied = _error(403, message: 'The account-channel gate is closed.', type: 'permission_error', code: 'gate_denied');
        }
      }
      if (denied != null) { await _writeQuietly(httpRequest.response, denied); return; }
      final body = await _readBodyCapped(httpRequest)
          .timeout(const Duration(seconds: 60), onTimeout: () => null);
      if (body == null) {
        await _writeQuietly(
          httpRequest.response,
          _error(
            413,
            message: 'Request body exceeds the $maxBodyBytes-byte limit.',
            type: 'invalid_request_error',
            code: 'request_too_large',
          ),
        );
        return;
      }
      final headers = <String, String>{};
      httpRequest.headers.forEach((name, values) {
        headers[name] = values.join(', ');
      });
      final response = await handle(
        AccountLoopbackRequest(
          method: httpRequest.method,
          uri: httpRequest.uri,
          headers: headers,
          bodyBytes: body,
          remoteIsLoopback:
              httpRequest.connectionInfo?.remoteAddress.isLoopback ?? false,
        ),
      );
      await _writeQuietly(httpRequest.response, response);
    } catch (_) {
      await _writeQuietly(
        httpRequest.response,
        _error(
          500,
          message: 'Internal error.',
          type: 'server_error',
          code: 'internal_error',
        ),
      );
    } finally {
      _inFlight--;
    }
  }

  /// Streams the body with the cap enforced as bytes arrive, so an
  /// oversized body is never fully buffered. `null` means over cap.
  Future<List<int>?> _readBodyCapped(HttpRequest httpRequest) async {
    if (httpRequest.contentLength > maxBodyBytes) return null;
    final builder = BytesBuilder(copy: false);
    var total = 0;
    Stream<List<int>> stream = httpRequest;
    final timeout = bodyReadTimeout;
    if (timeout != null) stream = stream.timeout(timeout);
    await for (final chunk in stream) {
      total += chunk.length;
      if (total > maxBodyBytes) return null;
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  Future<void> _writeQuietly(
    HttpResponse httpResponse,
    AccountLoopbackResponse response,
  ) async {
    try {
      httpResponse.statusCode = response.statusCode;
      response.headers.forEach(httpResponse.headers.set);
      httpResponse.contentLength = response.bodyBytes.length;
      httpResponse.add(response.bodyBytes);
      await httpResponse.close();
    } catch (_) {
      // Peer went away mid-response; nothing useful (or safe) to log.
      try {
        await httpResponse.close();
      } catch (_) {}
    }
  }

  AccountLoopbackResponse _methodNotAllowed(String allow) {
    return _error(
      405,
      message: 'Method not allowed on this endpoint.',
      type: 'invalid_request_error',
      code: 'method_not_allowed',
      headers: <String, String>{'allow': allow},
    );
  }

  AccountLoopbackResponse _catalogError() {
    return _error(
      500,
      message: 'The role catalog is unavailable.',
      type: 'server_error',
      code: 'catalog_error',
    );
  }

  AccountLoopbackResponse _invalid(
    String message, {
    String code = 'invalid_request',
    String? param,
  }) {
    return _error(
      400,
      message: message,
      type: 'invalid_request_error',
      code: code,
      param: param,
    );
  }

  AccountLoopbackResponse _error(
    int statusCode, {
    required String message,
    required String type,
    required String code,
    String? param,
    Map<String, String> headers = const <String, String>{},
  }) {
    return AccountLoopbackResponse.error(
      statusCode: statusCode,
      message: message,
      type: type,
      code: code,
      param: param,
      headers: headers,
    );
  }

  int _epochSeconds() => _now().millisecondsSinceEpoch ~/ 1000;

  String _nextId() {
    final injected = _idGenerator;
    if (injected != null) return injected();
    _idCounter += 1;
    final random = Random.secure().nextInt(0x7fffffff);
    return 'chatcmpl-${_now().millisecondsSinceEpoch.toRadixString(16)}'
        '-$_idCounter-${random.toRadixString(16).padLeft(8, '0')}';
  }
}

class _ParsedMessage {
  const _ParsedMessage(this.role, this.text);

  final String role;
  final String text;
}

class _ParsedMessages {
  const _ParsedMessages.success(this.messages) : error = null;
  const _ParsedMessages.failure(this.error) : messages = null;

  final List<_ParsedMessage>? messages;
  final AccountLoopbackResponse? error;
}
