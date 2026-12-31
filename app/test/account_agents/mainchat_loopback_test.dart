import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/mainchat/account_loopback_server.dart';
import 'package:flutter_test/flutter_test.dart';

const String _token = 'test-loopback-token-0123456789';

AccountLoopbackServer _server({
  AccountLoopbackHandler? handler,
  AccountLoopbackCatalog? catalog,
  AccountLoopbackGate? gate,
  bool omitGate = false,
  int maxBodyBytes = AccountLoopbackServer.defaultMaxBodyBytes,
  Duration? handlerTimeout,
}) {
  return AccountLoopbackServer(
    bearerToken: _token,
    handler: handler ?? (roleId, prompt) async => 'answer:$prompt',
    catalog: catalog ??
        () => const <AccountLoopbackModel>[
              AccountLoopbackModel(id: 'muse'),
              AccountLoopbackModel(id: 'xiaodou', ownedBy: 'account-agents'),
            ],
    gate: omitGate ? null : (gate ?? () => true),
    maxBodyBytes: maxBodyBytes,
    handlerTimeout: handlerTimeout,
    now: () => DateTime.fromMillisecondsSinceEpoch(1700000000000, isUtc: true),
    idGenerator: () => 'chatcmpl-test-id',
  );
}

AccountLoopbackRequest _request(
  String method,
  String path, {
  Object? json,
  String? rawBody,
  List<int>? bodyBytes,
  Map<String, String> headers = const <String, String>{},
  bool includeAuth = true,
  bool includeContentType = true,
  bool remoteIsLoopback = true,
}) {
  return AccountLoopbackRequest(
    method: method,
    uri: Uri.parse('http://127.0.0.1$path'),
    headers: <String, String>{
      if (includeAuth) 'authorization': 'Bearer $_token',
      if (includeContentType) 'content-type': 'application/json',
      ...headers,
    },
    bodyBytes: bodyBytes ??
        utf8.encode(rawBody ?? (json == null ? '' : jsonEncode(json))),
    remoteIsLoopback: remoteIsLoopback,
  );
}

Map<String, dynamic> _payload({
  String model = 'muse',
  Object? messages = const <Map<String, Object?>>[
    <String, Object?>{'role': 'user', 'content': 'hello'},
  ],
  Map<String, Object?> extra = const <String, Object?>{},
}) {
  return <String, dynamic>{'model': model, 'messages': messages, ...extra};
}

Map<String, dynamic> _errorOf(AccountLoopbackResponse response) {
  final decoded = jsonDecode(response.body) as Map<String, dynamic>;
  return decoded['error'] as Map<String, dynamic>;
}

/// Sends one raw HTTP request over a loopback socket and returns the
/// whole wire response. Requests carry `Connection: close`, so the
/// read completes when the server closes its side.
Future<String> _rawHttp(int port, String requestText) async {
  final socket = await Socket.connect(InternetAddress.loopbackIPv4, port);
  socket.write(requestText);
  await socket.flush();
  final wire = await utf8.decoder.bind(socket).join();
  socket.destroy();
  return wire;
}

void main() {
  group('gate and auth', () {
    test('gate defaults to deny when omitted', () async {
      final response = await _server(omitGate: true).handle(
        _request('GET', '/v1/models'),
      );
      expect(response.statusCode, 403);
      expect(_errorOf(response)['code'], 'gate_denied');
      expect(_errorOf(response)['type'], 'permission_error');
    });

    test('gate is checked on every request and can close again', () async {
      var open = true;
      var checks = 0;
      final server = _server(
        gate: () {
          checks += 1;
          return open;
        },
      );
      expect(
        (await server.handle(_request('GET', '/v1/models'))).statusCode,
        200,
      );
      open = false;
      expect(
        (await server.handle(_request('GET', '/v1/models'))).statusCode,
        403,
      );
      expect(checks, 2);
    });

    test('a throwing gate fails closed without leaking its error', () async {
      final server = _server(gate: () => throw StateError('gate secret'));
      final response = await server.handle(_request('GET', '/v1/models'));
      expect(response.statusCode, 403);
      expect(_errorOf(response)['code'], 'gate_denied');
      expect(response.body, isNot(contains('gate secret')));
    });

    test('missing, wrong, and non-bearer credentials get 401', () async {
      final server = _server();
      for (final request in <AccountLoopbackRequest>[
        _request('GET', '/v1/models', includeAuth: false),
        _request(
          'GET',
          '/v1/models',
          headers: const <String, String>{
            'authorization': 'Bearer wrong-token',
          },
        ),
        _request(
          'GET',
          '/v1/models',
          headers: const <String, String>{
            'authorization': 'Basic $_token',
          },
        ),
      ]) {
        final response = await server.handle(request);
        expect(response.statusCode, 401);
        expect(_errorOf(response)['code'], 'invalid_api_key');
        expect(response.headers['www-authenticate'], 'Bearer');
        expect(response.body, isNot(contains(_token)));
      }
    });

    test('bearer scheme is case-insensitive', () async {
      final response = await _server().handle(
        _request(
          'GET',
          '/v1/models',
          headers: const <String, String>{
            'authorization': 'bearer $_token',
          },
        ),
      );
      expect(response.statusCode, 200);
    });

    test('non-loopback peer is rejected even with a valid token', () async {
      final response = await _server().handle(
        _request('GET', '/v1/models', remoteIsLoopback: false),
      );
      expect(response.statusCode, 403);
      expect(_errorOf(response)['code'], 'loopback_only');
    });

    test('constantTimeEquals compares content and length', () {
      expect(AccountLoopbackServer.constantTimeEquals('abc', 'abc'), isTrue);
      expect(AccountLoopbackServer.constantTimeEquals('abc', 'abd'), isFalse);
      expect(AccountLoopbackServer.constantTimeEquals('abc', 'abcd'), isFalse);
      expect(AccountLoopbackServer.constantTimeEquals('', ''), isTrue);
      expect(AccountLoopbackServer.constantTimeEquals('', 'a'), isFalse);
    });

    test('invalid bearer token is rejected without echoing it', () {
      const bad = 'bad token with spaces';
      expect(
        () => AccountLoopbackServer(
          bearerToken: bad,
          handler: (roleId, prompt) async => '',
          catalog: () => const <AccountLoopbackModel>[],
        ),
        throwsA(
          isA<ArgumentError>().having(
            (error) => error.toString(),
            'toString',
            isNot(contains(bad)),
          ),
        ),
      );
    });
  });

  group('GET /v1/models', () {
    test('returns the catalog in OpenAI list shape, deduped', () async {
      final server = _server(
        catalog: () => const <AccountLoopbackModel>[
          AccountLoopbackModel(id: 'muse'),
          AccountLoopbackModel(id: 'muse'),
          AccountLoopbackModel(id: '  '),
          AccountLoopbackModel(id: 'hark', ownedBy: 'other', created: 42),
        ],
      );
      final response = await server.handle(_request('GET', '/v1/models'));
      expect(response.statusCode, 200);
      expect(response.contentType, contains('application/json'));
      final decoded = jsonDecode(response.body) as Map<String, dynamic>;
      expect(decoded['object'], 'list');
      final data = decoded['data'] as List<dynamic>;
      expect(data, hasLength(2));
      expect(data[0], <String, Object?>{
        'id': 'muse',
        'object': 'model',
        'created': 1700000000,
        'owned_by': 'account-agents',
      });
      expect((data[1] as Map<String, dynamic>)['created'], 42);
    });

    test('catalog is consulted fresh on every request', () async {
      var roles = <String>['muse'];
      final server = AccountLoopbackServer.withRoleIds(
        bearerToken: _token,
        handler: (roleId, prompt) async => 'ok',
        roleIds: () => roles,
        gate: () => true,
      );
      var response = await server.handle(_request('GET', '/v1/models'));
      expect(response.body, contains('"muse"'));
      roles = <String>['xiaodou'];
      response = await server.handle(_request('GET', '/v1/models'));
      expect(response.body, contains('"xiaodou"'));
      expect(response.body, isNot(contains('"muse"')));
    });

    test('catalog failure is a generic 500', () async {
      final server = _server(
        catalog: () => throw StateError('catalog secret $_token'),
      );
      final response = await server.handle(_request('GET', '/v1/models'));
      expect(response.statusCode, 500);
      expect(_errorOf(response)['code'], 'catalog_error');
      expect(response.body, isNot(contains('catalog secret')));
      expect(response.body, isNot(contains(_token)));
    });
  });

  group('POST /v1/chat/completions', () {
    test('single user message reaches the handler verbatim as the role',
        () async {
      String? seenRole;
      String? seenPrompt;
      final server = _server(
        handler: (roleId, prompt) async {
          seenRole = roleId;
          seenPrompt = prompt;
          return 'hi there';
        },
      );
      final response = await server.handle(
        _request('POST', '/v1/chat/completions', json: _payload()),
      );
      expect(seenRole, 'muse');
      expect(seenPrompt, 'hello');
      expect(response.statusCode, 200);
      final decoded = jsonDecode(response.body) as Map<String, dynamic>;
      expect(decoded['id'], 'chatcmpl-test-id');
      expect(decoded['object'], 'chat.completion');
      expect(decoded['created'], 1700000000);
      expect(decoded['model'], 'muse');
      final choice =
          (decoded['choices'] as List<dynamic>).single as Map<String, dynamic>;
      expect(choice['finish_reason'], 'stop');
      expect(choice['message'], <String, Object?>{
        'role': 'assistant',
        'content': 'hi there',
      });
      expect(decoded['usage'], <String, Object?>{
        'prompt_tokens': 0,
        'completion_tokens': 0,
        'total_tokens': 0,
      });
    });

    test('multi-message history is flattened with role labels', () async {
      String? seenPrompt;
      final server = _server(
        handler: (roleId, prompt) async {
          seenPrompt = prompt;
          return 'ok';
        },
      );
      final response = await server.handle(
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(
            messages: const <Map<String, Object?>>[
              <String, Object?>{'role': 'system', 'content': 'be brief'},
              <String, Object?>{'role': 'user', 'content': 'first'},
              <String, Object?>{'role': 'assistant', 'content': 'reply'},
              <String, Object?>{
                'role': 'user',
                'content': <Map<String, Object?>>[
                  <String, Object?>{'type': 'text', 'text': 'sec'},
                  <String, Object?>{'type': 'input_text', 'text': 'ond'},
                ],
              },
            ],
          ),
        ),
      );
      expect(response.statusCode, 200);
      expect(
        seenPrompt,
        '[system]\nbe brief\n\n[user]\nfirst\n\n[assistant]\nreply\n\n'
        '[user]\nsecond',
      );
    });

    test('stream:true returns SSE with one content delta then [DONE]',
        () async {
      final server = _server(
        handler: (roleId, prompt) async => 'line one\nline two',
      );
      final response = await server.handle(
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(extra: const <String, Object?>{'stream': true}),
        ),
      );
      expect(response.statusCode, 200);
      expect(response.contentType, contains('text/event-stream'));
      final dataLines = response.body
          .split('\n')
          .where((line) => line.startsWith('data: '))
          .map((line) => line.substring('data: '.length))
          .toList();
      expect(dataLines, hasLength(3));
      expect(dataLines.last, '[DONE]');
      final first = jsonDecode(dataLines[0]) as Map<String, dynamic>;
      expect(first['object'], 'chat.completion.chunk');
      expect(first['model'], 'muse');
      final firstChoice =
          (first['choices'] as List<dynamic>).single as Map<String, dynamic>;
      expect(firstChoice['finish_reason'], isNull);
      expect(firstChoice['delta'], <String, Object?>{
        'role': 'assistant',
        'content': 'line one\nline two',
      });
      final second = jsonDecode(dataLines[1]) as Map<String, dynamic>;
      final secondChoice =
          (second['choices'] as List<dynamic>).single as Map<String, dynamic>;
      expect(secondChoice['finish_reason'], 'stop');
      expect(secondChoice['delta'], <String, Object?>{});
    });

    test('unknown model is 404 model_not_found and never dispatched',
        () async {
      var calls = 0;
      final server = _server(
        handler: (roleId, prompt) async {
          calls += 1;
          return 'ok';
        },
      );
      final response = await server.handle(
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(model: 'nope'),
        ),
      );
      expect(response.statusCode, 404);
      expect(_errorOf(response)['code'], 'model_not_found');
      expect(_errorOf(response)['param'], 'model');
      expect(calls, 0);
    });

    test('handler failure is a generic 502 with no leaked detail', () async {
      final server = _server(
        handler: (roleId, prompt) async =>
            throw StateError('channel secret $_token'),
      );
      final response = await server.handle(
        _request('POST', '/v1/chat/completions', json: _payload()),
      );
      expect(response.statusCode, 502);
      expect(_errorOf(response)['code'], 'handler_error');
      expect(response.body, isNot(contains('channel secret')));
      expect(response.body, isNot(contains(_token)));
    });

    test('handler timeout is 504 handler_timeout', () async {
      final never = Completer<String>();
      final server = _server(
        handler: (roleId, prompt) => never.future,
        handlerTimeout: const Duration(milliseconds: 10),
      );
      final response = await server.handle(
        _request('POST', '/v1/chat/completions', json: _payload()),
      );
      expect(response.statusCode, 504);
      expect(_errorOf(response)['code'], 'handler_timeout');
    });
  });

  group('rejections', () {
    test('tools, tool_choice, and legacy functions are rejected', () async {
      var calls = 0;
      final server = _server(
        handler: (roleId, prompt) async {
          calls += 1;
          return 'ok';
        },
      );
      for (final extra in <Map<String, Object?>>[
        <String, Object?>{
          'tools': <Map<String, Object?>>[
            <String, Object?>{'type': 'function'},
          ],
        },
        <String, Object?>{'tool_choice': 'auto'},
        <String, Object?>{
          'functions': <Map<String, Object?>>[
            <String, Object?>{'name': 'f'},
          ],
        },
        <String, Object?>{'function_call': 'auto'},
      ]) {
        final response = await server.handle(
          _request(
            'POST',
            '/v1/chat/completions',
            json: _payload(extra: extra),
          ),
        );
        expect(response.statusCode, 400, reason: '$extra');
        expect(_errorOf(response)['code'], 'tools_not_supported');
      }
      // Message-level tool calls are rejected too.
      final messageLevel = await server.handle(
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(
            messages: const <Map<String, Object?>>[
              <String, Object?>{
                'role': 'assistant',
                'content': '',
                'tool_calls': <Map<String, Object?>>[
                  <String, Object?>{'id': 'call_1'},
                ],
              },
            ],
          ),
        ),
      );
      expect(messageLevel.statusCode, 400);
      expect(_errorOf(messageLevel)['code'], 'tools_not_supported');
      expect(calls, 0);
    });

    test('empty tools and tool_choice none are accepted', () async {
      final response = await _server().handle(
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(
            extra: const <String, Object?>{
              'tools': <Object?>[],
              'tool_choice': 'none',
            },
          ),
        ),
      );
      expect(response.statusCode, 200);
    });

    test('image and other non-text content parts are rejected', () async {
      var calls = 0;
      final server = _server(
        handler: (roleId, prompt) async {
          calls += 1;
          return 'ok';
        },
      );
      final cases = <List<Map<String, Object?>>, String>{
        <Map<String, Object?>>[
          <String, Object?>{
            'type': 'image_url',
            'image_url': <String, Object?>{'url': 'data:image/png;base64,x'},
          },
        ]: 'images_not_supported',
        <Map<String, Object?>>[
          <String, Object?>{'type': 'input_image', 'image_url': 'data:x'},
        ]: 'images_not_supported',
        <Map<String, Object?>>[
          <String, Object?>{'type': 'input_audio', 'input_audio': 'x'},
        ]: 'unsupported_content',
      };
      for (final entry in cases.entries) {
        final response = await server.handle(
          _request(
            'POST',
            '/v1/chat/completions',
            json: _payload(
              messages: <Map<String, Object?>>[
                <String, Object?>{'role': 'user', 'content': entry.key},
              ],
            ),
          ),
        );
        expect(response.statusCode, 400);
        expect(_errorOf(response)['code'], entry.value);
      }
      expect(calls, 0);
    });

    test('body cap: exactly at cap passes, one byte over is 413', () async {
      final body = utf8.encode(jsonEncode(_payload()));
      final atCap = _server(maxBodyBytes: body.length);
      expect(
        (await atCap.handle(
          _request('POST', '/v1/chat/completions', bodyBytes: body),
        ))
            .statusCode,
        200,
      );
      final overCap = _server(maxBodyBytes: body.length - 1);
      final response = await overCap.handle(
        _request('POST', '/v1/chat/completions', bodyBytes: body),
      );
      expect(response.statusCode, 413);
      expect(_errorOf(response)['code'], 'request_too_large');
    });

    test('malformed requests are 400/415 with OpenAI error shape', () async {
      final server = _server();
      final cases = <AccountLoopbackRequest, (int, String)>{
        _request('POST', '/v1/chat/completions', rawBody: 'not json'):
            (400, 'invalid_json'),
        _request('POST', '/v1/chat/completions', rawBody: '[]'):
            (400, 'invalid_request'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: <String, Object?>{'messages': <Object?>[]},
        ): (400, 'invalid_request'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(messages: const <Object?>[]),
        ): (400, 'invalid_request'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(
            messages: const <Map<String, Object?>>[
              <String, Object?>{'role': 'tool', 'content': 'x'},
            ],
          ),
        ): (400, 'invalid_request'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(extra: const <String, Object?>{'stream': 'yes'}),
        ): (400, 'invalid_request'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(extra: const <String, Object?>{'n': 2}),
        ): (400, 'unsupported_parameter'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(),
          headers: const <String, String>{'content-type': 'text/plain'},
        ): (415, 'unsupported_media_type'),
        _request(
          'POST',
          '/v1/chat/completions',
          json: _payload(),
          includeContentType: false,
        ): (415, 'unsupported_media_type'),
      };
      for (final entry in cases.entries) {
        final response = await server.handle(entry.key);
        expect(response.statusCode, entry.value.$1, reason: entry.key.uri.path);
        final error = _errorOf(response);
        expect(error['code'], entry.value.$2);
        expect(error['message'], isA<String>());
        expect(error['type'], isA<String>());
        expect(error.containsKey('param'), isTrue);
      }
    });

    test('unknown path is 404 and wrong method is 405 with Allow', () async {
      final server = _server();
      final notFound = await server.handle(_request('GET', '/v1/nope'));
      expect(notFound.statusCode, 404);
      expect(_errorOf(notFound)['code'], 'not_found');

      final wrongMethod = await server.handle(
        _request('POST', '/v1/models', json: _payload()),
      );
      expect(wrongMethod.statusCode, 405);
      expect(_errorOf(wrongMethod)['code'], 'method_not_allowed');
      expect(wrongMethod.headers['allow'], 'GET');

      final wrongMethod2 = await server.handle(
        _request('GET', '/v1/chat/completions'),
      );
      expect(wrongMethod2.statusCode, 405);
      expect(wrongMethod2.headers['allow'], 'POST');
    });
  });

  group('socket layer', () {
    test('binds loopback only, serves, stops, and restarts', () async {
      final server = _server();
      final Uri uri;
      try {
        uri = await server.start();
      } on SocketException catch (error) {
        markTestSkipped('loopback bind unavailable: $error');
        return;
      }
      addTearDown(() => server.stop(force: true));
      expect(uri.host, '127.0.0.1');
      expect(uri.port, greaterThan(0));
      expect(server.isRunning, isTrue);
      expect(server.boundAddress?.isLoopback, isTrue);
      // Starting again while running is a no-op returning the same uri.
      expect(await server.start(), uri);

      // Raw sockets rather than HttpClient: flutter_test mocks
      // HttpClient, which would fake a 400 for a real loopback call.
      final modelsWire = await _rawHttp(
        uri.port,
        'GET /v1/models HTTP/1.1\r\n'
        'Host: 127.0.0.1\r\n'
        'Authorization: Bearer $_token\r\n'
        'Connection: close\r\n'
        '\r\n',
      );
      expect(modelsWire, startsWith('HTTP/1.1 200'));
      expect(modelsWire, contains('"muse"'));

      final completionBody = jsonEncode(_payload());
      final completionWire = await _rawHttp(
        uri.port,
        'POST /v1/chat/completions HTTP/1.1\r\n'
        'Host: 127.0.0.1\r\n'
        'Authorization: Bearer $_token\r\n'
        'Content-Type: application/json\r\n'
        'Content-Length: ${utf8.encode(completionBody).length}\r\n'
        'Connection: close\r\n'
        '\r\n'
        '$completionBody',
      );
      expect(completionWire, startsWith('HTTP/1.1 200'));
      expect(completionWire, contains('answer:hello'));

      await server.stop(force: true);
      expect(server.isRunning, isFalse);
      expect(server.uri, isNull);
      await server.stop(force: true); // Idempotent.

      final restarted = await server.start();
      expect(restarted.host, '127.0.0.1');
      await server.stop(force: true);
    });
  });
}
