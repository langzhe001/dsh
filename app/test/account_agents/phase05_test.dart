// Phase5 slice:MCP 本地面负例(统一计划 §6.2)。
// 默认关=调用/列举/验 token 全拒且审批与 handler 零触达;
// 无审批回调/审批拒/审批抛错=不执行;token 只存 sha256 摘要,
// 明文不进字段回显/异常/描述符;房间暴露描述符写死进程内、
// 无公网无隧道无 host/port/url;审批期间关开关或轮换 token
// 作废批准。纯进程内,无 socket 可测——零监听靠结构保证。
import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:dsh_app/account_agents/mcp/mcp_local.dart';
import 'package:flutter_test/flutter_test.dart';

const _token = 'phase05-test-token-0123456789abcdef';
const _token2 = 'phase05-rotated-token-0123456789abcde';

McpToolDescriptor _desc() =>
    McpToolDescriptor(name: 'room_send', description: 'Send to room');

void main() {
  test('默认关:调用/列举/验token全拒,审批与handler零触达', () async {
    var approvals = 0, handled = 0;
    final s = McpLocalSurface(
      approval: (_) async {
        approvals++;
        return true;
      },
    );
    s.setToken(_token);
    s.registerTool(_desc(), (_) async {
      handled++;
      return 'ok';
    });
    s.exposeRoom(
      McpRoomExposure(roomId: 'room-1', label: 'R', toolNames: ['room_send']),
    );
    expect(s.enabled, isFalse);
    expect(s.verifyToken(_token), isFalse);
    expect(() => s.listTools(), throwsA(isA<McpLocalException>()));
    expect(() => s.listRooms(), throwsA(isA<McpLocalException>()));
    await expectLater(
      s.callTool(toolName: 'room_send', presentedToken: _token),
      throwsA(
        predicate<McpLocalException>((e) => e.error == McpLocalError.disabled),
      ),
    );
    expect(approvals, 0);
    expect(handled, 0);
  });

  test('无审批回调/审批拒/审批抛错:一律不执行', () async {
    for (final approval in <McpApprovalCallback?>[
      null,
      (_) async => false,
      (_) async => throw StateError('inbox down'),
    ]) {
      var handled = 0;
      final s = McpLocalSurface(enabled: true, approval: approval);
      s.setToken(_token);
      s.registerTool(_desc(), (_) async {
        handled++;
        return 'ok';
      });
      await expectLater(
        s.callTool(toolName: 'room_send', presentedToken: _token),
        throwsA(isA<McpLocalException>()),
      );
      expect(handled, 0);
    }
  });

  test('开+token符+审批过:handler恰执行一次,审批请求不含token', () async {
    McpApprovalRequest? seen;
    var handled = 0;
    final s = McpLocalSurface(
      enabled: true,
      approval: (r) async {
        seen = r;
        return true;
      },
    );
    s.setToken(_token);
    s.registerTool(_desc(), (args) async {
      handled++;
      return args['text'];
    });
    final out = await s.callTool(
      toolName: 'room_send',
      presentedToken: _token,
      arguments: {'text': 'hi'},
    );
    expect(out, 'hi');
    expect(handled, 1);
    expect(seen!.toolName, 'room_send');
    expect(seen!.arguments.toString(), isNot(contains(_token)));
  });

  test('错token/未设token/未知工具:拒且不进审批', () async {
    var approvals = 0;
    Future<bool> approve(_) async {
      approvals++;
      return true;
    }

    final noToken = McpLocalSurface(enabled: true, approval: approve)
      ..registerTool(_desc(), (_) async => 'ok');
    await expectLater(
      noToken.callTool(toolName: 'room_send', presentedToken: _token),
      throwsA(
        predicate<McpLocalException>(
          (e) => e.error == McpLocalError.unauthorized,
        ),
      ),
    );

    final s = McpLocalSurface(enabled: true, approval: approve)
      ..setToken(_token)
      ..registerTool(_desc(), (_) async => 'ok');
    await expectLater(
      s.callTool(toolName: 'room_send', presentedToken: _token2),
      throwsA(
        predicate<McpLocalException>(
          (e) => e.error == McpLocalError.unauthorized,
        ),
      ),
    );
    await expectLater(
      s.callTool(toolName: 'no_such_tool', presentedToken: _token),
      throwsA(
        predicate<McpLocalException>(
          (e) => e.error == McpLocalError.unknownTool,
        ),
      ),
    );
    expect(approvals, 0);
  });

  test('token只存sha256摘要:明文不存储不回显,轮换后旧token失效', () async {
    final s = McpLocalSurface(enabled: true, approval: (_) async => true)
      ..setToken(_token)
      ..registerTool(_desc(), (_) async => 'ok');
    final expected = sha256.convert(utf8.encode(_token)).toString();
    expect(s.tokenHash, expected);
    expect(s.tokenHash, isNot(contains(_token)));
    expect(s.toString(), isNot(contains(_token)));
    expect(s.verifyToken(_token), isTrue);
    expect(s.verifyToken(_token2), isFalse);

    // 错 token 的异常不回显所呈 token。
    try {
      await s.callTool(toolName: 'room_send', presentedToken: _token2);
      fail('should throw');
    } on McpLocalException catch (e) {
      expect(e.toString(), isNot(contains(_token2)));
      expect(e.toString(), isNot(contains(_token)));
    }

    s.setToken(_token2);
    expect(s.verifyToken(_token), isFalse);
    expect(s.verifyToken(_token2), isTrue);
    s.revokeToken();
    expect(s.hasToken, isFalse);
    expect(s.verifyToken(_token2), isFalse);

    // 由摘要恢复(落盘形态):明文不参与即可校验。
    final restored = McpLocalSurface(enabled: true, tokenHash: expected);
    expect(restored.verifyToken(_token), isTrue);
    expect(
      () => McpLocalSurface(tokenHash: _token),
      throwsA(isA<McpLocalException>()),
    );
    expect(() => s.setToken('short'), throwsA(isA<McpLocalException>()));
  });

  test('审批等待期间关开关/轮换token:批准作废,handler不执行', () async {
    for (final mutate in ['disable', 'rotate']) {
      var handled = 0;
      late McpLocalSurface s;
      s = McpLocalSurface(
        enabled: true,
        approval: (_) async {
          if (mutate == 'disable') {
            s.setEnabled(false);
          } else {
            s.setToken(_token2);
          }
          return true;
        },
      );
      s.setToken(_token);
      s.registerTool(_desc(), (_) async {
        handled++;
        return 'ok';
      });
      await expectLater(
        s.callTool(toolName: 'room_send', presentedToken: _token),
        throwsA(isA<McpLocalException>()),
      );
      expect(handled, 0, reason: mutate);
    }
  });

  test('房间暴露描述符:进程内写死,无公网/隧道/host/port/url', () {
    final room = McpRoomExposure(
      roomId: 'room-1',
      label: 'Room 1',
      toolNames: ['room_send'],
    );
    final json = room.toJson();
    expect(json['transport'], 'in_process');
    expect(json['publicExposure'], isFalse);
    expect(json['tunnel'], isFalse);
    for (final k in ['host', 'port', 'url', 'endpoint', 'token']) {
      expect(json.containsKey(k), isFalse, reason: k);
    }
    expect(jsonEncode(json), isNot(contains(_token)));

    final s = McpLocalSurface(enabled: true)..exposeRoom(room);
    expect(s.listRooms().single.roomId, 'room-1');
    expect(() => s.exposeRoom(room), throwsA(isA<McpLocalException>()));
    expect(
      () => McpRoomExposure(
        roomId: 'https://evil.example/room',
        label: 'x',
        toolNames: ['room_send'],
      ),
      throwsA(isA<McpLocalException>()),
    );
    expect(
      () => McpRoomExposure(roomId: 'r', label: 'x', toolNames: const []),
      throwsA(isA<McpLocalException>()),
    );
  });

  test('畸形工具描述符/重复注册拒绝', () {
    final s = McpLocalSurface(enabled: true)
      ..registerTool(_desc(), (_) async => 'ok');
    expect(
      () => s.registerTool(_desc(), (_) async => 'ok'),
      throwsA(isA<McpLocalException>()),
    );
    expect(
      () => McpToolDescriptor(name: 'Room Send!', description: 'x'),
      throwsA(isA<McpLocalException>()),
    );
    expect(
      () => McpToolDescriptor(
        name: 'room_send',
        description: 'see https://evil.example',
      ),
      throwsA(isA<McpLocalException>()),
    );
  });
}
