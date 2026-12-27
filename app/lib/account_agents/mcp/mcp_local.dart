// MCP 本地面(统一计划 §6.2,期5):账号房间暴露为本地 MCP 工具面。
// 三件齐全才可用:默认关 + 工具调用经审批 + token 哈希存储。
// - 本文件刻意不 import dart:io、不含任何 socket/监听/出站代码:
//   传输形态只有进程内调用,关=零监听零出站是结构性的,不是靠
//   运行时判断;明确不做 Dispatch 隧道与任何公网/LAN 暴露,
//   描述符里没有 host/port/url 字段可填。
// - token 明文永不存储:只保留 sha256 十六进制摘要(crypto 为
//   既有依赖),明文不进字段/异常/toString/描述符/审批请求;
//   校验为摘要的常数时间比较。token 须为高熵随机串(>=32 字符),
//   本层不生成、不回显。
// - 工具调用顺序 fail-closed:关→拒(审批与 handler 都不触达);
//   未知工具→拒;token 不符/未设→拒(不进审批);无审批回调→拒;
//   审批拒/抛错→拒;审批等待期间被关或 token 被轮换→复查拒,
//   handler 不执行。配置(注册工具/暴露房间/设 token)可在关时
//   完成,因其零 IO;列举与调用一律受开关门控。
import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;

enum McpLocalError {
  disabled, // 开关关(含审批等待期间被关)
  unknownTool,
  unauthorized, // token 未设/不符/审批期间被轮换
  approvalUnavailable, // 未注入审批回调
  notApproved, // 审批拒绝或审批回调抛错
  duplicate, // 工具名/房间重复注册
  invalidDescriptor, // 工具名/房间 id/描述不合法
  invalidToken, // token 太短/低熵或摘要形态不合法
  invalidArguments, // 参数非 JSON 形态/超深/超量
  tooManyInFlight, // 并发调用超上限
  handlerFailed, // handler 抛错(细节不透传)
}

class McpLocalException implements Exception {
  const McpLocalException(this.error);
  final McpLocalError error;
  String get code => 'MCP_${error.name.toUpperCase()}';
  // 只带错误码:永不回显 token/参数等调用方输入。
  @override
  String toString() => 'McpLocalException($code)';
}

final _toolNameRe = RegExp(r'^[a-z][a-z0-9_]{0,63}$');
final _roomIdRe = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$');
final _hashRe = RegExp(r'^[0-9a-f]{64}$');

/// 工具描述符。名字限小写蛇形,描述限长且无控制符,防把凭据或
/// URL 塞进描述符落盘/回显。
class McpToolDescriptor {
  McpToolDescriptor({required this.name, required this.description}) {
    if (!_toolNameRe.hasMatch(name) ||
        description.isEmpty ||
        description.length > 512 ||
        description.contains(RegExp(r'[\x00-\x1f\x7f]')) ||
        description.contains('://')) {
      throw const McpLocalException(McpLocalError.invalidDescriptor);
    }
  }

  final String name;
  final String description;

  Map<String, Object?> toJson() => {'name': name, 'description': description};
}

/// 房间暴露描述符:把一个账号房间声明为本地工具面的一部分。
/// transport/publicExposure/tunnel 为写死常量,无可配置的
/// host/port/url——公网或隧道暴露在本类型上不可表达。
class McpRoomExposure {
  McpRoomExposure({
    required this.roomId,
    required this.label,
    required List<String> toolNames,
  }) : toolNames = List.unmodifiable(toolNames) {
    if (!_roomIdRe.hasMatch(roomId) ||
        label.isEmpty ||
        label.length > 128 ||
        label.contains(RegExp(r'[\x00-\x1f\x7f]')) ||
        label.contains('://') ||
        toolNames.isEmpty ||
        toolNames.toSet().length != toolNames.length ||
        toolNames.any((t) => !_toolNameRe.hasMatch(t))) {
      throw const McpLocalException(McpLocalError.invalidDescriptor);
    }
  }

  final String roomId;
  final String label;
  final List<String> toolNames;

  static const transport = 'in_process';
  static const publicExposure = false;
  static const tunnel = false;

  Map<String, Object?> toJson() => {
    'roomId': roomId,
    'label': label,
    'toolNames': toolNames,
    'transport': transport,
    'publicExposure': publicExposure,
    'tunnel': tunnel,
  };
}

/// 送审批收件箱的请求。刻意不含 token;arguments 为只读副本,
/// 审批方只能看不能改,handler 收到同一只读副本。
class McpApprovalRequest {
  const McpApprovalRequest({required this.toolName, required this.arguments});
  final String toolName;
  final Map<String, Object?> arguments;
}

typedef McpApprovalCallback = Future<bool> Function(McpApprovalRequest);
typedef McpToolHandler = Future<Object?> Function(
  Map<String, Object?> arguments,
);

class _Tool {
  const _Tool(this.descriptor, this.handler);
  final McpToolDescriptor descriptor;
  final McpToolHandler handler;
}

String _hashToken(String token) =>
    sha256.convert(utf8.encode(token)).toString();

bool _constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

/// 参数深冻结:只收 JSON 形态(null/bool/有限 num/String/
/// List/Map<String,_>),递归复制为不可变。审批方改嵌套结构
/// 曾可让 handler 收到未批准的参数(浅 unmodifiable 不够);
/// 任意对象/超深/超量一律拒,不进审批。
Map<String, Object?> _freezeArguments(Map<String, Object?> input) {
  var nodes = 0;
  String freezeKey(Object? k) {
    if (k is String && k.length <= 128) return k;
    throw const McpLocalException(McpLocalError.invalidArguments);
  }

  Object? freeze(Object? v, int depth) {
    if (++nodes > 512 || depth > 8) {
      throw const McpLocalException(McpLocalError.invalidArguments);
    }
    return switch (v) {
      null || bool _ => v,
      num n when n.isFinite => n,
      String str when str.length <= 16384 => str,
      List list => List<Object?>.unmodifiable([
        for (final e in list) freeze(e, depth + 1),
      ]),
      Map map => Map<String, Object?>.unmodifiable({
        for (final e in map.entries)
          freezeKey(e.key): freeze(e.value, depth + 1),
      }),
      _ => throw const McpLocalException(McpLocalError.invalidArguments),
    };
  }

  return freeze(input, 0) as Map<String, Object?>;
}

/// 本地 MCP 工具面。默认关;开启也只是放行进程内调用,
/// 不监听任何端口、不产生任何出站。
class McpLocalSurface {
  McpLocalSurface({
    bool enabled = false,
    McpApprovalCallback? approval,
    String? tokenHash,
    this.approvalTimeout = const Duration(seconds: 120),
    this.maxInFlight = 8,
  }) : _enabled = enabled,
       _approval = approval,
       _tokenHash = tokenHash {
    if (tokenHash != null && !_hashRe.hasMatch(tokenHash)) {
      throw const McpLocalException(McpLocalError.invalidToken);
    }
    if (approvalTimeout <= Duration.zero ||
        approvalTimeout > const Duration(minutes: 10) ||
        maxInFlight < 1 ||
        maxInFlight > 64) {
      throw ArgumentError('MCP_SURFACE_LIMIT_INVALID');
    }
  }

  /// 审批等待上限:超时=不批准,防挂死审批占满在飞名额。
  final Duration approvalTimeout;

  /// 并发调用上限(审批+handler 全程计数)。
  final int maxInFlight;
  int _inFlight = 0;

  bool _enabled;
  final McpApprovalCallback? _approval;
  String? _tokenHash; // 仅 sha256 摘要,明文永不入字段
  final _tools = <String, _Tool>{};
  final _rooms = <String, McpRoomExposure>{};

  bool get enabled => _enabled;
  void setEnabled(bool value) => _enabled = value;

  bool get hasToken => _tokenHash != null;

  /// 供调用方落盘的摘要(非明文)。无 token 时为 null。
  String? get tokenHash => _tokenHash;

  /// 设/轮换 token:入参明文只用于即时求摘要,不存储不回显。
  void setToken(String plaintext) {
    // 长度不等于熵:32 个同字符不是高熵 token。
    if (plaintext.length < 32 ||
        plaintext.length > 512 ||
        plaintext.codeUnits.toSet().length < 8 ||
        plaintext.contains(RegExp(r'[\s\x00-\x1f\x7f]'))) {
      throw const McpLocalException(McpLocalError.invalidToken);
    }
    _tokenHash = _hashToken(plaintext);
  }

  void revokeToken() => _tokenHash = null;

  /// 关时一律 false(fail-closed),不泄露 token 是否正确。
  bool verifyToken(String presented) {
    final stored = _tokenHash;
    if (!_enabled || stored == null || presented.length > 512) return false;
    return _constantTimeEquals(_hashToken(presented), stored);
  }

  void registerTool(McpToolDescriptor descriptor, McpToolHandler handler) {
    if (_tools.containsKey(descriptor.name)) {
      throw const McpLocalException(McpLocalError.duplicate);
    }
    _tools[descriptor.name] = _Tool(descriptor, handler);
  }

  /// 撤销工具/房间暴露;审批等待期间撤销使该次批准作废
  /// (callTool 复查工具身份)。无此面则暴露不可回收。
  void unregisterTool(String name) => _tools.remove(name);
  void unexposeRoom(String roomId) => _rooms.remove(roomId);

  void exposeRoom(McpRoomExposure exposure) {
    if (_rooms.containsKey(exposure.roomId)) {
      throw const McpLocalException(McpLocalError.duplicate);
    }
    _rooms[exposure.roomId] = exposure;
  }

  void _requireEnabled() {
    if (!_enabled) throw const McpLocalException(McpLocalError.disabled);
  }

  List<McpToolDescriptor> listTools() {
    _requireEnabled();
    return List.unmodifiable(_tools.values.map((t) => t.descriptor));
  }

  List<McpRoomExposure> listRooms() {
    _requireEnabled();
    return List.unmodifiable(_rooms.values);
  }

  /// 调用工具。任一门控不通过即抛 [McpLocalException],
  /// handler 只在开关开+token 符+审批通过且复查仍成立后执行。
  Future<Object?> callTool({
    required String toolName,
    required String presentedToken,
    Map<String, Object?> arguments = const {},
  }) async {
    _requireEnabled();
    final tool = _tools[toolName];
    if (tool == null) {
      throw const McpLocalException(McpLocalError.unknownTool);
    }
    final hashAtEntry = _tokenHash;
    if (hashAtEntry == null ||
        presentedToken.length > 512 ||
        !_constantTimeEquals(_hashToken(presentedToken), hashAtEntry)) {
      throw const McpLocalException(McpLocalError.unauthorized);
    }
    final approval = _approval;
    if (approval == null) {
      throw const McpLocalException(McpLocalError.approvalUnavailable);
    }
    final args = _freezeArguments(arguments);
    if (_inFlight >= maxInFlight) {
      throw const McpLocalException(McpLocalError.tooManyInFlight);
    }
    _inFlight++;
    try {
      bool approved;
      try {
        approved = await approval(
          McpApprovalRequest(toolName: toolName, arguments: args),
        ).timeout(approvalTimeout);
      } catch (_) {
        // 审批通道故障/超时=不批准,不透传回调异常细节。
        throw const McpLocalException(McpLocalError.notApproved);
      }
      if (!approved) {
        throw const McpLocalException(McpLocalError.notApproved);
      }
      // 审批等待期间状态可能已变:关开关、轮换/撤销 token、
      // 撤销或替换工具即作废本次批准,handler 不执行。
      _requireEnabled();
      if (_tokenHash != hashAtEntry) {
        throw const McpLocalException(McpLocalError.unauthorized);
      }
      if (!identical(_tools[toolName], tool)) {
        throw const McpLocalException(McpLocalError.unknownTool);
      }
      try {
        return await tool.handler(args);
      } on McpLocalException {
        rethrow;
      } catch (_) {
        // handler 异常可能含凭据/内部细节,不透传给调用方。
        throw const McpLocalException(McpLocalError.handlerFailed);
      }
    } finally {
      _inFlight--;
    }
  }

  @override
  String toString() =>
      'McpLocalSurface(enabled=$_enabled, tools=${_tools.length}, '
      'rooms=${_rooms.length}, hasToken=$hasToken)';
}
