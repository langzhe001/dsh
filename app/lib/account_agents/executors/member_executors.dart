// 成员执行器注册表(期2 接线):externalApi/dshBackend/账号渠道
// 发送执行器在此注册,注册表为 selectable 的唯一就绪事实源——
// 调用方声称就绪不作数,未注册成员 selectable 恒 false。
// 骨架:接口+注册+派发已通;逐渠道私有协议发送未联调前
// 不得注册账号渠道执行器冒充接通(D-10/D-16)。
import '../gate/account_channel_gate.dart' show AccountChannel, isValidAccountId;
import '../registry/account_registry.dart' show MemberKind;
import '../store/anti_ban_policy.dart' show AccountReservation;

/// 一轮成员发送结果:文本或抛错;提交三态由渠道层判定。
/// reservation 为编排器已预留的抗封占号:传入时渠道层不得
/// 二次 pickAndReserve(双重预留必自撞忙碌),释放归派发方。
typedef MemberSend = Future<String> Function(String prompt, {AccountReservation? reservation});

/// 平台已受理回调(期2 outbox 幂等):渠道确认平台受理的
/// 第一时间必须 await 它——返回即 accepted 已持久落盘,
/// 此后失败只报 no-reply、崩溃恢复不重发。回调抛错 =
/// 受理状态未能持久,渠道必须中止并上抛,不得继续当作
/// 已受理等待回复(否则崩溃后可能双发)。
typedef OnAccepted = Future<void> Function();

/// 带 onAccepted 语义的发送:与 [MemberSend] 并存,不改旧
/// 签名打挂既有渠道注册;未提供此形态的执行器在被要求
/// onAccepted 派发时 fail-closed 拒绝,不静默无受理保证发送。
typedef MemberSendWithAccepted = Future<String> Function(
  String prompt, {
  AccountReservation? reservation,
  required OnAccepted onAccepted,
});

class MemberExecutor {
  const MemberExecutor({
    required this.id,
    required this.kind,
    required this.send,
    this.sendWithAccepted,
  });
  final String id;
  final MemberKind kind;
  final MemberSend send;

  /// 可选:实现 onAccepted 语义的发送形态,见 [OnAccepted]。
  final MemberSendWithAccepted? sendWithAccepted;
  bool get supportsOnAccepted => sendWithAccepted != null;
}

abstract final class MemberExecutorRegistry {
  static final _executors = <String, MemberExecutor>{};
  static final _inFlight = <String>{};
  static final _inFlightChannels = <AccountChannel>{}; // 同渠道兄账号占位

  static String _key(String id, MemberKind kind) => '${kind.name}:$id';

  /// 注册执行器;hiveSeat 不自动化,拒绝注册。
  static void register(MemberExecutor executor) {
    if (executor.kind == MemberKind.hiveSeat) throw StateError('HIVE_SEAT_NO_EXECUTOR');
    if (!isValidAccountId(executor.id)) throw ArgumentError('EXECUTOR_ID_INVALID');
    _executors[_key(executor.id, executor.kind)] = executor;
  }

  static void unregister(String id, MemberKind kind) => _executors.remove(_key(id, kind));

  static bool isReady(String id, MemberKind kind) => _executors.containsKey(_key(id, kind));

  static Set<String> readyIds(MemberKind kind) => {
    for (final e in _executors.values)
      if (e.kind == kind) e.id,
  };

  /// 派发一轮发送;未注册直接抛,不静默降级到其他成员。
  /// reservation 透传渠道层复用同一预留,不二次占号。
  static Future<String> dispatch(
    String id,
    MemberKind kind,
    String prompt, {
    AccountReservation? reservation,
    AccountChannel? channel,
    OnAccepted? onAccepted,
  }) {
    final executor = _executors[_key(id, kind)];
    if (executor == null) throw StateError('EXECUTOR_NOT_REGISTERED:$id');
    // 账号渠道派发必须带渠道:省略渠道不得绕同渠道兄账号互斥;
    // 非账号成员不得携带账号预留/渠道占位冒充账号派发。
    if (kind == MemberKind.accountChannel && channel == null) {
      throw StateError('DISPATCH_CHANNEL_REQUIRED:$id');
    }
    if (kind != MemberKind.accountChannel && (reservation != null || channel != null)) {
      throw StateError('DISPATCH_RESERVATION_KIND_MISMATCH:$id');
    }
    if (reservation != null && reservation.accountId != id) {
      throw StateError('RESERVATION_ACCOUNT_MISMATCH');
    }
    // 要求 onAccepted 语义但执行器未实现:发送前 fail-closed
    // 拒绝,不降级为无受理保证的普通发送冒充幂等派发。
    if (onAccepted != null && !executor.supportsOnAccepted) {
      throw StateError('EXECUTOR_ON_ACCEPTED_UNSUPPORTED:$id');
    }
    // dispatch 重复防护:同成员一轮在飞时二次派发直接拒,
    // 防编排重试/双击造成重复提交撞风控。
    final key = _key(id, kind);
    if (!_inFlight.add(key)) throw StateError('DISPATCH_DUPLICATE_IN_FLIGHT:$id');
    // 同渠道兄账号一轮在飞时二次派发直接拒(绕编排串行链直调也拦)。
    if (channel != null && !_inFlightChannels.add(channel)) {
      _inFlight.remove(key);
      throw StateError('DISPATCH_CHANNEL_IN_FLIGHT:${channel.name}');
    }
    void clear() {
      _inFlight.remove(key);
      if (channel != null) _inFlightChannels.remove(channel);
    }
    try {
      final sent = onAccepted != null
          ? executor.sendWithAccepted!(
              prompt,
              reservation: reservation,
              onAccepted: onAccepted,
            )
          : executor.send(prompt, reservation: reservation);
      return sent.whenComplete(clear);
    } catch (_) {
      clear(); // 同步抛清锁,不永久堵该成员/渠道
      rethrow;
    }
  }
}
