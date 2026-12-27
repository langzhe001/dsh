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

class MemberExecutor {
  const MemberExecutor({required this.id, required this.kind, required this.send});
  final String id;
  final MemberKind kind;
  final MemberSend send;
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
      return executor.send(prompt, reservation: reservation).whenComplete(clear);
    } catch (_) {
      clear(); // 同步抛清锁,不永久堵该成员/渠道
      rethrow;
    }
  }
}
