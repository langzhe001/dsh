// 小豆/豆包渠道协议发送(逐渠道第三项,手写对照原版
// protocol_xiaodou.rs send_and_stream_reply_with_attachments_in_channel
// 逻辑,借方法不抄代码):
//   session cookie 核查 -> pull_recent_conv(cmd 3200)取
//   conversation/section/bot_id(无 bot 则 launch/core;
//   原版 launch 失败兜底默认 bot,DSH 原生 intentional
//   加严为 launch 失败停,不回退默认 bot 续发)
//   -> POST api-normal.doubao.com/chat/completion(aid=1068172,
//   冒充豆包安卓 App UA,content_block 文本块,need_deep_think=0)
//   -> SSE 累加(SSE_ACK/FULL_MSG_NOTIFY/patch_op/content_block,
//      SSE_REPLY_END 收尾) -> 空/未完则 recent_conv 轮询回退
//      (reply_id=question_id 或 create_time 匹配)。
// cookie 安全路径:全程只在原生侧解密注入
// (AccountProfileStoreBridge.xiaodouSend/xiaodouRecent),Dart 只收
// SSE 事件与会话消息 JSON,永不接触 cookie 真值。
// 抗封:发送前 pickAndReserve 选号(冷却停轮/间隔/并发1/粘性),
// markUsed 持预留 token 落盘,错误经生产者冷却/NeedsAuth/协议变更;
// 代理未接线时配代理账号拒绝发送,绝不直连泄漏出口。
// TurnOutcome 三态:提交前失败=notSubmitted,写出后断连=unknown,
// 已提交无回复=submitted。小豆永不 DOM 回退(原版 group_execution
// 同规,ChannelFlow.fallbackStep 恒 null),失败只抛不降级重发。
// 诚实标注:未真机联调,实验性;附件(ImageX/VOD 上传)/媒体/额度未接。
// 期4d:sendWithAccepted 接线(受理证据=ACK question_id/助手
// 文本/终态/结构化错误,见 sendOnce);注入 transport 同样守门
// epoch,直调不得绕门。深度逆向冒充豆包 App,封号风险独立
// 开关隔离,失败不换号掩盖、不 DOM 回退。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart'
    show MemberKind, ProviderCapabilityDescriptor, QuotaCapability;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';

/// 原生一轮结果:events 为 SSE (event,data) 原文(不含凭据)。
typedef XiaodouNativeResult = ({String conversationId, List<(String, String)> events});

typedef XiaodouTransport = Future<XiaodouNativeResult> Function(
  AccountRecord account, {
  required String prompt,
  required bool clearContext,
});

/// 轮询回退:recent_conv 消息列表(原生拉取,Dart 只解析)。
typedef XiaodouPollTransport = Future<List<Map<String, dynamic>>> Function(
  AccountRecord account, {
  required int limit,
});

class XiaodouSendException implements Exception {
  XiaodouSendException(this.message, {required this.outcome, this.kind = ChannelErrorKind.unknown, this.partialText = ''});
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  final String partialText;
  @override
  String toString() => 'XiaodouSendException($outcome,$kind): $message';
}

/// SSE 累加器(对照原版 XiaodouSseAccumulator 核心):
/// 心跳/加载帧忽略,ACK 取 question/conversation,用户帧跳过,
/// FULL_MSG_NOTIFY 全文覆盖,patch_op 增量(前缀替换/追加),
/// content_block 文本/代码块按 block_id 累加。
class XiaodouSseAccumulator {
  XiaodouSseAccumulator({this.prompt});
  // 本轮 prompt:用户回声(FULL/END 镜像用户消息)排除用。
  final String? prompt;
  String? questionId;
  String? conversationId;
  // FULL/END 全文的 qid 绑定:全文只认同 qid,别轮更长全文
  // 不覆盖本轮。qid 未知时带 id 的全文先挂起,ACK 冻结后
  // 同 qid 才应用,异 qid 丢弃。
  String? _fullQid;
  // 待槽:带 qid 全文在成对 ACK 冻结前、以及无 id 全文在 ACK/END
  // 证据前一律挂起,不覆 preACK 补丁;无回滚问题靠不先应用解决。
  // 按 qid 分槽(无 id 独立槽):异 qid 全文互不抢占、最长文本
  // 不得捏造/继承 qid 丢弃真回复;同 qid 槽内只留最长一份。
  final _pendingFulls =
      <String?, ({String text, List<dynamic>? blocks, String? qid})>{};
  // 裸 END 释放待槽后的封印:post-END 冲突 qid 全文不得覆写
  // 已释放的 preACK 补丁/全文。
  bool _sealedAtEnd = false;
  String? _sealedQid;
  // 无界补丁/事件界:事件数/字节/待槽/preACK 补丁量封顶,
  // 超界协议停不继续累积(CPU/内存有界)。
  int _eventsSeen = 0;
  int _bytesSeen = 0;
  int _preAckPatchOps = 0;
  int _preAckPatchChars = 0;
  bool _boundExceeded = false;
  bool get boundExceeded => _boundExceeded;
  void _noteBoundExceeded(String what) {
    if (_boundExceeded) return;
    _boundExceeded = true;
    structuredKind = structuredKind == null
        ? ChannelErrorKind.protocolChanged
        : ChannelFlow.mergeKind(
            structuredKind!, ChannelErrorKind.protocolChanged);
    errorMsg ??= '小豆$what超界';
  }

  String? _boundQid(Map<String, dynamic> m) {
    for (final k in const ['reply_id', 'question_id', 'questionId', 'query_id', 'parent_id']) {
      final v = m[k]?.toString()?.trim() ?? '';
      if (v.isNotEmpty) return v;
    }
    final msg = m['message'];
    if (msg is Map) return _boundQid(msg.cast<String, dynamic>());
    return null;
  }

  /// 回声归一:全角/零宽/markdown/引用/角色标签包裹的 prompt
  /// 原文仍是回声(**hi**/ｈｉ/> hi/用户：hi 不冒充回复)。
  static String normEchoText(String text) {
    var t = ChannelFlow.foldConfusables(text).trim();
    t = t.replaceAll(RegExp(r'^(?:>\s*)+'), '');
    t = t.replaceFirst(
        RegExp(r'^(?:user|human|you said|prompt|用户|提问|问题)\s*[:：]\s*',
            caseSensitive: false),
        '');
    const strip = ' \t\n「『」』【】《》()[]<>"“”。.!！?？:：;；,，*_`#~';
    while (t.isNotEmpty && strip.contains(t[0])) {
      t = t.substring(1).trimLeft();
    }
    while (t.isNotEmpty && strip.contains(t[t.length - 1])) {
      t = t.substring(0, t.length - 1).trimRight();
    }
    return t.replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
  }

  static bool isEchoText(String text, String? prompt) {
    if (prompt == null || prompt.trim().isEmpty) return false;
    final t = normEchoText(text);
    final pr = normEchoText(prompt);
    if (pr.isEmpty) return false;
    if (t == pr) return true;
    if (t.replaceAll(' ', '') == pr.replaceAll(' ', '')) return true;
    if (t == '$pr $pr' || t == '$pr$pr') return true;
    // 短包裹变体只认足够长 prompt,短 prompt(hi)不误杀真回复开头。
    if (pr.length >= 4 && t.contains(pr) && t.length <= pr.length + 12) {
      return true;
    }
    return false;
  }

  // 回声不因 user_type=2 标注豁免:镜像用户消息误标 bot 与
  // 原文复读不可区分,与轮询 isEcho 同判不假认。
  bool _isUserEcho(String text, int? userType) => isEchoText(text, prompt);

  /// 截断标记消费(C2):有界全树扫描——patch_op/patch_value/
  /// content_block 列表内嵌套、心跳/ACK 载荷同查,不只认
  /// message/data/result/payload 四键。键别名 complete:false/
  /// has_more:true、值别名 truncated:2/"truncated"、
  /// finish_reason:"length_limit" 同判。超节点/深度界
  /// fail-closed 记 boundExceeded,不静默放行扫描外截断。
  /// false/stop/end_turn/complete:true/has_more:false 良性。
  void _noteTruncation(Object? root) {
    bool truthy(Object? v) {
      if (v == true) return true;
      if (v is num) return v != 0;
      if (v is String) {
        final s = ChannelFlow.foldConfusables(v)
            .trim()
            .toLowerCase()
            .replaceAll(RegExp(r'[^a-z0-9]'), '');
        if (const {'true', 'yes', 'truncated', 'truncation', 'partial',
                'incomplete', 'length', 'lengthlimit', 'maxtokens'}
            .contains(s)) {
          return true;
        }
        final n = num.tryParse(s);
        return n != null && n != 0;
      }
      return false;
    }

    bool falsy(Object? v) =>
        v == false ||
        (v is num && v == 0) ||
        (v is String &&
            const {'false', 'no', '0', 'incomplete', 'partial', 'truncated'}
                .contains(ChannelFlow.foldConfusables(v)
                    .trim()
                    .toLowerCase()
                    .replaceAll(RegExp(r'[^a-z0-9]'), '')));
    String norm(Object? v) => ChannelFlow.foldConfusables('$v')
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z]'), '');
    var hit = false;
    var nodes = 0;
    var overflow = false;
    void walk(Object? v, int depth) {
      if (overflow) return;
      if (++nodes > 16384 || depth > 16) {
        overflow = true;
        return;
      }
      if (v is Map) {
        for (final e in v.entries) {
          final k = norm(e.key);
          final val = e.value;
          if (const {'truncated', 'istruncated', 'truncation', 'partial',
                  'ispartial', 'incomplete', 'isincomplete', 'hasmore',
                  'hasnext', 'moreavailable'}
                  .contains(k) &&
              truthy(val)) {
            hit = true;
          }
          if (const {'complete', 'iscomplete'}.contains(k) &&
              falsy(val)) {
            hit = true;
          }
          if (const {'finishreason', 'stopreason', 'endreason',
                  'finishstatus', 'stopstatus', 'status', 'state'}
              .contains(k)) {
            final rv = norm(val);
            if (val is String && _isChineseTruncation(val)) hit = true;
            if (const {'length', 'lengthlimit', 'maxtokens', 'maxtoken',
                    'tokenlimit', 'truncated', 'incomplete', 'partial',
                    'maxoutputtokens', 'outputlimit', 'contextlength'}
                    .contains(rv) ||
                rv.contains('truncat') ||
                rv.contains('incomplete') ||
                rv.contains('lengthlimit') ||
                rv.contains('maxtoken')) {
              hit = true;
            }
          }
          walk(val, depth + 1);
          if (overflow) return;
        }
      } else if (v is List) {
        for (final e in v) {
          walk(e, depth + 1);
          if (overflow) return;
        }
      }
    }

    walk(root, 0);
    if (overflow) _noteBoundExceeded('截断扫描');
    if (hit) {
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= '小豆回复截断标记(部分文本)';
    }
  }

  void _holdPending(String? qid, String text, List<dynamic>? blocks) {
    // END 封印后冲突 qid 不再入待槽等第二 END flush 重封。
    if (finished &&
        _sealedAtEnd &&
        qid != null &&
        _sealedQid != null &&
        qid != _sealedQid &&
        qid != questionId) {
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= '小豆封印后冲突待槽';
      return;
    }
    // 待槽界:异 qid 槽数封顶,洪泛不无界累积。
    if (!_pendingFulls.containsKey(qid) && _pendingFulls.length >= 64) {
      _noteBoundExceeded('待槽');
      return;
    }
    // 前缀关系只在同 qid 槽内比长短:跨 qid 前缀逐出会删真槽/
    // 丢真全文(异 qid 长文以真文为前缀冒充),异 qid 互不逐。
    // 只与同 qid 槽比长短;无 id 不继承他人 qid,异 qid 不互逐。
    final old = _pendingFulls[qid];
    if (old == null || text.trim().length >= old.text.trim().length) {
      _pendingFulls[qid] = (text: text, blocks: blocks, qid: qid);
    }
  }

  /// 全文应用门:返回 true 已应用/可应用,false 挂起或丢弃。
  /// 只有成对 ACK 冻结的 questionId 能授权带 id 全文;半对
  /// pendingQuestionId 只是轮询证据,不授权应用(半对锁错时
  /// 已应用全文无回滚)。无 id 全文在 ACK/END 前同样挂起,
  /// 不覆 preACK 补丁;END 后(finished)到达的全文直接应用。
  bool _applyFullBound(String? boundQid, String text, List<dynamic>? blocks) {
    final known = questionId;
    if (boundQid != null && known != null && boundQid != known) {
      return false; // 别轮 FULL/END 更长也不认
    }
    if (boundQid != null && _fullQid != null && boundQid != _fullQid) {
      return false; // 已绑定本轮 qid 的全文不被异 qid 全文覆盖
    }
    if (finished &&
        _sealedAtEnd &&
        !(_sealedQid == null && combinedText.trim().isEmpty)) {
      // 空 END 封印无文本无 qid:首份 post-END 全文放行并封印
      // (下方应用后封 qid),第二份冲突才拒。
      // 裸 END 已释放待槽封印:post-END 冲突 qid 全文不覆写
      // preACK 补丁;无 id 全文与已封印文本冲突(非延伸)同样拒。
      if (boundQid != null && boundQid != _sealedQid && boundQid != known) {
        return false;
      }
      if (boundQid == null &&
          text.trim().isNotEmpty &&
          _fullText.trim().isNotEmpty &&
          !text.trim().startsWith(_fullText.trim()) &&
          !_fullText.trim().contains(text.trim())) {
        return false;
      }
      // 封印文本只许延伸:晚 ACK 冻结的 qid 不授权第二重写
      // (非延伸更长全文覆写封印补丁),冲突记协议停。
      final sealedText = combinedText.trim();
      if (sealedText.isNotEmpty &&
          text.trim().isNotEmpty &&
          !text.trim().startsWith(sealedText) &&
          !sealedText.contains(text.trim())) {
        // 同封 qid 同样只许延伸:同 qid 非延伸更长全文是重写,
        // 不因 qid 相同放行覆写封印文本。
        structuredKind = structuredKind == null
            ? ChannelErrorKind.protocolChanged
            : ChannelFlow.mergeKind(
                structuredKind!, ChannelErrorKind.protocolChanged);
        errorMsg ??= '小豆 END 封印后冲突全文重写';
        return false;
      }
    }
    if (!finished && known == null) {
      _holdPending(boundQid, text, blocks);
      return false;
    }
    if (boundQid != null) _fullQid = boundQid;
    if (text.trim().isNotEmpty && text.trim().length >= _fullText.trim().length) {
      _fullText = text;
    }
    if (blocks != null) _applyBlocks(blocks, overwrite: true, prefixReplace: true);
    // 空 END 后首份 post-END 全文即封印:第二份冲突全文不覆写。
    if (finished) {
      _sealedAtEnd = true;
      _sealedQid ??= boundQid ?? known;
    }
    return true;
  }

  /// 待槽释放:成对 ACK 冻结后同 qid/无 id 全文应用,异 qid 丢弃;
  /// END 收尾(atEnd)时无矛盾证据(半对 qid 不冲突)也应用——
  /// 裸 END/无 ACK 流的待全文不因缺 ACK 整段丢失。
  void _flushPendingFull({bool atEnd = false, bool alreadySealed = false}) {
    if (_pendingFulls.isEmpty) return;
    if (!atEnd && questionId == null) return;
    // 选槽只认配对证据:成对 ACK qid > 半对 qid(END 时)>
    // 唯一槽;无 id 槽仅在无配对 qid 槽时兜底。多异 qid 槽
    // 且无配对证据=冲突,整批不应用并记协议停,不取最长冒充。
    final target = questionId ?? (atEnd ? pendingQuestionId : null);
    ({String text, List<dynamic>? blocks, String? qid})? p;
    if (target != null) {
      p = _pendingFulls[target] ?? _pendingFulls[null];
    } else if (_pendingFulls.length == 1) {
      p = _pendingFulls.values.single;
    }
    final hadConflict = p == null &&
        _pendingFulls.keys.where((k) => k != null).length > 1;
    _pendingFulls.clear();
    if (p == null) {
      if (hadConflict) {
        structuredKind = structuredKind == null
            ? ChannelErrorKind.protocolChanged
            : ChannelFlow.mergeKind(
                structuredKind!, ChannelErrorKind.protocolChanged);
        errorMsg ??= '小豆待槽多 qid 冲突无配对证据';
      }
      return;
    }
    // flush 不覆 END 封印:封印后挂起的冲突 qid 待槽不应用、
    // 不改写 _sealedQid(第二 END flush 重封冒充)。
    if (_sealedAtEnd &&
        p.qid != null &&
        _sealedQid != null &&
        p.qid != _sealedQid &&
        p.qid != questionId) {
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= '小豆 flush 冲突 qid 覆封印';
      return;
    }
    if (p.qid != null) _fullQid = p.qid;
    // 前缀待丢:待全文只是已累积补丁的前缀截断,不应用其
    // blocks 回滚/封印短文,只封 qid。
    final existing = combinedText.trim();
    final prefixOnly = p.text.trim().isNotEmpty &&
        existing.length > p.text.trim().length &&
        existing.startsWith(p.text.trim());
    // flush 覆写门:待全文与已累积补丁互非延伸/包含且补丁非空
    // 时不覆写补丁(冲突全文冒充),记协议停保留补丁文本。
    final flushConflict = existing.isNotEmpty &&
        p.text.trim().isNotEmpty &&
        !p.text.trim().startsWith(existing) &&
        !existing.contains(p.text.trim()) &&
        alreadySealed;
    if (flushConflict) {
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= '小豆 flush 冲突全文覆写封印';
      return;
    }
    if (!prefixOnly) {
      if (p.text.trim().length >= _fullText.trim().length) _fullText = p.text;
      if (p.blocks != null) {
        _applyBlocks(p.blocks!, overwrite: true, prefixReplace: true);
      }
    }
    if (atEnd) {
      _sealedAtEnd = true;
      _sealedQid ??= p.qid ?? target; // 已封印不重封改 qid
    }
  }
  // 半对 ACK 的 qid 只作轮询 reply_id 精确匹配证据,不与后到
  // cid 拼对冻结;cid 半对不单独采信(轮询 cid 以原生结果为准)。
  String? pendingQuestionId;
  bool finished = false;
  int? errorCode;
  String? errorMsg;
  ChannelErrorKind? structuredKind;
  String _fullText = '';
  final _order = <String>[];
  final _blocks = <String, ({String content, bool isCode, String language})>{};

  String get combinedText {
    final joined = StringBuffer();
    for (final id in _order) {
      final b = _blocks[id];
      if (b == null || b.content.isEmpty) continue;
      joined.write(b.isCode ? '\n```${b.language}\n${b.content}\n```\n' : b.content);
    }
    final blocks = joined.toString().trim();
    final full = _fullText.trim();
    // 原版 combined_text 以 chars().count() 比长短;UTF-16
    // length 会让 emoji 块误胜更长的 ASCII 全文。
    if (blocks.runes.length > full.runes.length) return blocks;
    return full.isNotEmpty ? full : blocks;
  }

  /// user_type 严格判定:只有 int 型 2 是 assistant、1 是自己;
  /// 缺失=null(未知,靠其他证据);畸形(2.0/2.5/"2"/bool/容器)
  /// 一律 -999 不认 bot,不得截断/强转冒充。字符串数字同畸形。
  static int? strictUserType(Object? v) => v == null ? null : (v is int ? v : -999);

  // END/error code 消费:第二 END 的 code 照常分类不丢;已定码
  // 只被更具体停号码(429/auth)升级,通用码不覆盖具体码。
  void _noteErrorCode(int? code) {
    if (code == null || code == 0 || code == 200 || code == 10000) return;
    const specific = {429, 401, 403, 710012001, 710012002};
    if (errorCode == null || (specific.contains(code) && !specific.contains(errorCode))) {
      errorCode = code;
    }
    // 裸 END/错误帧带任意非良性错误码(500 等)一律分类停:
    // 具体码定类,通用码 protocolChanged fail-closed,不当成功。
    final kind = switch (code) {
      429 => ChannelErrorKind.rateLimited,
      401 || 403 || 710012001 || 710012002 => ChannelErrorKind.auth,
      _ => ChannelErrorKind.protocolChanged,
    };
    structuredKind = structuredKind == null ? kind : ChannelFlow.mergeKind(structuredKind!, kind);
  }

  void _upsert(String blockId, String text, {required bool overwrite, required bool prefixReplace, bool isCode = false, String language = ''}) {
    if (text.isEmpty && language.isEmpty) return;
    if (!_blocks.containsKey(blockId.trim().isEmpty ? '__default__' : blockId.trim()) &&
        _blocks.length >= 512) {
      _noteBoundExceeded('块数');
      return;
    }
    final key = blockId.trim().isEmpty ? '__default__' : blockId.trim();
    if (key != 'message' && key != 'root_blocks') {
      _blocks.remove('message');
      _blocks.remove('root_blocks');
      _order.removeWhere((id) => id == 'message' || id == 'root_blocks');
    }
    if (!_order.contains(key)) _order.add(key);
    final old = _blocks[key];
    final oldContent = old?.content ?? '';
    final String next;
    if (overwrite || oldContent.isEmpty) {
      next = text;
    } else if (prefixReplace && oldContent.runes.length >= 2 && text.startsWith(oldContent) && text.length >= oldContent.length) {
      next = text;
    } else {
      next = oldContent + text;
    }
    _blocks[key] = (
      content: next,
      isCode: isCode || (old?.isCode ?? false),
      language: language.isNotEmpty ? language : (old?.language ?? ''),
    );
  }

  static String extractBlocksText(List<dynamic> blocks) {
    final parts = StringBuffer();
    for (final raw in blocks.take(512)) {
      if (raw is! Map) continue;
      final b = raw.cast<String, dynamic>();
      final content = b['content'];
      if (content is Map) {
        final cm = content.cast<String, dynamic>();
        final txt = (cm['text_block'] is Map ? cm['text_block'] as Map : null)?['text']?.toString() ?? '';
        if (txt.isNotEmpty) {
          parts.write(txt);
          continue;
        }
        final cb = cm['code_block'];
        if (cb is Map && (cb['code']?.toString() ?? '').isNotEmpty) {
          parts.write('\n```${cb['language'] ?? ''}\n${cb['code']}\n```\n');
          continue;
        }
      }
      if (b['block_type'] == 10000 && (b['text']?.toString() ?? '').isNotEmpty) {
        parts.write(b['text']);
      } else if (content is String && content.isNotEmpty) {
        // 对齐原版 extract_text_from_blocks:content 字符串
        // JSON 只认 code(围栏)/text,无此二键或畸形 JSON
        // 一律丢弃,不把原始 JSON 当回复文本供数。
        final trimmed = content.trim();
        if (trimmed.startsWith('{')) {
          try {
            final inner = jsonDecode(trimmed);
            if (inner is Map) {
              final code = inner['code']?.toString() ?? '';
              if (code.isNotEmpty) {
                parts.write('\n```${inner['language'] ?? ''}\n$code\n```\n');
              } else if ((inner['text']?.toString() ?? '').isNotEmpty) {
                parts.write(inner['text']);
              }
            }
          } catch (_) {}
        } else {
          parts.write(content);
        }
      }
    }
    return parts.toString();
  }

  static String extractMessageText(Map<String, dynamic> msg) {
    final blocks = msg['content_block'];
    if (blocks is List) {
      final txt = extractBlocksText(blocks);
      if (txt.trim().isNotEmpty) return txt;
    }
    // 对齐原版 extract_text_from_message_obj:content 字符串
    // JSON 认 code(围栏)/text,content 对象认 text;此前
    // toString() 会把 Dart Map/原始 JSON 当回复文本。
    final content = msg['content'];
    if (content is String) {
      final trimmed = content.trim();
      if (trimmed.startsWith('{')) {
        try {
          final inner = jsonDecode(trimmed);
          if (inner is Map) {
            final code = inner['code']?.toString() ?? '';
            if (code.isNotEmpty) {
              return '\n```${inner['language'] ?? ''}\n$code\n```\n';
            }
            final t = inner['text']?.toString() ?? '';
            if (t.isNotEmpty) return t;
          }
        } catch (_) {}
      } else if (trimmed.isNotEmpty) {
        return trimmed;
      }
    } else if (content is Map) {
      final t = content['text']?.toString() ?? '';
      if (t.isNotEmpty) return t;
    }
    return msg['text']?.toString() ?? '';
  }

  void _applyBlocks(List<dynamic> blocks, {required bool overwrite, required bool prefixReplace}) {
    // 静默截帽禁止(C2):513 块丢尾即部分冒充完整,超界协议停
    // 带已收 partial;恰 512 良性。
    if (blocks.length > 512) _noteBoundExceeded('块数');
    for (var i = 0; i < blocks.length && i < 512; i++) {
      final raw = blocks[i];
      if (raw is! Map) continue;
      final b = raw.cast<String, dynamic>();
      final bid = (b['block_id']?.toString().isNotEmpty ?? false) ? b['block_id'].toString() : 'block_$i';
      final existing = _blocks[bid]?.content.runes.length ?? 0;
      final content = b['content'];
      final cb = (content is Map ? content['code_block'] : null) ?? b['code_block'];
      if (cb is Map) {
        final code = cb['code']?.toString() ?? '';
        if (!overwrite || code.runes.length >= existing) {
          _upsert(bid, code, overwrite: overwrite, prefixReplace: prefixReplace, isCode: true, language: cb['language']?.toString() ?? '');
        }
        continue;
      }
      // 原版 apply_content_blocks:content 字符串 JSON 的
      // code 入代码块(is_code/language),不入普通文本块。
      if (content is String && content.trim().startsWith('{')) {
        try {
          final inner = jsonDecode(content.trim());
          if (inner is Map && (inner['code']?.toString() ?? '').isNotEmpty) {
            final code = inner['code'].toString();
            if (!overwrite || code.runes.length >= existing) {
              _upsert(bid, code, overwrite: overwrite, prefixReplace: prefixReplace, isCode: true, language: inner['language']?.toString() ?? '');
            }
            continue;
          }
        } catch (_) {}
      }
      final txt = extractBlocksText([b]);
      if (txt.isNotEmpty && (!overwrite || txt.runes.length >= existing)) {
        _upsert(bid, txt, overwrite: overwrite, prefixReplace: prefixReplace);
      }
    }
  }

  String _fallbackBlockId(String raw) {
    if (raw.trim().isNotEmpty) return raw.trim();
    for (final id in _order.reversed) {
      if (id != 'message' && id != 'root_blocks') return id;
    }
    return '__default__';
  }

  /// 中文截断令牌(C1):裸/引号 END 短载荷含截断/过长类
  /// 词即 fail-closed protocolChanged,不当最终全文成功;
  /// 长正文(>40 字)讨论截断话题不误杀。
  bool _isChineseTruncation(String s) {
    final t = s.replaceAll(RegExp(r'''[\s"'“”‘’。．.!！?？:：;；,，、…·\-—_~()（）\[\]【】]'''), '');
    if (t.isEmpty || t.length > 40) return false;
    return const [
      '截断', '内容过长', '内容太长', '输出过长', '回复过长',
      '上下文过长', '输入过长', '超出长度', '长度超限', '长度超出',
      '超过最大长度', '达到长度上限', '内容不完整', '回复不完整',
      '输出不完整', '未完整输出', '生成中断', '回复中断',
    ].any(t.contains);
  }

  /// 中文状态短令牌(C1):引号形与裸形同判,走裸 END 分类
  /// 定 kind(captcha/auth/quota/rateLimit/protocol)。
  bool _isChineseStatusToken(String s) {
    final t = s.trim();
    if (t.isEmpty || t.length > 24) return false;
    if (_isChineseTruncation(t)) return true;
    return const [
      '请求失败', '发送失败', '生成失败', '系统繁忙', '服务繁忙',
      '需要验证码', '请完成验证码', '人机验证', '滑动验证',
      '登录失效', '登录已失效', '未登录', '请先登录', '请登录',
      '额度不足', '额度已用尽', '请求过于频繁', '操作过于频繁',
      '失败', '错误', '异常',
    ].any(t.contains);
  }

  /// 裸 END 分类(C1):非 JSON 的 END 载荷不吞——截断令牌
  /// protocolChanged、错误词按 classifyResponse 定类、畸形
  /// JSON 提取 code 后 protocolChanged,其余非空非良性
  /// fail-closed;仅明确良性令牌(done/ok/success 等)放行。
  void _noteBareEnd(String endData) {
    final token = ChannelFlow.foldConfusables(endData.trim())
        .trim()
        .replaceAll(RegExp(r'''^["'\[]+|["'\]]+$'''), '')
        .trim();
    final norm = token
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '');
    if (const {'done', 'ok', 'success', 'finished', 'complete',
            'completed', 'end', 'stop', 'end_turn', 'natural'}
        .contains(norm)) {
      return;
    }
    void note(ChannelErrorKind kind, String msg) {
      structuredKind = structuredKind == null
          ? kind
          : ChannelFlow.mergeKind(structuredKind!, kind);
      errorMsg ??= msg;
    }

    if (_isChineseTruncation(token)) {
      note(ChannelErrorKind.protocolChanged, '小豆回复截断标记(部分文本)');
      return;
    }
    if (token.contains('验证码') || token.contains('人机验证') ||
        token.contains('滑动验证') || token.contains('滑块')) {
      note(ChannelErrorKind.captcha, token);
      return;
    }
    if (token.contains('登录失效') || token.contains('登录已失效') ||
        token.contains('未登录') || token.contains('请先登录') ||
        token.contains('请登录')) {
      note(ChannelErrorKind.auth, token);
      return;
    }
    if (token.contains('额度不足') || token.contains('额度已用尽')) {
      note(ChannelErrorKind.quotaExhausted, token);
      return;
    }
    if (token.contains('请求过于频繁') || token.contains('操作过于频繁')) {
      note(ChannelErrorKind.rateLimited, token);
      return;
    }
    if (const {'truncated', 'incomplete', 'partial', 'length',
            'length_limit', 'max_tokens', 'max_token', 'token_limit'}
        .contains(norm)) {
      note(ChannelErrorKind.protocolChanged, '小豆回复截断标记(部分文本)');
      return;
    }
    final code = int.tryParse(token);
    if (code != null) {
      _noteErrorCode(code);
      if (errorCode == null) {
        // 良性码(0/200/10000)放行,其余已由 _noteErrorCode 定类。
        return;
      }
      errorMsg ??= '小豆裸 END 错误码 $code';
      return;
    }
    // 畸形 JSON 残片({"code":500):提取错误码定类,无码也协议停。
    final m = RegExp(r'"?(?:error_?code|code|status)"?\s*[:=]\s*(\d{3,9})')
            .firstMatch(endData) ??
        RegExp(r'(?:error|err)[:=_ -](\d{3,9})\s*$', caseSensitive: false)
            .firstMatch(token);
    if (m != null) {
      final c = int.tryParse(m.group(1)!);
      if (c != null) _noteErrorCode(c);
      note(ChannelErrorKind.protocolChanged, '小豆裸 END 畸形载荷');
      return;
    }
    final kind = ChannelFlow.classifyResponse(200, jsonEncode(token));
    if (kind != ChannelErrorKind.unknown &&
        kind != ChannelErrorKind.network) {
      note(kind, token);
      return;
    }
    note(ChannelErrorKind.protocolChanged, '小豆裸 END 非良性载荷: $token');
  }

  void pushEvent(String eventName, String rawData) {
    // 事件/字节总界先于解析:洪泛超界协议停,不无界累积。
    _eventsSeen++;
    _bytesSeen += rawData.length;
    if (_eventsSeen > 10000 || _bytesSeen > 8 * 1024 * 1024) {
      _noteBoundExceeded('事件量');
      return;
    }
    // 事件名归一:大小写/camel/连字符/全角变体(sse_reply_end/
    // ReplyEnd/SSE-REPLY-END)与标准名同判,不漏终态。
    var ev = ChannelFlow.foldConfusables(eventName.trim())
        .replaceAllMapped(
            RegExp(r'([a-z0-9])([A-Z])'), (m) => '${m[1]}_${m[2]}')
        .replaceAllMapped(
            RegExp(r'([A-Z]+)([A-Z][a-z])'), (m) => '${m[1]}_${m[2]}')
        .replaceAll(RegExp(r'[\-\s.]+'), '_')
        .toUpperCase();
    // END/FULL 别名归一:别名 END 同样定终态消费错误码,
    // 不因事件名别名漏终态或把镜像补丁当增量继续拼接。
    if (const {'REPLY_END', 'MSG_END', 'MESSAGE_END', 'STREAM_END', 'END'}.contains(ev)) {
      ev = 'SSE_REPLY_END';
    } else if (const {'FULL_MESSAGE_NOTIFY', 'FULL_MSG', 'MESSAGE_NOTIFY'}.contains(ev)) {
      ev = 'FULL_MSG_NOTIFY';
    }
    // END 后宽限:全文通知与错误帧仍收(END 常先于 FULL_MSG 到达);
    // 其余增量帧终态吸收,不再拼接改写。
    final isErrorEvent = ev == 'STREAM_ERROR' || ev == 'GATEWAY_ERROR' ||
        ev == 'SSE_ERROR' || ev == 'ERROR';
    final isHeartbeat = ev == 'SSE_HEARTBEAT' || ev == 'SSE_LOADING_STATE' || ev == 'STREAM_TIMEOUT_CONTROL';
    if (finished &&
        ev != 'SSE_REPLY_END' &&
        ev != 'FULL_MSG_NOTIFY' &&
        ev != 'SSE_ACK' &&
        !isErrorEvent) {
      // END 后迟到增量:携带封印文本之外的新文本说明 END 时
      // 回复未完,已收部分不得冒充完整——记协议停带 partial;
      // 重放已含文本/心跳良性吸收不误停。
      if (!isHeartbeat && rawData.trim().isNotEmpty) {
        var lateText = '';
        try {
          final d = jsonDecode(rawData.trim());
          if (d is Map) {
            final dm = d.cast<String, dynamic>();
            _noteTruncation(dm);
            // 迟到提取与主路径共用别名表(C2):patch_ops 不漏;
            // 超 64 项不静默截帽,记 boundExceeded。
            var patches = dm['patch_op'] ?? dm['patchOps'] ??
                dm['patch_ops'] ?? dm['ops'];
            if (patches is Map) patches = [patches];
            if (patches is List) {
              if (patches.length > 64) _noteBoundExceeded('迟到补丁数');
              for (final raw in patches.take(64)) {
                if (raw is! Map) continue;
                final pv = raw['patch_value'] ?? raw['patchValue'] ?? raw['value'];
                if (pv is String) lateText += pv;
                if (pv is Map) {
                  lateText += XiaodouSseAccumulator.extractMessageText(
                      pv.cast<String, dynamic>());
                  final tb = pv['text_block'];
                  if (tb is Map) lateText += tb['text']?.toString() ?? '';
                }
              }
            }
            if (lateText.isEmpty) {
              lateText = XiaodouSseAccumulator.extractMessageText(dm);
              final msg = dm['message'];
              if (lateText.isEmpty && msg is Map) {
                lateText = XiaodouSseAccumulator.extractMessageText(
                    msg.cast<String, dynamic>());
              }
            }
          } else if (d is String) {
            lateText = d;
          }
        } catch (_) {
          lateText = rawData.trim();
        }
        final lt = lateText.trim();
        // 子串不判良性(C2):迟到文本只是已收文本中段子串
        // 可能是新内容巧合重叠;仅全文相等或长尾段重放
        // (>=8 且为已收尾段)吸收,其余协议停。
        final sealed = combinedText.trim();
        final replay = lt == sealed ||
            (lt.length >= 8 && sealed.endsWith(lt));
        if (lt.isNotEmpty && !replay && !isEchoText(lt, prompt)) {
          structuredKind = structuredKind == null
              ? ChannelErrorKind.protocolChanged
              : ChannelFlow.mergeKind(
                  structuredKind!, ChannelErrorKind.protocolChanged);
          errorMsg ??= '小豆 END 后迟到增量帧(回复未完)';
        }
      }
      return;
    }
    if (ev == 'SSE_REPLY_END') {
      // 第二 END 不整帧丢弃:首 END 空载荷/通用码后第二 END 的
      // 错误码照常消费分类(具体码升级)、最终文本只增不减,
      // 终态不重复触发、不丢 partial。END 顶层字段不丢 payload:
      // content/text/content_block/message(对象或字符串)/error
      // 嵌套对象与顶层 user_type 一并消费。
      final wasSealedAtEnd = _sealedAtEnd;
      finished = true;
      final endData = rawData.trim();
      if (endData.isNotEmpty) {
        Object? decodedRaw;
        var decodeOk = true;
        try {
          decodedRaw = jsonDecode(endData);
        } catch (_) {
          // 裸 END(C1):非 JSON 载荷分类 fail-closed,不吞。
          decodeOk = false;
          _noteBareEnd(endData);
        }
        if (decodeOk) {
        try {
          var decodedEnd = decodedRaw;
          // 裸 END 形归一:[500]/["500"]/{data:500}/{result:{...}}/
          // 引号包裹码/false 一律展开到内层再分类,不因载荷
          // 形状漏错误码当成功收尾。
          for (var depth = 0; depth < 4; depth++) {
            if (decodedEnd is List && decodedEnd.isNotEmpty) {
              decodedEnd = decodedEnd.first;
            } else if (decodedEnd is Map &&
                (decodedEnd['data'] != null || decodedEnd['result'] != null) &&
                decodedEnd['message'] == null && decodedEnd['content'] == null &&
                decodedEnd['content_block'] == null && decodedEnd['error'] == null &&
                decodedEnd['error_code'] == null && decodedEnd['code'] == null) {
              decodedEnd = decodedEnd['data'] ?? decodedEnd['result'];
            } else if (decodedEnd is String &&
                decodedEnd.trim().length >= 2 &&
                ((decodedEnd.trim().startsWith('"') && decodedEnd.trim().endsWith('"')) ||
                    (decodedEnd.trim().startsWith("'") && decodedEnd.trim().endsWith("'")))) {
              decodedEnd = decodedEnd.trim().substring(1, decodedEnd.trim().length - 1);
            } else {
              break;
            }
          }
          if (decodedEnd == false) {
            structuredKind = structuredKind == null
                ? ChannelErrorKind.protocolChanged
                : ChannelFlow.mergeKind(structuredKind!, ChannelErrorKind.protocolChanged);
            errorMsg ??= '小豆裸 END false';
          }
          if (decodedEnd is num || decodedEnd is String) {
            // 裸 END 载荷:纯错误码(500/"500")分类停,纯错误词
            // (captcha_required 等)按分类停,不当成功收尾。
            final code = decodedEnd is num
                ? (decodedEnd == decodedEnd.roundToDouble() ? decodedEnd.toInt() : null)
                : int.tryParse((decodedEnd as String).trim());
            if (code != null) {
              _noteErrorCode(code);
            } else if (decodedEnd is String && decodedEnd.trim().isNotEmpty) {
              // 引号形与裸形同判(C1):短令牌(truncated/error/
              // captcha_required)走裸 END 分类,非良性协议停;
              // 长文本字符串是最终全文,入封印门不丢弃。
              final s = decodedEnd.trim();
              final tokenLike = (s.length <= 64 &&
                      RegExp(r'^[A-Za-z0-9_.\- :]+$').hasMatch(s)) ||
                  _isChineseStatusToken(s);
              if (tokenLike) {
                _noteBareEnd(s);
              } else {
                final kind =
                    ChannelFlow.classifyResponse(200, jsonEncode(s));
                if (kind != ChannelErrorKind.unknown &&
                    kind != ChannelErrorKind.network &&
                    kind != ChannelErrorKind.protocolChanged) {
                  structuredKind = structuredKind == null
                      ? kind
                      : ChannelFlow.mergeKind(structuredKind!, kind);
                  errorMsg ??= s;
                } else if (!_isUserEcho(s, null)) {
                  _applyFullBound(null, s, null);
                }
              }
            }
          }
          if (decodedEnd is Map) {
            final val = decodedEnd.cast<String, dynamic>();
            _noteTruncation(val);
            final sk = ChannelFlow.structuredErrorKind(val);
            if (sk != null) {
              structuredKind = structuredKind == null ? sk : ChannelFlow.mergeKind(structuredKind!, sk);
            }
            final errObj = val['error'] is Map ? (val['error'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
            _noteErrorCode(int.tryParse('${val['error_code'] ?? val['errorCode'] ?? ''}') ??
                int.tryParse('${val['code'] ?? val['result_code'] ?? val['resultCode'] ?? val['status_code'] ?? val['statusCode'] ?? val['biz_code'] ?? ''}') ??
                int.tryParse('${errObj['error_code'] ?? errObj['code'] ?? errObj['result_code'] ?? ''}'));
            final msgText = [val['error_msg'], val['error_message'], errObj['error_msg'], errObj['message'], errObj['detail'], val['message'] is String ? val['message'] : null]
                .map((e) => e is String ? e.trim() : '')
                .firstWhere((x) => x.isNotEmpty, orElse: () => '');
            if (msgText.isNotEmpty && (sk != null || errorCode != null)) errorMsg ??= msgText;
            final topUt = strictUserType(val['user_type']);
            void takeFinal(Map<String, dynamic> m, int? ut) {
              if (ut != 2 && ut != null) return; // 畸形/自己/系统不认 bot
              final txt = extractMessageText(m);
              if (_isUserEcho(txt, ut)) return; // 用户回声不认最终文本
              final blocks = m['content_block'];
              final bound = _boundQid(m) ?? _boundQid(val);
              // END 冲突 qid 记协议停:别轮 END 全文不静默丢弃
              // 后由后续全文冒充成功收尾。
              final knownQ = questionId ?? _fullQid;
              if (bound != null && knownQ != null && bound != knownQ) {
                structuredKind = structuredKind == null
                    ? ChannelErrorKind.protocolChanged
                    : ChannelFlow.mergeKind(
                        structuredKind!, ChannelErrorKind.protocolChanged);
                errorMsg ??= '小豆 END qid 与本轮冲突';
                return;
              }
              // END 全文只认同 qid:别轮镜像全文更长也不覆盖。
              _applyFullBound(bound, txt,
                  blocks is List ? blocks : null);
            }
            final msg = val['message'];
            if (msg is Map) {
              final m = msg.cast<String, dynamic>();
              takeFinal(m, strictUserType(m['user_type']) ?? topUt);
            } else if (msg is String && msg.trim().isNotEmpty && sk == null && errorCode == null) {
              // message 字符串且无错误证据:最终文本,不当错误信息丢。
              takeFinal({'content': msg}, topUt);
            }
            // 顶层最终文本(content/text/content_block)不因 message
            // 缺失被丢;与 message 文本取更长者,只增不减。
            takeFinal(val, topUt);
          }
        } catch (_) {
          // END 处理异常不吞(C1):协议停带已收 partial。
          structuredKind = structuredKind == null
              ? ChannelErrorKind.protocolChanged
              : ChannelFlow.mergeKind(
                  structuredKind!, ChannelErrorKind.protocolChanged);
          errorMsg ??= '小豆 END 载荷处理异常';
        }
        }
      }
      // END 一律封印(含空 END):空封印后首份全文封 qid,
      // 第二份冲突不覆写;有文本时封印文本只许延伸。
      _sealedAtEnd = true;
      _sealedQid ??= _fullQid ?? questionId ?? pendingQuestionId;
      _flushPendingFull(atEnd: true, alreadySealed: wasSealedAtEnd);
      return;
    }
    final data = rawData.trim();
    if (data.isEmpty) return;
    Object? decoded;
    try {
      decoded = jsonDecode(data);
    } catch (_) {
      if (isErrorEvent) {
        errorMsg = data;
        finished = true;
      }
      return;
    }
    if (decoded is! Map) {
      // 裸形帧不静默丢:列表裹对象展开同门;裸 FULL 文本按无 id
      // 全文入待槽/封印门(错误词先分类停);裸错误帧定终态;
      // 其余畸形记协议停 fail-closed。心跳裸帧良性忽略。
      if (isHeartbeat) return;
      if (decoded is List && decoded.isNotEmpty && decoded.first is Map) {
        pushEvent(ev, jsonEncode(decoded.first));
        return;
      }
      if (isErrorEvent) {
        final code = decoded is num
            ? decoded.toInt()
            : int.tryParse('${decoded ?? ''}'.trim());
        if (code != null) _noteErrorCode(code);
        errorMsg ??= decoded is String && decoded.trim().isNotEmpty
            ? decoded.trim()
            : '小豆流式回复失败';
        finished = true;
        return;
      }
      if (decoded is String && decoded.trim().isNotEmpty &&
          (ev == 'FULL_MSG_NOTIFY' || ev == 'MESSAGE')) {
        final kind =
            ChannelFlow.classifyResponse(200, jsonEncode(decoded.trim()));
        // 具体停号类照停;通用 protocol 只认短错误词形态,
        // 长裸回复文本不被标量分类误杀。
        if (kind != ChannelErrorKind.unknown &&
            kind != ChannelErrorKind.network &&
            (kind != ChannelErrorKind.protocolChanged ||
                RegExp(r'^[A-Za-z0-9_.\- ]+$').hasMatch(decoded.trim()))) {
          structuredKind = structuredKind == null
              ? kind
              : ChannelFlow.mergeKind(structuredKind!, kind);
          errorMsg ??= decoded.trim();
          return;
        }
        if (!_isUserEcho(decoded, null)) {
          _applyFullBound(null, decoded, null);
        }
        return;
      }
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= ev == 'SSE_ACK' ? '小豆裸形 ACK 畸形' : '小豆裸形帧畸形';
      return;
    }
    final val = decoded.cast<String, dynamic>();
    final earlyUserType = strictUserType(val['message'] is Map ? (val['message'] as Map)['user_type'] : null) ?? strictUserType(val['user_type']);
    // 自己消息回显先过滤;ACK 只豁免良性字段,顶层错误仍停。
    if (earlyUserType != 1) {
      final sk = ChannelFlow.structuredErrorKind(val);
      if (sk != null) {
        structuredKind = structuredKind == null ? sk : ChannelFlow.mergeKind(structuredKind!, sk);
      }
      // 心跳/ACK 不豁免截断(C2):载截断标记的心跳/ACK 同样
      // 协议停,不因帧类被 return 吞掉。
      _noteTruncation(val);
    }
    if (isHeartbeat) return;
    if (ev == 'SSE_ACK') {
      // qid/cid 原子冻结:同帧成对首见才一起冻结,半对(只有
      // qid 或只有 cid)不冻结——否则后到他轮 ACK 的另一半与
      // 本轮半对拼成错轮配对,轮询回退认错轮。冻结后后到 ACK
      // 一律不改写;END 后迟到成对 ACK 仍可首冻。
      if (questionId == null && conversationId == null) {
        // 畸形 ACK 安全提取:query_list 非列表/容器型 id/meta
        // 非对象一律不强转崩溃,记协议停 fail-closed;id 只认
        // 字符串/整数标量,容器 toString 不捏造 qid/cid。
        var malformed = false;
        String? scalarId(Object? v) {
          if (v == null) return null;
          if (v is String) return v.trim().isEmpty ? null : v.trim();
          if (v is num && v == v.roundToDouble()) return '${v.toInt()}';
          malformed = true;
          return null;
        }

        Map<dynamic, dynamic>? q;
        final qRaw = val['query_list'] ?? val['queryList'];
        if (qRaw is List) {
          final first = qRaw.firstOrNull;
          if (first is Map) {
            q = first;
          } else if (first != null) {
            malformed = true;
          }
        } else if (qRaw is Map) {
          q = qRaw;
        } else if (qRaw != null) {
          malformed = true;
        }
        final qid = scalarId(q?['question_id'] ?? q?['questionId'] ??
            val['question_id'] ?? val['questionId']);
        final metaRaw = val['ack_client_meta'];
        if (metaRaw != null && metaRaw is! Map) malformed = true;
        final meta = metaRaw is Map ? metaRaw : null;
        final cid = scalarId(meta?['conversation_id'] ??
            meta?['conversationId'] ??
            val['conversation_id'] ??
            val['conversationId']);
        if (malformed) {
          structuredKind = structuredKind == null
              ? ChannelErrorKind.protocolChanged
              : ChannelFlow.mergeKind(
                  structuredKind!, ChannelErrorKind.protocolChanged);
          errorMsg ??= '小豆 ACK 畸形';
        }
        // END 封印后迟到 ACK 与封印 qid 冲突:不冻结授权冲突
        // 全文,记协议停;同 qid 迟到成对 ACK 仍可首冻。
        // 晚 ACK 可冻结但不授权第二重写:封印文本非延伸覆写
        // 在 _applyFullBound 阻断(见封印延伸规则)。
        final sealConflict =
            _sealedAtEnd && qid != null && _sealedQid != null && qid != _sealedQid;
        if (sealConflict) {
          structuredKind = structuredKind == null
              ? ChannelErrorKind.protocolChanged
              : ChannelFlow.mergeKind(
                  structuredKind!, ChannelErrorKind.protocolChanged);
          errorMsg ??= '小豆 ACK 与 END 封印 qid 冲突';
        } else if (qid != null && cid != null) {
          questionId = qid;
          conversationId = cid;
          pendingQuestionId = null;
        } else if (qid != null) {
          // 半对不首锁:后到半对 qid 覆盖先到(先到可能是他轮
          // 残帧锁错);待槽按 qid 分槽保留,释放时只认配对槽,
          // 不再整槽丢弃真回复。
          pendingQuestionId = qid;
        }
        _flushPendingFull();
      }
      return;
    }
    if (isErrorEvent) {
      // END 后错误帧宽限仍收:具体码可升级通用码,解析失败的
      // null 不抹掉先行 errorCode,错误信息不覆盖已定值(??=)。
      _noteErrorCode(int.tryParse('${val['error_code'] ?? val['errorCode'] ?? ''}') ??
          int.tryParse('${val['code'] ?? ''}'));
      errorMsg ??= [val['error_msg'], val['message'], val['error_message']]
          .map((e) => e?.toString()?.trim() ?? '')
          .firstWhere((s) => s.isNotEmpty, orElse: () => '小豆流式回复失败');
      finished = true;
      return;
    }
    final userType = strictUserType(val['message'] is Map ? (val['message'] as Map)['user_type'] : null) ?? strictUserType(val['user_type']);
    // user_type:1=自己,2=assistant,其余(system 等)一律不入回复。
    if (userType != null && userType != 2) return;
    // 截断已在心跳/ACK 前统一全树扫描(见上),此处不重复。
    if (ev == 'FULL_MSG_NOTIFY') {
      final msg = (val['message'] is Map ? val['message'] as Map : null)?.cast<String, dynamic>() ?? val;
      final msgUt = strictUserType(msg['user_type']);
      if (msgUt == 2 || (msgUt == null && (userType == 2 || userType == null))) {
        final txt = extractMessageText(msg);
        if (!_isUserEcho(txt, msgUt ?? userType)) {
          final blocks = msg['content_block'];
          // FULL 只认同 qid:别轮全文更长不覆盖本轮,无 id 全文
          // 按既有相序认;带 id 且 qid 未知先挂起待 ACK 配对。
          _applyFullBound(_boundQid(msg) ?? _boundQid(val), txt,
              blocks is List ? blocks : null);
        }
      }
      return;
    }
    var handledPatch = false;
    // 补丁别名与裸形:patchOps/ops 同认;单对象降级单补丁;
    // patch_op 非列表/非对象畸形记协议不静默走 generic 绕门。
    var patches = val['patch_op'] ?? val['patchOps'] ?? val['patch_ops'] ??
        val['ops'];
    if (patches is Map) patches = [patches];
    if (patches != null && patches is! List) {
      handledPatch = true;
      structuredKind = structuredKind == null
          ? ChannelErrorKind.protocolChanged
          : ChannelFlow.mergeKind(
              structuredKind!, ChannelErrorKind.protocolChanged);
      errorMsg ??= '小豆补丁畸形';
      patches = null;
    }
    if (patches is List) {
      // preACK 补丁界强制:ACK 冻结前补丁量封顶,超界协议停
      // 不继续拼接无界文本冒充回复。
      if (questionId == null) {
        _preAckPatchOps += patches.length;
        _preAckPatchChars += rawData.length;
        if (_preAckPatchOps > 2000 || _preAckPatchChars > 262144) {
          _noteBoundExceeded('preACK 补丁');
          return;
        }
      }
      // 静默截帽禁止(C2):post-ACK 2001 项 take(2000) 丢尾
      // 即部分冒充完整,超界协议停;恰 2000 良性。
      if (patches.length > 2000) _noteBoundExceeded('补丁数');
      for (final raw in patches.take(2000)) {
        if (raw is! Map) {
          // 非对象补丁项不静默丢:记协议停, handledPatch 防
          // generic 通道绕补丁门拼接。
          handledPatch = true;
          structuredKind = structuredKind == null
              ? ChannelErrorKind.protocolChanged
              : ChannelFlow.mergeKind(
                  structuredKind!, ChannelErrorKind.protocolChanged);
          errorMsg ??= '小豆补丁项畸形';
          continue;
        }
        handledPatch = true;
        final p = raw.cast<String, dynamic>();
        final prefixReplace = (p['patch_type'] is num ? (p['patch_type'] as num).toInt() : int.tryParse('${p['patch_type'] ?? ''}')) != 1;
        // 裸 patch_value 字符串即文本补丁,不因非对象丢弃/绕门。
        final pvRaw = p['patch_value'] ?? p['patchValue'] ?? p['value'];
        final pv = pvRaw is Map
            ? pvRaw.cast<String, dynamic>()
            : pvRaw is String && pvRaw.isNotEmpty
                ? <String, dynamic>{'content': pvRaw}
                : const <String, dynamic>{};
        // 镜像补丁只认同 qid:补丁带异 qid 不拼入本轮。
        final patchQid = _boundQid(p) ?? _boundQid(pv);
        final knownQid = questionId ?? pendingQuestionId;
        if (patchQid != null && knownQid != null && patchQid != knownQid) continue;
        final topId = _fallbackBlockId(p['patch_object']?.toString() ?? '');
        final blocks = pv['content_block'];
        if (blocks is List) _applyBlocks(blocks, overwrite: false, prefixReplace: prefixReplace);
        final txt = (pv['text_block'] is Map ? pv['text_block'] as Map : null)?['text']?.toString() ?? '';
        if (txt.isNotEmpty) _upsert(topId, txt, overwrite: false, prefixReplace: prefixReplace);
        final cb = pv['code_block'];
        if (cb is Map) {
          _upsert(topId, cb['code']?.toString() ?? '',
              overwrite: false, prefixReplace: prefixReplace, isCode: true, language: cb['language']?.toString() ?? '');
        }
        final contentVal = pv['content'];
        if (contentVal is String && contentVal.isNotEmpty) {
          // 原版 patch content 字符串 JSON 认 code/text,
          // 畸形/无此二键丢弃,不把原始 JSON 拼进回复。
          if (contentVal.trimLeft().startsWith('{')) {
            try {
              final inner = jsonDecode(contentVal.trim());
              if (inner is Map) {
                final code = inner['code']?.toString() ?? '';
                if (code.isNotEmpty) {
                  _upsert(topId, code, overwrite: false, prefixReplace: prefixReplace, isCode: true, language: inner['language']?.toString() ?? '');
                } else if ((inner['text']?.toString() ?? '').isNotEmpty) {
                  _upsert(topId, inner['text'].toString(), overwrite: false, prefixReplace: prefixReplace);
                }
              }
            } catch (_) {}
          } else {
            _upsert(topId, contentVal, overwrite: false, prefixReplace: prefixReplace);
          }
        } else if (contentVal is Map) {
          final t = (contentVal['text_block'] is Map ? contentVal['text_block'] as Map : null)?['text']?.toString() ?? contentVal['content']?.toString() ?? '';
          if (t.isNotEmpty) _upsert(topId, t, overwrite: false, prefixReplace: prefixReplace);
        }
      }
    }
    if (!handledPatch) {
      // generic message/content_block 不绕待槽:与 FULL 同门——
      // 成对 ACK 前挂起、异 qid 丢弃、END 后直达。顶层
      // content_block 此前无 qid 核查直接拼接,是绕槽通道。
      final msg = val['message'];
      final msgUt = msg is Map ? strictUserType(msg['user_type']) : null;
      // generic 封印延伸门:END 后 generic 全文/块与封印文本
      // 互非延伸即冲突重写,不绕 _applyFullBound 覆写补丁。
      bool sealOk(String txt) {
        if (!finished || !_sealedAtEnd) return true;
        final sealedText = combinedText.trim();
        return sealedText.isEmpty ||
            txt.trim().isEmpty ||
            txt.trim().startsWith(sealedText) ||
            sealedText.contains(txt.trim());
      }

      bool authorized(String? bound) =>
          // END 封印后 generic 通道同门:冲突 qid 不绕槽覆写补丁。
          !(finished &&
              _sealedAtEnd &&
              bound != null &&
              bound != _sealedQid &&
              bound != questionId) &&
          (finished || (questionId != null && (bound == null || bound == questionId)));
      if (msg is Map && (msgUt == 2 || msgUt == null)) {
        final m = msg.cast<String, dynamic>();
        final bound = _boundQid(m) ?? _boundQid(val);
        final txt = extractMessageText(m);
        if (!_isUserEcho(txt, msgUt)) {
          final blocks = m['content_block'];
          if (!sealOk(txt)) {
            structuredKind = structuredKind == null
                ? ChannelErrorKind.protocolChanged
                : ChannelFlow.mergeKind(
                    structuredKind!, ChannelErrorKind.protocolChanged);
            errorMsg ??= '小豆 generic 封印后冲突重写';
          } else if (authorized(bound)) {
            if (blocks is List) {
              _applyBlocks(blocks, overwrite: true, prefixReplace: true);
            } else if (_blocks.isEmpty && txt.trim().isNotEmpty) {
              _upsert('message', txt, overwrite: false, prefixReplace: true);
            }
          } else if (questionId == null) {
            _holdPending(bound, txt, blocks is List ? blocks : null);
          }
        }
      }
      final blocks = val['content_block'];
      if (blocks is List && msg is! Map) {
        final bound = _boundQid(val);
        final txt = extractBlocksText(blocks);
        if (!_isUserEcho(txt, userType)) {
          if (!sealOk(txt)) {
            structuredKind = structuredKind == null
                ? ChannelErrorKind.protocolChanged
                : ChannelFlow.mergeKind(
                    structuredKind!, ChannelErrorKind.protocolChanged);
            errorMsg ??= '小豆 generic 封印后冲突重写';
          } else if (authorized(bound)) {
            _applyBlocks(blocks, overwrite: false, prefixReplace: false);
          } else if (questionId == null) {
            _holdPending(bound, txt, blocks);
          }
        }
      }
    }
  }
}

/// 轮询回退找回复(对照原版 find_assistant_reply_in_recent):
/// user_type=2 且 reply_id=question_id 或 create_time>=started-2。
String? findXiaodouReplyInRecent(
  List<Map<String, dynamic>> messages, {
  String? questionId,
  String? conversationId,
  required int startedSec,
  String? prompt,
}) {
  int userType(Map<String, dynamic> m) =>
      XiaodouSseAccumulator.strictUserType(m['user_type']) ?? -1;
  int createTime(Map<String, dynamic> m) =>
      (m['create_time'] is num ? (m['create_time'] as num).toInt() : int.tryParse('${m['create_time'] ?? ''}')) ?? 0;
  bool cidOk(Map<String, dynamic> m) {
    final cid = m['conversation_id']?.toString()?.trim() ??
        m['conversationId']?.toString()?.trim() ?? '';
    return conversationId == null ||
        conversationId.isEmpty ||
        cid.isEmpty ||
        cid == conversationId;
  }
  bool timeOk(Map<String, dynamic> m) {
    final t = createTime(m);
    // 有时间戳须落在发送窗内;缺时间戳靠 qid+cid 配对证据。
    return t <= 0 || (t >= startedSec - 2 && t <= startedSec + 3600);
  }
  bool isEcho(Map<String, dynamic> m) {
    // 用户回声排除:消息 id 本身就是 qid(用户消息)不论
    // user_type 标注一律回声;文本与 prompt 原文相同一律不认
    // ——bot 标注+reply_id=qid+原文复读与回声不可区分,
    // 证据纠正不假认。
    final mid = (m['id'] ?? m['message_id'])?.toString()?.trim() ?? '';
    if (questionId != null && questionId.isNotEmpty && mid == questionId) {
      return true;
    }
    if (XiaodouSseAccumulator.isEchoText(
        XiaodouSseAccumulator.extractMessageText(m), prompt)) {
      return true;
    }
    return false;
  }
  // 轮询消息洪封顶:只扫前 512 条(recent 合法 limit 12)。
  final capped = messages.length > 512 ? messages.sublist(0, 512) : messages;
  final indexed = [for (var i = 0; i < capped.length; i++) (i, capped[i])];
  // qid+cid+时间窗三配对:待 qid(半对 ACK)轮询时会话 qid 池
  // 里异 cid/异时间窗的同 qid 消息不认;无 qid 命中才回退
  // 时间窗+cid 过滤。user_type 缺失时 reply_id=qid+cid+时间
  // 三证据齐才认 bot,回声单独排除。
  // user_type 缺失证据门更严:reply_id=qid 外还须 cid 实配
  // (本轮 cid 已知时非空且相等)与 create_time 实落窗内。
  bool weakEvidenceOk(Map<String, dynamic> m) {
    if (m['user_type'] != null) return true;
    final cid = m['conversation_id']?.toString()?.trim() ??
        m['conversationId']?.toString()?.trim() ?? '';
    if (conversationId != null && conversationId.isNotEmpty &&
        cid != conversationId) {
      return false;
    }
    final t = createTime(m);
    return t > 0 && t >= startedSec - 2 && t <= startedSec + 3600;
  }
  final qidMatched = [
    for (final e in indexed)
      if ((userType(e.$2) == 2 || e.$2['user_type'] == null) &&
          questionId != null &&
          questionId.isNotEmpty &&
          (e.$2['reply_id']?.toString()?.trim() ?? '') == questionId &&
          cidOk(e.$2) &&
          timeOk(e.$2) &&
          weakEvidenceOk(e.$2) &&
          !isEcho(e.$2))
        e,
  ];
  final pool = qidMatched.isNotEmpty
      ? qidMatched
      : [
          for (final e in indexed)
            if (userType(e.$2) == 2 &&
                // 他轮不回退:带非空 reply_id 且不等于本轮 qid 的消息排除;
                // 无 reply_id 才许时间窗回退。未来时刻封顶防他轮冒充。
                ((e.$2['reply_id']?.toString()?.trim() ?? '').isEmpty ||
                    e.$2['reply_id'].toString().trim() == questionId) &&
                createTime(e.$2) >= startedSec - 2 &&
                createTime(e.$2) <= startedSec + 3600 &&
                cidOk(e.$2) &&
                !isEcho(e.$2))
              e,
        ];
  // 排序:create_time 升序(同刻保持原序),recent 列表常倒序下发,
  // 不排序拼接会把回复段落颠倒。
  pool.sort((a, b) {
    final d = createTime(a.$2).compareTo(createTime(b.$2));
    return d != 0 ? d : a.$1.compareTo(b.$1);
  });
  var merged = '';
  for (final e in pool) {
    final txt = XiaodouSseAccumulator.extractMessageText(e.$2).trim();
    if (txt.isEmpty) continue;
    // 原版 merge_distinct_text_segment:已含段跳过、段含
    // 全文则替换、否则追加;此前只认 startsWith,子串段
    // 会重复追加、非前缀包含会双份拼接。
    if (merged.isEmpty) {
      merged = txt;
    } else if (merged.contains(txt)) {
      continue;
    } else if (txt.contains(merged)) {
      merged = txt;
    } else {
      merged = '$merged\n\n$txt';
    }
  }
  return merged.isEmpty ? null : merged;
}

abstract final class XiaodouSender {
  /// 出站清单(目的地):新增出站须先改此处并过风险评审。
  static const outboundEndpoints = <String>[
    'POST api-normal.doubao.com/chat/completion',
    'POST api-normal.doubao.com/im/chain/recent_conv (cmd 3200)',
    'POST api-normal.doubao.com/alice/user/launch/core (无 bot 时取 bot_id)',
  ];

  /// 能力描述符:受理点可观测(ACK/文本/终态)且已接线。
  /// 注意 registry 默认描述符/硬白名单翻转在注册表切片,
  /// 本处声明不单独放行 provider 面派发。
  static const capability = ProviderCapabilityDescriptor(
    channel: AccountChannel.xiaodou,
    quota: QuotaCapability.fetched,
    supportsOnAccepted: true,
  );

  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    bool clearContext = false,
    XiaodouTransport? transport,
    XiaodouPollTransport? pollTransport,
    Duration pollDelay = const Duration(milliseconds: 1500),
    int? nowMs,
    OnAccepted? onAccepted,
  }) async {
    if (account.channel != AccountChannel.xiaodou) {
      throw XiaodouSendException('小豆渠道账号不匹配,拒绝发送',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.protocolChanged);
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw XiaodouSendException('小豆 prompt 为空或超长,拒绝发送',
          outcome: TurnOutcome.notSubmitted);
    }
    final guardBlock = ChannelFlow.sendOnceGuardBlock(
        account, DateTime.now().millisecondsSinceEpoch);
    if (guardBlock != null) {
      throw XiaodouSendException(guardBlock.message,
          outcome: TurnOutcome.notSubmitted, kind: guardBlock.kind);
    }
    try {
      ChannelFlow.requireVerifiedSend(account);
    } on ChannelSendException catch (e) {
      throw XiaodouSendException(e.message,
          outcome: TurnOutcome.notSubmitted, kind: e.kind);
    }
    // 门 epoch:注入 transport 与生产原生桥同查,直调 sendOnce
    // 不得绕门(无 Zone epoch 时捕获当前 epoch 逐阶段复查)。
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    void gateStep({required bool submittedPhase, String partialText = ''}) {
      try {
        AccountChannelGate.requireEpoch(AccountChannel.xiaodou, epoch0);
      } on AccountGateClosedException {
        throw XiaodouSendException('小豆发送期间渠道门翻转',
            outcome: submittedPhase ? TurnOutcome.unknown : TurnOutcome.notSubmitted,
            partialText: partialText);
      }
    }

    // onAccepted 恰一次:只在受理证据确立后 await(ACK
    // question_id/助手文本/终态/POST_ 或结构化错误);PRE_/
    // 未知相不触发,不冒充已受理。落盘失败中止上抛
    // submitted,受理不可逆绝不重发。
    var acceptedFired = false;
    Future<void> fireAccepted({String partialText = ''}) async {
      if (onAccepted == null || acceptedFired) return;
      acceptedFired = true;
      try {
        await onAccepted();
      } catch (e) {
        throw XiaodouSendException('小豆已受理但 accepted 落盘失败,中止不重发: $e',
            outcome: TurnOutcome.submitted, partialText: partialText);
      }
    }

    gateStep(submittedPhase: false);
    final t = transport ?? AccountProfileStoreBridge.xiaodouSend;
    final startedMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final XiaodouNativeResult result;
    try {
      result = await t(account, prompt: prompt, clearContext: clearContext);
    } on XiaodouSendException catch (e) {
      if (e.outcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: e.partialText);
      }
      rethrow;
    } catch (e) {
      // 原生错误码带阶段前缀:PRE_=提交前,POST_=已提交,其余未知。
      final s = e is PlatformException ? e.code : '$e';
      final kind = ChannelFlow.classifyNativeError(s);
      var partial = '';
      ChannelErrorKind? structured;
      String? accError;
      if (e is PlatformException && e.details is String) {
        final acc = XiaodouSseAccumulator(prompt: prompt);
        for (final line in (e.details as String).split('\n')) {
          if (acc.boundExceeded) break; // 原生洪:超界停扫不空转
          final tab = line.indexOf('\t');
          if (tab > 0) acc.pushEvent(line.substring(0, tab), line.substring(tab + 1));
        }
        partial = acc.combinedText;
        structured = acc.structuredKind;
        accError = acc.errorMsg;
      }
      // 相位:POST_/部分文本/结构错误证据即已提交;PRE_ 仅无证据
      // 确认未提交;auth 字样只定 kind 不推断三态。
      final hasPost = RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(s);
      final hasPre = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(s);
      final outcome = hasPost || partial.isNotEmpty || structured != null || accError != null
          ? TurnOutcome.submitted
          : hasPre
              ? TurnOutcome.notSubmitted
              : TurnOutcome.unknown;
      var mergedKind = kind;
      if (structured != null) mergedKind = ChannelFlow.mergeKind(mergedKind, structured);
      if (accError != null) mergedKind = ChannelFlow.mergeKind(mergedKind, ChannelFlow.classifyNativeError(accError));
      // 出站后门翻转:PRE_ 未提交结论失效,按 unknown 停号。
      final effOutcome = outcome == TurnOutcome.notSubmitted &&
              AccountChannelGate.epoch != epoch0
          ? TurnOutcome.unknown
          : outcome;
      if (effOutcome == TurnOutcome.submitted) {
        await fireAccepted(partialText: partial);
      }
      if (s.contains('XIAODOU_NEEDS_AUTH')) {
        throw XiaodouSendException('小豆登录已失效', outcome: effOutcome,
            kind: ChannelFlow.mergeKind(ChannelErrorKind.auth, mergedKind), partialText: partial);
      }
      throw XiaodouSendException(
          effOutcome == TurnOutcome.notSubmitted ? '小豆提交前失败: $s' : '小豆发送失败(不重发): $s',
          outcome: effOutcome, kind: mergedKind, partialText: partial);
    }
    final acc = XiaodouSseAccumulator(prompt: prompt);
    for (final (ev, data) in result.events) {
      if (acc.boundExceeded) break; // 原生事件洪超界停收
      acc.pushEvent(ev, data);
    }
    // transport 返回后复查 epoch:翻转则结局未知停号(已出站),
    // 带已收部分文本,不以新代际续跑轮询。
    gateStep(submittedPhase: true, partialText: acc.combinedText);
    // 受理证据:ACK qid/助手文本/终态/错误码任一即已受理,
    // 轮询等待前先落 accepted;全无证据(空流)不触发,待
    // 轮询找到本轮回复才算受理证据(见下)。
    if (acc.questionId != null ||
        acc.pendingQuestionId != null ||
        acc.combinedText.isNotEmpty ||
        acc.finished ||
        acc.errorCode != null ||
        acc.errorMsg != null ||
        acc.structuredKind != null) {
      await fireAccepted(partialText: acc.combinedText);
    }
    if (acc.errorCode == 710012001 || acc.errorCode == 710012002) {
      // SSE 已开流收到 auth 码=已提交,auth 只定 kind 不降三态。
      throw XiaodouSendException('小豆登录态已失效 (${acc.errorCode})',
          outcome: TurnOutcome.submitted,
          kind: ChannelErrorKind.auth, partialText: acc.combinedText);
    }
    // 部分文本+任意错误码(429/500/风控):先抛分类停,不当
    // 成功掩盖冷却。裸 END code500 同样在此停。
    if (acc.errorCode != null || acc.errorMsg != null) {
      throw XiaodouSendException(
        acc.errorMsg ?? '小豆错误码 ${acc.errorCode}',
        outcome: TurnOutcome.submitted,
        kind: acc.structuredKind ??
            (acc.errorCode == 429
                ? ChannelErrorKind.rateLimited
                : acc.errorMsg != null
                    ? ChannelFlow.classifyNativeError(acc.errorMsg!)
                    : ChannelErrorKind.protocolChanged),
        partialText: acc.combinedText,
      );
    }
    if (acc.structuredKind != null && acc.errorMsg == null) {
      throw XiaodouSendException('小豆结构化错误体', outcome: TurnOutcome.submitted,
          kind: acc.structuredKind!, partialText: acc.combinedText);
    }
    var text = acc.combinedText;
    var pollCompleted = false;
    // 空/未完:recent_conv 轮询回退(原版 6 次×1.5s),不重发。
    if (text.isEmpty || !acc.finished) {
      final poll = pollTransport ?? AccountProfileStoreBridge.xiaodouRecent;
      var prevFound = '';
      // 末轮确认:第 6 轮首次找到完整文本时多给确认轮(上限 8),
      // 不因确认轮数耗尽把已找到的全文误判截断。
      for (var i = 0; i < 8 && !pollCompleted && (text.isEmpty || !acc.finished || prevFound.isNotEmpty); i++) {
        if (i >= 6 && prevFound.isEmpty) break;
        if (pollDelay > Duration.zero) await Future<void>.delayed(pollDelay);
        gateStep(submittedPhase: true, partialText: text);
        try {
          final messages = await poll(account, limit: 12);
          final found = findXiaodouReplyInRecent(
            messages,
            questionId: acc.questionId ?? acc.pendingQuestionId,
            conversationId: acc.conversationId ?? result.conversationId,
            startedSec: startedMs ~/ 1000,
            prompt: prompt,
          );
          if (found != null && found.isNotEmpty) {
            await fireAccepted(partialText: found);
            if (found == prevFound && found.length >= text.length) {
              text = found; pollCompleted = true;
            } else if (found.length > text.length) {
              text = found;
              pollCompleted = acc.finished;
            }
            prevFound = found;
          }
        } catch (e) {
          // accepted 落盘失败不得被分类吞掉;轮询在 POST 后,
          // 自报 notSubmitted 不得回 pending 重发,归一 submitted。
          if (e is XiaodouSendException) {
            throw XiaodouSendException(e.message,
                outcome: TurnOutcome.submitted,
                kind: e.kind,
                partialText: e.partialText.isNotEmpty ? e.partialText : text);
          }
          // 轮询 429/auth/风控不得吞:重抛停号带部分文本。
          final kind = ChannelFlow.classifyNativeError(e is PlatformException ? e.code : '$e');
          if (kind != ChannelErrorKind.network && kind != ChannelErrorKind.unknown) {
            throw XiaodouSendException('小豆轮询失败: $e',
                outcome: TurnOutcome.submitted, kind: kind, partialText: text);
          }
          break; // 网络抖动不掩盖已提交事实
        }
      }
    }
    if (!acc.finished && !pollCompleted && text.isNotEmpty) {
      // 轮询补全后仍未终态:部分文本抛错不冒充完整回复。
      throw XiaodouSendException('小豆流未终态(截断)', outcome: TurnOutcome.submitted, partialText: text);
    }
    // 终态门复查:轮询 await 期间翻转不认领回复成功。
    gateStep(submittedPhase: true, partialText: text);
    if (text.isEmpty) {
      // 已提交但无有效回复:小豆永不 DOM 回退,只如实抛。
      throw XiaodouSendException(
        acc.errorMsg ?? '小豆未返回有效回复(已提交,不重发)',
        outcome: TurnOutcome.submitted,
        kind: acc.errorCode == 429 ? ChannelErrorKind.rateLimited : ChannelFlow.classifyNativeError(acc.errorMsg ?? ''),
      );
    }
    return text;
  }

  /// 完整一轮:门/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    XiaodouTransport? transport,
    XiaodouPollTransport? pollTransport,
    int? nowMs,
    AccountReservation? existingReservation,
    OnAccepted? onAccepted,
  }) async {
    AccountChannelGate.require(AccountChannel.xiaodou);
    // epoch 入口冻结:选号/markUsed/相位推进期间翻转不得靠
    // 发送前重捕获新 epoch 洗白旧代际发送(同 Hark)。
    final entryEpoch = AccountChannelGate.epoch;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.xiaodou, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.xiaodou,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw XiaodouSendException('小豆账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    final gateEpoch = entryEpoch;
    var egressStarted = false;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw XiaodouSendException('小豆登录未经 cookie 核实(用户自证),拒绝协议发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.hasProxy) {
        throw XiaodouSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw XiaodouSendException('小豆启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(AccountChannel.xiaodou, account.id);
      } catch (_) {
        throw XiaodouSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw XiaodouSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      // 出站前 epoch 复查:入口后翻转(关/关后重开)一律未
      // 提交拒发,不沿用旧选号/额度快照续打。
      try {
        AccountChannelGate.requireEpoch(AccountChannel.xiaodou, gateEpoch);
      } on AccountGateClosedException {
        throw XiaodouSendException('发送前渠道门翻转,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      egressStarted = true;
      final result = await runZoned(
          () => sendOnce(account, prompt,
              transport: transport, pollTransport: pollTransport, onAccepted: onAccepted),
          zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw XiaodouSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw XiaodouSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on XiaodouSendException catch (e) {
      final eff = egressStarted && AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
          ? XiaodouSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind, partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind, originalError: eff, outcome: eff.outcome);
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: eff.outcome != TurnOutcome.unknown); } catch (_) {}
      }
      throw eff;
    } catch (_) {
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: !phaseSubmitting); } catch (_) {}
      }
      rethrow;
    } finally {
      AntiBanPolicy.endInFlight(reservation.token);
      try { await store.clearBusy(account, expectedBusyUntilMs: now + 660000); } catch (_) {}
      if (existingReservation == null) AntiBanPolicy.releaseReservation(reservation.token);
    }
  }
}

/// 注册小豆账号执行器:只认 verified(cookie 核实)账号,
/// 用户自证账号不注册、selectable 恒 false。未联调实验性。
void registerXiaodouExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.xiaodou || a.authSource != AuthSource.verified || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        channel: AccountChannel.xiaodou,
        send: (prompt, {reservation}) => XiaodouSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
        sendWithAccepted: (prompt, {reservation, required onAccepted}) =>
            XiaodouSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation, onAccepted: onAccepted),
      ),
    );
  }
}
