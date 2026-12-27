// custom 站点 allowlist 与预设(期4d 定版):
// - allowlist 只认精确 origin(https://host[:port] 规范形),
//   永不接受 '*'/通配子域/后缀匹配:允许 chatgpt.com 不等于
//   允许 evil.chatgpt.com 或 chatgpt.com.evil.example。
// - 预设只是数据(站点/选择器),不是授权:预设 origin 仍须
//   用户逐 origin opt-in 进 gate customOrigins 才可登录/发送,
//   预设存在不自动开门。
// - 非规范形(大写 host、尾点、尾斜杠、:443、userinfo、
//   path/query/fragment、http、私网/回环伪装)一律拒绝,
//   不做静默归一扩权;校验单源复用 gate isValidCustomOrigin。
// - 发送面走 DOM(见 dom_sender 诚实标注):login-only 会话
//   复用,无协议受理回执,partial 只能靠原生截断/稳定窗标记。
import '../gate/account_channel_gate.dart' show isValidCustomOrigin;
import 'dom_sender.dart' show DomSiteAdapter;

/// custom 站点预设(纯数据,未真机联调,选择器站点改版即断)。
class CustomSitePreset {
  const CustomSitePreset({
    required this.id,
    required this.label,
    required this.origin,
    required this.loginUrl,
    required this.adapter,
    required this.riskNote,
  });
  final String id;
  final String label;

  /// 精确 origin,须与 allowlist/gate customOrigins 逐字相等。
  final String origin;
  final String loginUrl;
  final DomSiteAdapter adapter;
  final String riskNote;
}

// 选择器对齐 MAAM site_adapters.rs generic 适配器(顺序即
// 优先级);此前 submit 优先、缺 data-testid/aria-busy、
// assistant 用 .markdown/[class*=assistant] 弱选择器与
// 原版及 dom_sender generic 均不一致。
const _genericComposer = ['textarea', '[contenteditable="true"]', '[role="textbox"]'];
const _genericSend = [
  'button[data-testid*="send" i]',
  'button[aria-label*="Send" i]',
  'button[aria-label*="发送"]',
  'button[type="submit"]',
];
const _genericStop = [
  'button[aria-label*="Stop" i]',
  'button[aria-label*="停止"]',
  'button[data-testid*="stop" i]',
  '[aria-busy="true"]',
];
const _genericAssistant = [
  '[data-message-author-role="assistant"]',
  '[data-role="assistant"]',
  '[data-testid*="assistant" i]',
];

DomSiteAdapter _adapter({
  List<String> composer = _genericComposer,
  List<String> send = _genericSend,
  List<String> stop = _genericStop,
  List<String> assistant = _genericAssistant,
  bool preferEnterSubmit = false,
}) =>
    DomSiteAdapter(
      composerSelectors: composer,
      sendButtonSelectors: send,
      stopButtonSelectors: stop,
      assistantSelectors: assistant,
      preferEnterSubmit: preferEnterSubmit,
    );

/// 预设表:chatgpt/claude/deepseek/kimi。仅数据,不构成
/// allowlist;逐 origin opt-in 后才可用(见文件头)。
final customSitePresets = <CustomSitePreset>[
  CustomSitePreset(
    id: 'chatgpt',
    label: 'ChatGPT',
    origin: 'https://chatgpt.com',
    loginUrl: 'https://chatgpt.com/',
    // ChatGPT 选择器对齐 MAAM site_adapters.rs dot 适配器
    // (含 prefer_enter_submit=true),不退化 generic。
    adapter: _adapter(
      composer: const [
        '#prompt-textarea',
        'textarea[data-id]',
        'div[contenteditable="true"][id="prompt-textarea"]',
        'textarea',
      ],
      send: const [
        'button[data-testid="send-button"]',
        'button[aria-label*="Send" i]',
        'button[type="submit"]',
      ],
      stop: const [
        'button[data-testid="stop-button"]',
        'button[aria-label*="Stop" i]',
      ],
      assistant: const [
        '[data-message-author-role="assistant"]',
        '[data-testid*="conversation-turn" i]',
      ],
      preferEnterSubmit: true,
    ),
    riskNote: 'DOM 会话复用,自动化可能触发站点风控/封号;无协议受理回执。',
  ),
  CustomSitePreset(
    id: 'claude',
    label: 'Claude',
    origin: 'https://claude.ai',
    loginUrl: 'https://claude.ai/',
    adapter: _adapter(composer: const ['div[contenteditable="true"]', ..._genericComposer]),
    riskNote: 'DOM 会话复用,自动化可能触发站点风控/封号;无协议受理回执。',
  ),
  CustomSitePreset(
    id: 'deepseek',
    label: 'DeepSeek',
    origin: 'https://chat.deepseek.com',
    loginUrl: 'https://chat.deepseek.com/',
    adapter: _adapter(),
    riskNote: 'DOM 会话复用;官方 API 另有渠道评估,不以 DOM 冒充 API。',
  ),
  CustomSitePreset(
    id: 'kimi',
    label: 'Kimi',
    origin: 'https://www.kimi.com',
    loginUrl: 'https://www.kimi.com/',
    adapter: _adapter(),
    riskNote: 'DOM 会话复用,自动化可能触发站点风控/封号;无协议受理回执。',
  ),
];

CustomSitePreset? customPresetById(String id) {
  for (final p in customSitePresets) {
    if (p.id == id) return p;
  }
  return null;
}

/// 精确 origin 命中预设才返回;子域/后缀相似不命中。
CustomSitePreset? customPresetForOrigin(String? origin) {
  if (origin == null) return null;
  for (final p in customSitePresets) {
    if (p.origin == origin) return p;
  }
  return null;
}

/// custom allowlist:精确 origin 集合,构造即全量校验。
/// 任一条目非法(含 '*'/通配)整表拒绝,不静默丢弃扩权或
/// 缩权后继续。空表=全拒(fail-closed)。
class CustomSiteAllowlist {
  CustomSiteAllowlist(Iterable<String> origins) : origins = Set.unmodifiable(_validate(origins));

  static Set<String> _validate(Iterable<String> origins) {
    final out = <String>{};
    for (final o in origins) {
      if (o == '*' || o.contains('*') || !isValidCustomOrigin(o)) {
        throw ArgumentError('CUSTOM_ORIGIN_NOT_EXACT_ALLOWLISTABLE: $o');
      }
      out.add(o);
    }
    return out;
  }

  final Set<String> origins;

  bool get isEmpty => origins.isEmpty;

  /// 精确相等才允许;子域/父域/端口变体/尾斜杠一律不允许。
  bool allowsOrigin(String? origin) => origin != null && origins.contains(origin);

  /// 站内 URL:origin 精确命中才允许(path 可在站内),
  /// scheme 必须 https,不得带 userinfo。
  bool allowsUrl(String? url) {
    if (url == null) return false;
    final uri = Uri.tryParse(url);
    if (uri == null || uri.scheme != 'https' || uri.userInfo.isNotEmpty || uri.host.isEmpty) {
      return false;
    }
    final origin = 'https://${uri.host}${uri.hasPort && uri.port != 443 ? ':${uri.port}' : ''}';
    return allowsOrigin(origin);
  }

  /// 供 gate customOrigins opt-in 的精确集合(仍须用户确认)。
  Set<String> toGateOrigins() => Set.of(origins);
}
