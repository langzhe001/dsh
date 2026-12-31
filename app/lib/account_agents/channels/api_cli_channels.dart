// 期4e:api(OpenAI 兼容)+CLI(rootfs)+豆包/Qwen 官方 API 去重
// (计划 §5 4e / §9 D3)。本文件只定描述符与守卫,不冒充接通:
// - api:复用现有模型通道形态,账号侧唯一出站面是 GET /models
//   模型列表;不构造 chat/completions 等发送端点,发送归模型通道。
// - cli:rootfs 子进程,prompt 只走 stdin,账号凭据永不进引擎
//   (argv/env 均拒凭据形态),命令 allowlist,空表=什么都跑不了。
// - 豆包 Ark / Qwen DashScope 官方 API:去重裁决=并入模型通道
//   (默认),账号侧只留小豆,不新建官方 API 账号渠道/开关。
// 两渠道均无 AccountChannel 枚举位,故门控=总开关
// (AccountChannelGate.masterAllows,未加载/总关零出站)+ 描述符
// enabled 默认 false(逐渠道 opt-in)+ gate epoch 代际守卫:入口
// 捕获 epoch,出站前与 transport 返回后复查总门与 epoch,
// 任一开关翻转(关后重开也算)即弃结果。transport 未注入一律
// fail-closed 抛 *_TRANSPORT_NOT_WIRED,不降级、不假成功。
import 'dart:convert';

import '../gate/account_channel_gate.dart';

/// gate epoch 代际守卫:捕获入口 epoch,逐阶段复查。
/// api/cli 无专属 AccountChannel,无法用 requireEpoch(channel,…),
/// 以全局 epoch 不变作为「期间无任何开关翻转」的保守判据。
class ApiCliGateGuard {
  ApiCliGateGuard() : capturedEpoch = AccountChannelGate.epoch;
  final int capturedEpoch;

  void requireUnchanged() {
    // 总门关/未加载即拒:epoch 不变不等于门开着(fidelity C 修复:
    // 此前只查 epoch,总开关关着也能凭描述符 enabled 出站)。
    if (!AccountChannelGate.masterAllows ||
        AccountChannelGate.epoch != capturedEpoch) {
      throw AccountGateClosedException(null);
    }
  }
}

/// 出站清单条目(计划 §5 每渠道交付物):目的地/触发/数据/默认/关闭法。
class ApiCliEgressEntry {
  const ApiCliEgressEntry({
    required this.channelId,
    required this.destination,
    required this.trigger,
    required this.data,
    required this.defaultOn,
    required this.howToDisable,
  });
  final String channelId;
  final String destination;
  final String trigger;
  final String data;
  final bool defaultOn;
  final String howToDisable;
}

const apiCliEgressManifest = <ApiCliEgressEntry>[
  ApiCliEgressEntry(
    channelId: OpenAiCompatibleApiDescriptor.channelId,
    destination: '用户配置的 https baseUrl + /models(仅此一径)',
    trigger: '用户显式刷新模型列表且描述符 enabled',
    data: 'GET 请求;凭据仅以 vault 引用交宿主 transport 注入,不进描述符/日志',
    defaultOn: false,
    howToDisable: '描述符 enabled=false(默认)即零出站',
  ),
  ApiCliEgressEntry(
    channelId: CliRootfsDescriptor.channelId,
    destination: '引擎 rootfs 内 allowlist 命令(无网络目的地承诺)',
    trigger: '用户显式派发且描述符 enabled 且命令在 allowlist',
    data: 'prompt 经 stdin;argv/env 无账号凭据',
    defaultOn: false,
    howToDisable: '描述符 enabled=false(默认)或清空 allowlist 即不可运行',
  ),
  ApiCliEgressEntry(
    channelId: 'doubao-ark-official-api',
    destination: '现有模型通道(去重并入,账号侧无新出站面)',
    trigger: '模型通道自身触发,非账号渠道',
    data: '归模型通道既有清单',
    defaultOn: false,
    howToDisable: '模型通道开关;账号侧只留小豆独立开关',
  ),
  ApiCliEgressEntry(
    channelId: 'qwen-dashscope-official-api',
    destination: '现有模型通道(去重并入,账号侧无新出站面)',
    trigger: '模型通道自身触发,非账号渠道',
    data: '归模型通道既有清单',
    defaultOn: false,
    howToDisable: '模型通道开关;账号侧无 Qwen 渠道',
  ),
];

// ---------------------------------------------------------------- api

enum ApiChannelOperation { listModels }

/// OpenAI 兼容 api 描述符:唯一端点 /models(模型列表)。
/// 只持凭据的 vault 引用 id,永不持明文 key。
class OpenAiCompatibleApiDescriptor {
  OpenAiCompatibleApiDescriptor({
    required String baseUrl,
    required this.credentialRef,
    this.enabled = false,
  }) : baseUrl = normalizeBaseUrl(baseUrl) {
    if (!RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$').hasMatch(credentialRef) ||
        secretShapePattern.hasMatch(credentialRef)) {
      // 明文 key 形态(sk-/ghp_/AIza…)不得冒充 vault 引用落描述符/日志。
      throw ArgumentError('API_CREDENTIAL_REF_INVALID');
    }
  }

  static const channelId = 'openai-compatible-api';

  /// 规范化 baseUrl:https 精确、拒 userinfo/query/fragment/
  /// 私网回环形态与路径穿越;TLS 不降级,http 一律拒(含本机)。
  final String baseUrl;
  final String credentialRef;

  /// 默认关:关=零出站,不读缓存供数。
  final bool enabled;

  /// 账号侧唯一允许的端点路径。
  static const modelsPath = '/models';

  String get modelsEndpoint => '$baseUrl$modelsPath';

  /// 只许 listModels;其余操作无端点可构造(fail-closed)。
  String endpointFor(ApiChannelOperation op) => switch (op) {
    ApiChannelOperation.listModels => modelsEndpoint,
  };

  /// 明文凭据形态:引用/argv/env 值命中即拒,不靠键名猜。
  static final secretShapePattern = RegExp(
    r'(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_|xox[baprs]-|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{8,}|Bearer\s+\S+|-----BEGIN)',
  );

  static String normalizeBaseUrl(String raw) {
    // Uri 会先归一化点段(%2e%2e 段解析时即折叠消失),
    // 故穿越/编码分隔形态须在解析前按原文拒,path 复查兜底。
    if (raw.contains('..') ||
        raw.contains('\\') ||
        RegExp(r'%(2e|2f|5c)', caseSensitive: false).hasMatch(raw) ||
        RegExp(r'[\s\x00-\x1f\x7f]').hasMatch(raw)) {
      throw ArgumentError('API_BASE_URL_INVALID');
    }
    final Uri? uri;
    try {
      uri = Uri.tryParse(raw);
    } on FormatException {
      // 超界端口等 Uri 抛 FormatException:统一收敛 ArgumentError。
      throw ArgumentError('API_BASE_URL_INVALID');
    }
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.query.isNotEmpty ||
        uri.fragment.isNotEmpty ||
        (uri.hasPort && (uri.port < 1 || uri.port > 65535))) {
      throw ArgumentError('API_BASE_URL_INVALID');
    }
    final host = uri.host.toLowerCase();
    // 与 gate isValidCustomOrigin 同级的主机校验:标签形态/TLD/
    // 尾点/通配私网伪装(127.0.0.1.nip.io)/嵌入 IPv4 标签全拒,
    // 此前仅拒字面 IP 与 .local 等后缀,上述形态可绕过私网意图。
    final labels = host.split('.');
    bool numericLabel(String l) => RegExp(r'^(0x[0-9a-f]+|\d+)$').hasMatch(l);
    var hostBad =
        host.length > 253 ||
        host.endsWith('.') ||
        !host.contains('.') ||
        host.contains(':') ||
        host == 'localhost' ||
        labels.any(
          (l) =>
              l.length > 63 ||
              // punycode 标签(xn--)拒:IDN 同形混淆面不进
              // baseUrl,须用户改用 ASCII 域名明示目的地。
              l.startsWith('xn--') ||
              !RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?$').hasMatch(l),
        ) ||
        !RegExp(r'^[a-z]{2,}$').hasMatch(labels.last) ||
        labels.every(numericLabel) ||
        const [
          '.localhost', '.local', '.internal', '.lan', '.home', '.corp',
          '.invalid', '.test', '.home.arpa', '.arpa', '.localdomain',
          '.onion', '.alt', '.nip.io', '.sslip.io', '.xip.io',
          '.traefik.me', '.local.gd', '.lvh.me', '.localtest.me',
        ].any(host.endsWith) ||
        host == 'lvh.me' ||
        host == 'localtest.me';
    for (var i = 0; i < labels.length && !hostBad; i++) {
      if (labels[i].startsWith('0x') ||
          RegExp(r'^\d+-\d+-\d+-\d+$').hasMatch(labels[i]) ||
          (i + 3 < labels.length &&
              labels.sublist(i, i + 4).every(numericLabel))) {
        hostBad = true;
      }
    }
    if (hostBad) throw ArgumentError('API_BASE_URL_HOST_REJECTED');
    var path = uri.path;
    // 百分号编码的点段/分隔符(%2e%2e/%2f/%5c)服务端可能解码穿越,
    // 与原文 .. 同级拒绝;'.' 段与 models 段(大小写不敏感)亦拒。
    if (path.contains('//') ||
        RegExp(r'%(2e|2f|5c)', caseSensitive: false).hasMatch(path) ||
        path.split('/').any((s) => s == '.')) {
      throw ArgumentError('API_BASE_URL_PATH_REJECTED');
    }
    while (path.endsWith('/')) {
      path = path.substring(0, path.length - 1);
    }
    if (path.split('/').any((s) => s.toLowerCase() == 'models')) {
      throw ArgumentError('API_BASE_URL_MUST_NOT_INCLUDE_MODELS');
    }
    final port = uri.hasPort && uri.port != 443 ? ':${uri.port}' : '';
    return 'https://$host$port$path';
  }

  /// 解析 GET /models 响应:{data:[{id:…}]}。畸形整体拒绝,
  /// id 去重保序、限长限量、拒空白/控制字符,不臆造模型。
  static List<String> parseModelList(String body) {
    // 先限体积再解码:4096 id 上限在解码后才生效,挡不住超大 body。
    if (body.length > 8 * 1024 * 1024) {
      throw const FormatException('API_MODELS_TOO_LARGE');
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(body);
    } on FormatException {
      throw const FormatException('API_MODELS_MALFORMED');
    }
    if (decoded is! Map || decoded['data'] is! List) {
      throw const FormatException('API_MODELS_MALFORMED');
    }
    final data = decoded['data'] as List;
    if (data.length > 4096) throw const FormatException('API_MODELS_TOO_MANY');
    final seen = <String>{};
    final out = <String>[];
    for (final e in data) {
      if (e is! Map || e['id'] is! String) {
        throw const FormatException('API_MODELS_MALFORMED');
      }
      final id = e['id'] as String;
      if (id.isEmpty ||
          id.length > 256 ||
          id.trim() != id ||
          RegExp(r'[\s\x00-\x1f\x7f]').hasMatch(id)) {
        throw const FormatException('API_MODELS_ID_INVALID');
      }
      if (seen.add(id)) out.add(id);
    }
    return out;
  }

  Map<String, Object?> toJson() => {
    'channelId': channelId,
    'baseUrl': baseUrl,
    'credentialRef': credentialRef,
    'enabled': enabled,
    'modelsEndpoint': modelsEndpoint,
  };
}

/// api transport:宿主注入,凭 credentialRef 自行从 vault 取 key
/// 以 Authorization: Bearer 注入(OpenAI 兼容形态;不得把 key
/// 放 query/URL);本层永不接触明文。返回 (status, body)。
/// 宿主还须:不跟随跨 origin 重定向带凭据、限响应体积/超时。
/// DNS-rebinding 合同(强制):出站前解析 host 并校验全部
/// 解析 IP,任一落私网/回环/链路本地/保留段即拒绝连接;
/// 连接须绑定已校验 IP(或等价的解析-连接一致性保证),
/// 重定向逐跳重验,不得先验域名后任由二次解析换 IP。
typedef ApiModelsTransport =
    Future<(int, String)> Function(
      OpenAiCompatibleApiDescriptor descriptor, {
      required String endpoint,
    });

abstract final class OpenAiCompatibleApiChannel {
  /// 拉模型列表:禁用/未接线/epoch 翻转/非 2xx/畸形一律抛错,
  /// 不回退缓存、不降级为发送端点探测。
  static Future<List<String>> listModels(
    OpenAiCompatibleApiDescriptor descriptor, {
    ApiModelsTransport? transport,
  }) async {
    final guard = ApiCliGateGuard();
    if (!descriptor.enabled) throw StateError('API_CHANNEL_DISABLED');
    if (transport == null) throw StateError('API_TRANSPORT_NOT_WIRED');
    guard.requireUnchanged();
    final (status, body) = await transport(
      descriptor,
      endpoint: descriptor.endpointFor(ApiChannelOperation.listModels),
    );
    guard.requireUnchanged();
    if (status < 200 || status >= 300) {
      throw StateError('API_MODELS_HTTP_$status');
    }
    return OpenAiCompatibleApiDescriptor.parseModelList(body);
  }
}

// ---------------------------------------------------------------- cli

/// CLI rootfs 运行请求:prompt 只在 stdin,argv/env 无凭据。
class CliRunRequest {
  const CliRunRequest({
    required this.argv,
    required this.stdinPrompt,
    required this.env,
    required this.workingDirectory,
    required this.timeout,
    required this.maxOutputBytes,
  });
  final List<String> argv;
  final String stdinPrompt;
  final Map<String, String> env;

  /// rootfs 内相对工作目录(已校验无穿越)。
  final String workingDirectory;
  final Duration timeout;
  final int maxOutputBytes;

  bool get promptInArgv => argv.any((a) => a.contains(stdinPrompt) && stdinPrompt.isNotEmpty);
}

/// CLI rootfs 描述符:命令 allowlist 为唯一可运行面。
class CliRootfsDescriptor {
  CliRootfsDescriptor({
    Set<String> allowlistedCommands = const {},
    this.enabled = false,
    this.timeout = const Duration(minutes: 5),
    this.maxOutputBytes = 1024 * 1024,
  }) : allowlistedCommands = Set.unmodifiable(allowlistedCommands) {
    for (final c in this.allowlistedCommands) {
      if (!isValidCommandName(c)) {
        throw ArgumentError('CLI_ALLOWLIST_COMMAND_INVALID:$c');
      }
    }
    if (timeout <= Duration.zero || timeout > const Duration(minutes: 30)) {
      throw ArgumentError('CLI_TIMEOUT_OUT_OF_RANGE');
    }
    if (maxOutputBytes <= 0 || maxOutputBytes > 16 * 1024 * 1024) {
      throw ArgumentError('CLI_OUTPUT_CAP_OUT_OF_RANGE');
    }
  }

  static const channelId = 'cli-rootfs';

  /// 空表(默认)=什么都跑不了,fail-closed。
  final Set<String> allowlistedCommands;
  final bool enabled;
  final Duration timeout;
  final int maxOutputBytes;

  /// 恒真不变量:prompt 走 stdin、凭据不进引擎。
  bool get stdinPromptOnly => true;
  bool get credentialsNeverToEngine => true;

  /// 命令名只许裸名:拒路径/壳元字符/空白,杜绝 sh -c 形态。
  static bool isValidCommandName(String c) =>
      RegExp(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$').hasMatch(c);

  static final _envHijackKeyPattern = RegExp(
    r'^(PATH|HOME|SHELL|TMPDIR|ENV|BASH_ENV|ZDOTDIR|PYTHONPATH|PYTHONHOME|NODE_OPTIONS|RUBYOPT|PERL5OPT|LD_.*|DYLD_.*|XDG_.*|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_.*|NPM_CONFIG_.*|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|BROWSER|EDITOR|PAGER)$',
  );

  /// 解释器 eval 旗标:-c/-e/--eval/-Command/--command(含
  /// =值形与大小写变体)即任意代码执行面,allowlist 命令的
  /// fixedArgs 也不得带,prompt 只走 stdin 的不变量不被绕。
  static bool _isEvalFlag(String a) {
    final low = a.toLowerCase();
    return a == '-c' ||
        a == '-e' ||
        low == '--eval' ||
        low.startsWith('--eval=') ||
        low == '-command' ||
        low.startsWith('-command=') ||
        low == '--command' ||
        low.startsWith('--command=') ||
        low.startsWith('-c=') ||
        low.startsWith('-e=');
  }

  static final _credentialKeyPattern = RegExp(
    r'(api[_-]?key|access[_-]?token|auth|bearer|cookie|credential|password|passwd|private[_-]?key|secret|session|token)',
    caseSensitive: false,
  );

  /// 构造运行请求并全量校验;任一违规抛 ArgumentError,不修正放行。
  CliRunRequest buildRequest({
    required String command,
    required String prompt,
    List<String> fixedArgs = const [],
    Map<String, String> env = const {},
    String workingDirectory = '.',
  }) {
    if (!allowlistedCommands.contains(command)) {
      throw ArgumentError('CLI_COMMAND_NOT_ALLOWLISTED');
    }
    if (prompt.isEmpty) throw ArgumentError('CLI_PROMPT_EMPTY');
    for (final a in fixedArgs) {
      if (a.contains('\x00') ||
          _credentialKeyPattern.hasMatch(a) ||
          OpenAiCompatibleApiDescriptor.secretShapePattern.hasMatch(a) ||
          // 审批绕过旗标与审批不变量冲突,allowlist 命令也不得带。
          a.startsWith('--dangerously-') ||
          a == '--yolo' ||
          _isEvalFlag(a) ||
          (prompt.isNotEmpty && a.contains(prompt))) {
        throw ArgumentError('CLI_ARG_REJECTED');
      }
    }
    for (final e in env.entries) {
      // env 只许非凭据键;账号凭据永不进 rootfs,无例外通道。
      // 劫持面键(PATH/HOME/预加载/解释器注入/XDG 配置根)同拒:
      // 命令在 allowlist 也挡不住 LD_PRELOAD/NODE_OPTIONS 换代码。
      // 值命中明文凭据形态亦拒,不只看键名。
      if (!RegExp(r'^[A-Z][A-Z0-9_]{0,63}$').hasMatch(e.key) ||
          _credentialKeyPattern.hasMatch(e.key) ||
          _envHijackKeyPattern.hasMatch(e.key) ||
          e.value.contains('\x00') ||
          OpenAiCompatibleApiDescriptor.secretShapePattern.hasMatch(e.value)) {
        throw ArgumentError('CLI_ENV_REJECTED:${e.key}');
      }
    }
    final cwd = workingDirectory.trim();
    if (cwd.isEmpty ||
        cwd.startsWith('/') ||
        cwd.contains('\\') ||
        cwd.contains('\x00') ||
        cwd.split('/').any((s) => s == '..' || s.isEmpty)) {
      throw ArgumentError('CLI_CWD_REJECTED');
    }
    return CliRunRequest(
      argv: List.unmodifiable([command, ...fixedArgs]),
      stdinPrompt: prompt,
      env: Map.unmodifiable(env),
      workingDirectory: cwd,
      timeout: timeout,
      maxOutputBytes: maxOutputBytes,
    );
  }

  Map<String, Object?> toJson() => {
    'channelId': channelId,
    'allowlistedCommands': allowlistedCommands.toList()..sort(),
    'enabled': enabled,
    'stdinPromptOnly': stdinPromptOnly,
    'credentialsNeverToEngine': credentialsNeverToEngine,
  };
}

/// CLI runner:宿主注入(rootfs 子进程),未注入即未接线。
typedef CliRootfsRunner = Future<String> Function(CliRunRequest request);

abstract final class CliRootfsChannel {
  static Future<String> run(
    CliRootfsDescriptor descriptor, {
    required String command,
    required String prompt,
    List<String> fixedArgs = const [],
    Map<String, String> env = const {},
    String workingDirectory = '.',
    CliRootfsRunner? runner,
  }) async {
    final guard = ApiCliGateGuard();
    if (!descriptor.enabled) throw StateError('CLI_CHANNEL_DISABLED');
    if (runner == null) throw StateError('CLI_TRANSPORT_NOT_WIRED');
    final request = descriptor.buildRequest(
      command: command,
      prompt: prompt,
      fixedArgs: fixedArgs,
      env: env,
      workingDirectory: workingDirectory,
    );
    guard.requireUnchanged();
    // timeout 须真生效(此前只写进 request,runner 可无限挂);
    // 超时不杀子进程,宿主 runner 仍须按 request.timeout 自行终止。
    final out = await runner(request).timeout(
      descriptor.timeout,
      onTimeout: () => throw StateError('CLI_TIMEOUT'),
    );
    guard.requireUnchanged();
    // 上限是字节:按 UTF-8 计,此前按 UTF-16 length 多字节可超 3 倍。
    if (utf8.encode(out).length > descriptor.maxOutputBytes) {
      throw StateError('CLI_OUTPUT_TOO_LARGE');
    }
    return out;
  }
}

// ------------------------------------------------- 官方 API 去重(D3)

enum OfficialApiProvider { doubaoArk, qwenDashScope }

enum OfficialApiDedupeDecision { mergeIntoModelChannel }

/// 豆包/Qwen 官方 API 去重裁决数据(计划 §9 D3 默认):
/// 并入现有模型通道,账号侧只留小豆,不单列账号渠道/开关。
class OfficialApiDedupeEntry {
  const OfficialApiDedupeEntry({
    required this.provider,
    required this.decision,
    required this.accountSideChannelId,
    required this.rationale,
  });
  final OfficialApiProvider provider;
  final OfficialApiDedupeDecision decision;

  /// 账号侧保留的渠道 id:豆包=小豆(逆向,与官方 API 独立开关);
  /// Qwen=无。官方 API 本身永不建账号渠道。
  final String? accountSideChannelId;
  final String rationale;

  bool get createsAccountChannel => false;
  bool get createsSeparateAccountSwitch => false;
  bool get modelChannelDefault => true;
}

const officialApiDedupeDecisions = <OfficialApiDedupeEntry>[
  OfficialApiDedupeEntry(
    provider: OfficialApiProvider.doubaoArk,
    decision: OfficialApiDedupeDecision.mergeIntoModelChannel,
    accountSideChannelId: 'xiaodou',
    rationale: '豆包官方 Ark API 与模型通道重复,并入模型通道;账号侧只留小豆(独立风险/开关)。',
  ),
  OfficialApiDedupeEntry(
    provider: OfficialApiProvider.qwenDashScope,
    decision: OfficialApiDedupeDecision.mergeIntoModelChannel,
    accountSideChannelId: null,
    rationale: 'Qwen DashScope 官方 API 与模型通道重复,并入模型通道;账号侧无 Qwen 渠道。',
  ),
];

OfficialApiDedupeEntry officialApiDedupeFor(OfficialApiProvider p) =>
    officialApiDedupeDecisions.firstWhere((e) => e.provider == p);
