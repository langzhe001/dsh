// Provider presets for the custom-channel form: one tap fills name,
// protocol and Base URL (models are then auto-discovered with the key).
// Method learned from multi-agent-account-manager's preset entry; no code
// or data taken from it. Endpoints are the vendors' public API addresses.

import 'providers_state.dart' show ProviderApi;

/// How a preset's remaining balance can be asked, if at all.
enum BalanceProbe { none, deepseek, openrouter, siliconflow }

class ProviderPreset {
  const ProviderPreset({
    required this.id,
    required this.name,
    required this.api,
    required this.baseUrl,
    this.defaultModels = const [],
    this.balance = BalanceProbe.none,
    this.keyHint = 'sk-…',
  });

  final String id;
  final String name;
  final ProviderApi api;
  final String baseUrl;

  /// Filled in when discovery is skipped; discovery replaces the guesswork.
  final List<String> defaultModels;
  final BalanceProbe balance;
  final String keyHint;
}

const providerPresets = <ProviderPreset>[
  ProviderPreset(
    id: 'deepseek',
    name: 'DeepSeek',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.deepseek.com',
    defaultModels: ['deepseek-chat', 'deepseek-reasoner'],
    balance: BalanceProbe.deepseek,
  ),
  ProviderPreset(
    id: 'openai',
    name: 'OpenAI',
    api: ProviderApi.openaiResponses,
    baseUrl: 'https://api.openai.com/v1',
    defaultModels: ['gpt-5', 'gpt-5-mini'],
  ),
  ProviderPreset(
    id: 'anthropic',
    name: 'Anthropic Claude',
    api: ProviderApi.anthropicMessages,
    baseUrl: 'https://api.anthropic.com',
    defaultModels: ['claude-sonnet-4-5'],
    keyHint: 'sk-ant-…',
  ),
  ProviderPreset(
    id: 'gemini',
    name: 'Google Gemini',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    defaultModels: ['gemini-2.5-pro', 'gemini-2.5-flash'],
    keyHint: 'AIza…',
  ),
  ProviderPreset(
    id: 'openrouter',
    name: 'OpenRouter',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://openrouter.ai/api/v1',
    balance: BalanceProbe.openrouter,
    keyHint: 'sk-or-…',
  ),
  ProviderPreset(
    id: 'kimi',
    name: 'Kimi 月之暗面',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.moonshot.cn/v1',
    defaultModels: ['kimi-k2-0711-preview'],
  ),
  ProviderPreset(
    id: 'zhipu',
    name: '智谱 GLM',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://open.bigmodel.cn/api/paas/v4',
    defaultModels: ['glm-4.6'],
  ),
  ProviderPreset(
    id: 'siliconflow',
    name: '硅基流动',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.siliconflow.cn/v1',
    balance: BalanceProbe.siliconflow,
  ),
  ProviderPreset(
    id: 'qwen',
    name: '通义千问',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    defaultModels: ['qwen3-max', 'qwen3-coder-plus'],
  ),
  ProviderPreset(
    id: 'doubao',
    name: '豆包 火山方舟',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://ark.cn-beijing.volces.com/api/v3',
  ),
  ProviderPreset(
    id: 'minimax',
    name: 'MiniMax',
    api: ProviderApi.anthropicMessages,
    baseUrl: 'https://api.minimaxi.com/anthropic',
    defaultModels: ['MiniMax-M2'],
  ),
  ProviderPreset(
    id: 'baidu',
    name: '百度千帆',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://qianfan.baidubce.com/v2',
    defaultModels: ['ernie-4.5-turbo-128k'],
  ),
  ProviderPreset(
    id: 'stepfun',
    name: '阶跃星辰',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.stepfun.com/v1',
    defaultModels: ['step-3'],
  ),
  ProviderPreset(
    id: 'baichuan',
    name: '百川智能',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.baichuan-ai.com/v1',
    defaultModels: ['Baichuan4-Turbo'],
  ),
  ProviderPreset(
    id: 'lingyi',
    name: '零一万物',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.lingyiwanwu.com/v1',
    defaultModels: ['yi-lightning'],
  ),
  ProviderPreset(
    id: 'xai',
    name: 'xAI Grok',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.x.ai/v1',
    defaultModels: ['grok-4'],
    keyHint: 'xai-…',
  ),
  ProviderPreset(
    id: 'groq',
    name: 'Groq',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.groq.com/openai/v1',
    keyHint: 'gsk_…',
  ),
  ProviderPreset(
    id: 'mistral',
    name: 'Mistral',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.mistral.ai/v1',
    defaultModels: ['mistral-large-latest'],
  ),
  ProviderPreset(
    id: 'together',
    name: 'Together',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.together.xyz/v1',
  ),
  ProviderPreset(
    id: 'fireworks',
    name: 'Fireworks',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.fireworks.ai/inference/v1',
    keyHint: 'fw_…',
  ),
  ProviderPreset(
    id: 'cerebras',
    name: 'Cerebras',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.cerebras.ai/v1',
  ),
  ProviderPreset(
    id: 'perplexity',
    name: 'Perplexity',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://api.perplexity.ai',
    defaultModels: ['sonar-pro'],
    keyHint: 'pplx-…',
  ),
  ProviderPreset(
    id: 'nvidia',
    name: 'NVIDIA NIM',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    keyHint: 'nvapi-…',
  ),
  ProviderPreset(
    id: 'github-models',
    name: 'GitHub Models',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'https://models.github.ai/inference',
    keyHint: 'github_pat_…',
  ),
  ProviderPreset(
    id: 'ollama',
    name: 'Ollama 本地',
    api: ProviderApi.openaiCompletions,
    baseUrl: 'http://127.0.0.1:11434/v1',
    keyHint: 'ollama',
  ),
];

/// The preset a Base URL belongs to, by host; null for a custom address.
ProviderPreset? presetOfBaseUrl(String baseUrl) {
  final host = Uri.tryParse(baseUrl)?.host;
  if (host == null || host.isEmpty) return null;
  for (final preset in providerPresets) {
    if (Uri.tryParse(preset.baseUrl)?.host == host) return preset;
  }
  return null;
}
