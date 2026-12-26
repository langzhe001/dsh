// 渠道扩展: resident balance board, multi-key slots, cookie paste import
// and batch channel import. Credentials go to secure storage only; cookie
// values are never shown back, only site, pair count and expiry.

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../state/provider_extras_state.dart';
import '../../state/provider_presets.dart';
import '../../state/providers_state.dart';
import '../shell/page_frame.dart';

class ProviderExtrasPage extends ConsumerStatefulWidget {
  const ProviderExtrasPage({super.key});

  @override
  ConsumerState<ProviderExtrasPage> createState() => _ProviderExtrasPageState();
}

class _ProviderExtrasPageState extends ConsumerState<ProviderExtrasPage> {
  bool _refreshing = false;
  String? _batchReport;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _refresh());
  }

  Future<void> _refresh() async {
    if (_refreshing) return;
    setState(() => _refreshing = true);
    await ref.read(providerExtrasProvider.notifier).refreshBalances();
    if (mounted) setState(() => _refreshing = false);
  }

  Future<void> _addSlot(List<CustomProvider> providers) async {
    if (providers.isEmpty) return;
    var providerId = providers.first.id;
    final label = TextEditingController();
    final group = TextEditingController();
    final key = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (dialog) => StatefulBuilder(
        builder: (dialog, setLocal) => AlertDialog(
          title: const Text('添加 Key 槽位'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                DropdownButtonFormField<String>(
                  initialValue: providerId,
                  decoration: const InputDecoration(labelText: '渠道'),
                  items: [for (final p in providers) DropdownMenuItem(value: p.id, child: Text(p.displayName))],
                  onChanged: (v) => setLocal(() => providerId = v ?? providerId),
                ),
                TextField(controller: label, decoration: const InputDecoration(labelText: '备注（如 主号/备用）')),
                TextField(controller: group, decoration: const InputDecoration(labelText: '分组（可选）')),
                TextField(
                  controller: key,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: const InputDecoration(labelText: 'API Key（加密保存）'),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('取消')),
            FilledButton(onPressed: () => Navigator.pop(dialog, true), child: const Text('保存')),
          ],
        ),
      ),
    );
    if (ok != true || key.text.trim().isEmpty) return;
    await ref
        .read(providerExtrasProvider.notifier)
        .addSlot(
          providerId: providerId,
          label: label.text.trim().isEmpty ? '未命名' : label.text.trim(),
          key: key.text,
          group: group.text.trim(),
        );
  }

  /// Makes a slot the channel's live key through the normal save path.
  Future<void> _activateSlot(KeySlot slot, List<CustomProvider> providers) async {
    final provider = providers.where((p) => p.id == slot.providerId).firstOrNull;
    if (provider == null || provider.api == null) return;
    try {
      await ref
          .read(providerActionsProvider)
          .save(
            ProviderDraft(
              name: provider.displayName,
              api: provider.api!,
              baseUrl: provider.baseUrl,
              apiKey: slot.key,
              models: provider.models,
            ),
            existing: provider,
          );
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('已切换 ${provider.displayName} 到「${slot.label}」')));
      }
    } catch (error) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('切换失败：$error')));
    }
  }

  Future<void> _addCookie() async {
    final site = TextEditingController();
    final label = TextEditingController();
    final pasted = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: const Text('粘贴导入 Cookie'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(controller: site, decoration: const InputDecoration(labelText: '站点（如 gemini.google.com）')),
              TextField(controller: label, decoration: const InputDecoration(labelText: '备注（可选）')),
              TextField(
                controller: pasted,
                minLines: 3,
                maxLines: 6,
                autocorrect: false,
                enableSuggestions: false,
                decoration: const InputDecoration(
                  labelText: 'Cookie（Header / Netscape / JSON 均可）',
                  helperText: '加密保存，不回显原文',
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(dialog, true), child: const Text('导入')),
        ],
      ),
    );
    if (ok != true) return;
    final done = await ref
        .read(providerExtrasProvider.notifier)
        .addCookie(site: site.text, pasted: pasted.text, label: label.text.trim());
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(done ? 'Cookie 已导入' : '没识别出 Cookie 内容')));
    }
  }

  Future<void> _batchImport() async {
    final pasted = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: const Text('批量导入渠道'),
        content: SingleChildScrollView(
          child: TextField(
            controller: pasted,
            minLines: 5,
            maxLines: 10,
            autocorrect: false,
            enableSuggestions: false,
            decoration: const InputDecoration(
              labelText: '每行：名称 | Base URL | Key | 模型1,模型2',
              helperText: '或 JSON 数组 [{name, baseUrl, key, models}]；模型留空自动拉取',
            ),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(dialog, true), child: const Text('导入')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    final parsed = parseBatchImport(pasted.text);
    if (parsed.isEmpty) {
      setState(() => _batchReport = '没识别出渠道，请检查格式');
      return;
    }
    // Destination preview before anything is saved or any key is sent:
    // pasted import text can point a key at an arbitrary host, so every
    // destination is listed in full and confirmed as a whole. Entries with
    // an invalid Base URL (or embedded credentials) are shown and skipped.
    bool validDestination(BatchChannel c) {
      final uri = Uri.tryParse(c.baseUrl.trim());
      return baseUrlError(c.baseUrl) == null && uri != null && uri.userInfo.isEmpty && c.key.trim().isNotEmpty;
    }

    final channels = [for (final c in parsed) if (validDestination(c)) c];
    final skipped = [for (final c in parsed) if (!validDestination(c)) c];
    if (channels.isEmpty) {
      setState(() => _batchReport = '没有可导入的渠道：Base URL 无效或 Key 为空');
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: const Text('确认导入目的地'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                '以下渠道将保存到本机；模型留空的会把对应 Key 发送到该域名拉取模型列表，'
                '之后对话内容与 Key 也会发送到这些域名。请逐条核对域名是否为你信任的服务商。',
              ),
              const SizedBox(height: 12),
              for (final channel in channels) ...[
                Builder(
                  builder: (context) {
                    final uri = Uri.parse(channel.baseUrl.trim());
                    final preset = presetOfBaseUrl(channel.baseUrl);
                    final loopback = const {'127.0.0.1', 'localhost', '::1'}.contains(uri.host);
                    final warnings = [
                      if (uri.scheme != 'https' && !loopback) '明文 HTTP：Key 与对话内容不加密传输',
                      if (preset == null && !loopback) '非已知服务商域名，请确认来源可信',
                    ];
                    final key = channel.key.trim();
                    final masked = key.length <= 8
                        ? '••••'
                        : '${key.substring(0, 4)}••••${key.substring(key.length - 4)}';
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 12),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            channel.name.isEmpty ? (preset?.name ?? uri.host) : channel.name,
                            style: const TextStyle(fontWeight: FontWeight.w600),
                          ),
                          SelectableText(channel.baseUrl.trim()),
                          Text(
                            '域名 ${uri.host} · Key $masked · '
                            '${channel.models.isEmpty ? '模型自动拉取（Key 将发送到该域名）' : '模型 ${channel.models.join('、')}'}',
                          ),
                          for (final warning in warnings)
                            Text(warning, style: TextStyle(color: Theme.of(context).colorScheme.error)),
                        ],
                      ),
                    );
                  },
                ),
              ],
              if (skipped.isNotEmpty)
                Text(
                  '将跳过 ${skipped.length} 条无效条目（Base URL 无效、含凭据或 Key 为空）：'
                  '${skipped.map((c) => c.name.isEmpty ? c.baseUrl : c.name).join('、')}',
                  style: TextStyle(color: Theme.of(dialog).colorScheme.error),
                ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialog), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(dialog, true), child: Text('确认导入 ${channels.length} 个')),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    var done = 0;
    final failed = <String>[];
    for (final channel in channels) {
      try {
        final preset = presetOfBaseUrl(channel.baseUrl);
        final api = channel.api ?? preset?.api ?? ProviderApi.openaiCompletions;
        var models = [for (final id in channel.models) ProviderModelSpec(id: id)];
        if (models.isEmpty) {
          try {
            final found = await ref
                .read(providerActionsProvider)
                .discover(api: api, baseUrl: channel.baseUrl, apiKey: channel.key);
            models = [for (final m in found.models.take(20)) m.toSpec()];
          } catch (_) {
            models = [for (final id in preset?.defaultModels ?? const <String>[]) ProviderModelSpec(id: id)];
          }
        }
        if (models.isEmpty) {
          failed.add(channel.name.isEmpty ? channel.baseUrl : channel.name);
          continue;
        }
        await ref
            .read(providerActionsProvider)
            .save(
              ProviderDraft(
                name: channel.name.isEmpty ? (preset?.name ?? '') : channel.name,
                api: api,
                baseUrl: channel.baseUrl,
                apiKey: channel.key,
                models: models,
              ),
            );
        done++;
      } catch (_) {
        failed.add(channel.name.isEmpty ? channel.baseUrl : channel.name);
      }
    }
    if (mounted) {
      setState(() => _batchReport = '导入成功 $done 个${failed.isEmpty ? '' : '，失败：${failed.join('、')}'}');
    }
  }

  @override
  Widget build(BuildContext context) {
    final extras = ref.watch(providerExtrasProvider);
    final providers = ref.watch(customProvidersProvider).value?.providers ?? const <CustomProvider>[];
    String providerName(String id) => providers.where((p) => p.id == id).firstOrNull?.displayName ?? id;
    return AppPage.list(
      title: '渠道扩展',
      children: [
        Card(
          margin: const EdgeInsets.fromLTRB(16, 8, 16, 12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              ListTile(
                title: const Text('余额 / 额度'),
                subtitle: Text(extras.balances.isEmpty ? '暂无可查余额（DeepSeek Key 或带余额探针的槽位）' : '打开本页自动刷新，数字缓存常驻'),
                trailing: IconButton(
                  icon: _refreshing
                      ? const SizedBox.square(dimension: 18, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.refresh),
                  onPressed: _refreshing ? null : _refresh,
                ),
              ),
              for (final balance in extras.balances)
                ListTile(
                  dense: true,
                  title: Text(balance.label),
                  trailing: Text(
                    balance.text,
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: balance.low ? Theme.of(context).colorScheme.error : null,
                    ),
                  ),
                  subtitle: Text(
                    '${balance.checkedAt.hour.toString().padLeft(2, '0')}:${balance.checkedAt.minute.toString().padLeft(2, '0')} 更新${balance.low ? ' · 余额偏低' : ''}',
                  ),
                ),
            ],
          ),
        ),
        Card(
          margin: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              ListTile(
                title: const Text('多 Key 槽位'),
                subtitle: const Text('同渠道多账号/多 Key，点「启用」切换为当前 Key'),
                trailing: IconButton(icon: const Icon(Icons.add), onPressed: () => _addSlot(providers)),
              ),
              if (extras.slots.isEmpty) const ListTile(dense: true, title: Text('暂无槽位')),
              for (final slot in extras.slots)
                ListTile(
                  dense: true,
                  title: Text('${providerName(slot.providerId)} · ${slot.label}${slot.group.isEmpty ? '' : '（${slot.group}）'}'),
                  subtitle: Text(slot.masked),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      TextButton(onPressed: () => _activateSlot(slot, providers), child: const Text('启用')),
                      IconButton(
                        icon: const Icon(Icons.delete_outline),
                        onPressed: () => ref.read(providerExtrasProvider.notifier).removeSlot(slot.id),
                      ),
                    ],
                  ),
                ),
            ],
          ),
        ),
        Card(
          margin: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              ListTile(
                title: const Text('Cookie 导入'),
                subtitle: const Text('网页账号 Cookie 粘贴导入，加密保存'),
                trailing: IconButton(icon: const Icon(Icons.add), onPressed: _addCookie),
              ),
              if (extras.cookies.isEmpty) const ListTile(dense: true, title: Text('暂无导入')),
              for (final cookie in extras.cookies)
                ListTile(
                  dense: true,
                  title: Text('${cookie.site}${cookie.label.isEmpty ? '' : ' · ${cookie.label}'}'),
                  subtitle: Text(
                    '${cookie.pairCount} 项${cookie.expiresAt == null ? '' : ' · 到期 ${cookie.expiresAt!.toLocal().toString().split(' ').first}'}${cookie.expired ? ' · 已过期' : ''}',
                    style: cookie.expired ? TextStyle(color: Theme.of(context).colorScheme.error) : null,
                  ),
                  trailing: IconButton(
                    icon: const Icon(Icons.delete_outline),
                    onPressed: () => ref.read(providerExtrasProvider.notifier).removeCookie(cookie.id),
                  ),
                ),
            ],
          ),
        ),
        Card(
          margin: const EdgeInsets.fromLTRB(16, 0, 16, 24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              ListTile(
                title: const Text('批量导入渠道'),
                subtitle: Text(_batchReport ?? '多渠道一次导入，模型留空自动拉取'),
                trailing: IconButton(icon: const Icon(Icons.upload_file_outlined), onPressed: _batchImport),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
