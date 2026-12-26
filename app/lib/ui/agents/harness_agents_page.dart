// 智能体中心:智能体列表与配置(身份指令/记忆三层),蜂巢、定时任务、
// 模型渠道、Agent 后端统一从这里进。模型是智能体的可换挂件,无默认厂商。
// 文案硬编码中文(待迁 arb,与联网日志页同例)。

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../state/harness_agents_state.dart';
import '../features/schedules_page.dart';
import '../hive/hive_page.dart';
import '../providers/providers_page.dart';
import '../remote/agents_page.dart';

class HarnessAgentsPage extends ConsumerWidget {
  const HarnessAgentsPage({super.key});

  void _push(BuildContext context, Widget page) =>
      Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => page));

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final state = ref.watch(harnessAgentsProvider);
    final notifier = ref.read(harnessAgentsProvider.notifier);
    return Scaffold(
      appBar: AppBar(
        title: const Text('智能体中心'),
        actions: [
          IconButton(
            icon: const Icon(Icons.add),
            tooltip: '新建智能体',
            onPressed: () => _push(
              context,
              HarnessAgentEditPage(
                agent: HarnessAgent(
                  id: 'agent-${DateTime.now().millisecondsSinceEpoch}',
                  name: '新智能体',
                ),
              ),
            ),
          ),
        ],
      ),
      body: ListView(
        children: [
          const ListTile(
            title: Text('智能体'),
            subtitle: Text('智能体是配置主体,模型渠道可换;点按设为当前,长按编辑。'),
          ),
          for (final agent in state.agents)
            ListTile(
              leading: Icon(
                agent.id == state.current?.id ? Icons.check_circle : Icons.circle_outlined,
              ),
              title: Text(agent.name),
              subtitle: Text(
                agent.instructions.isEmpty ? '未写身份指令' : agent.instructions,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              onTap: () => notifier.setCurrent(agent.id),
              onLongPress: () => _push(context, HarnessAgentEditPage(agent: agent)),
              trailing: IconButton(
                icon: const Icon(Icons.edit_outlined),
                tooltip: '编辑',
                onPressed: () => _push(context, HarnessAgentEditPage(agent: agent)),
              ),
            ),
          const Divider(),
          ListTile(
            leading: const Icon(Icons.hive_outlined),
            title: const Text('蜂巢'),
            subtitle: const Text('多智能体组队,成员即智能体'),
            onTap: () => Navigator.of(context).push(HivePage.route()),
          ),
          ListTile(
            leading: const Icon(Icons.schedule_outlined),
            title: const Text('定时任务'),
            subtitle: const Text('智能体的日程,执行留痕'),
            onTap: () => _push(context, const SchedulesPage()),
          ),
          ListTile(
            leading: const Icon(Icons.swap_horiz_outlined),
            title: const Text('模型渠道'),
            subtitle: const Text('DeepSeek 与 OpenAI、Claude、自定义渠道同列,无预设默认'),
            onTap: () => _push(context, const ProvidersPage()),
          ),
          ListTile(
            leading: const Icon(Icons.smart_toy_outlined),
            title: const Text('Agent 后端'),
            subtitle: const Text('本机与外部 Agent,手动接管切换'),
            onTap: () => _push(context, const AgentsPage()),
          ),
        ],
      ),
    );
  }
}

/// 一个智能体的配置:名称、身份指令、记忆三层(长期/日记/项目指令)。
class HarnessAgentEditPage extends ConsumerStatefulWidget {
  const HarnessAgentEditPage({super.key, required this.agent});

  final HarnessAgent agent;

  @override
  ConsumerState<HarnessAgentEditPage> createState() => _HarnessAgentEditPageState();
}

class _HarnessAgentEditPageState extends ConsumerState<HarnessAgentEditPage> {
  late final _name = TextEditingController(text: widget.agent.name);
  late final _instructions = TextEditingController(text: widget.agent.instructions);
  late final _longTerm = TextEditingController(text: widget.agent.longTermMemory);
  late final _diary = TextEditingController(text: widget.agent.diaryMemory);
  late final _project = TextEditingController(text: widget.agent.projectMemory);

  @override
  void dispose() {
    for (final c in [_name, _instructions, _longTerm, _diary, _project]) {
      c.dispose();
    }
    super.dispose();
  }

  Widget _field(String label, TextEditingController controller, {int lines = 3}) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
    child: TextField(
      controller: controller,
      maxLines: lines,
      decoration: InputDecoration(labelText: label, border: const OutlineInputBorder()),
    ),
  );

  @override
  Widget build(BuildContext context) {
    final notifier = ref.read(harnessAgentsProvider.notifier);
    return Scaffold(
      appBar: AppBar(
        title: const Text('编辑智能体'),
        actions: [
          IconButton(
            icon: const Icon(Icons.delete_outline),
            tooltip: '删除',
            onPressed: () {
              notifier.remove(widget.agent.id);
              Navigator.of(context).pop();
            },
          ),
          IconButton(
            icon: const Icon(Icons.check),
            tooltip: '保存',
            onPressed: () {
              notifier.upsert(
                widget.agent.copyWith(
                  name: _name.text.trim().isEmpty ? widget.agent.name : _name.text.trim(),
                  instructions: _instructions.text,
                  longTermMemory: _longTerm.text,
                  diaryMemory: _diary.text,
                  projectMemory: _project.text,
                ),
              );
              Navigator.of(context).pop();
            },
          ),
        ],
      ),
      body: ListView(
        children: [
          _field('名称', _name, lines: 1),
          _field('身份指令', _instructions, lines: 5),
          const Padding(
            padding: EdgeInsets.fromLTRB(16, 20, 16, 0),
            child: Text('记忆三层', style: TextStyle(fontWeight: FontWeight.bold)),
          ),
          _field('长期记忆', _longTerm, lines: 5),
          _field('日记', _diary, lines: 5),
          _field('项目指令', _project, lines: 5),
          const SizedBox(height: 24),
        ],
      ),
    );
  }
}
