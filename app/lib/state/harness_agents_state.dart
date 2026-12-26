// 智能体中心:智能体是配置主体(名称/身份指令/记忆三层),模型渠道只是
// 它的可换挂件。本地持久化,不碰引擎与存量登录/Key。

import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

class HarnessAgent {
  const HarnessAgent({
    required this.id,
    required this.name,
    this.instructions = '',
    this.longTermMemory = '',
    this.diaryMemory = '',
    this.projectMemory = '',
  });

  final String id;
  final String name;

  /// 身份指令(这个智能体是谁、怎么做事)。
  final String instructions;

  /// 记忆三层:长期 / 日记 / 项目指令,文件化可见可编。
  final String longTermMemory;
  final String diaryMemory;
  final String projectMemory;

  HarnessAgent copyWith({
    String? name,
    String? instructions,
    String? longTermMemory,
    String? diaryMemory,
    String? projectMemory,
  }) => HarnessAgent(
    id: id,
    name: name ?? this.name,
    instructions: instructions ?? this.instructions,
    longTermMemory: longTermMemory ?? this.longTermMemory,
    diaryMemory: diaryMemory ?? this.diaryMemory,
    projectMemory: projectMemory ?? this.projectMemory,
  );

  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'instructions': instructions,
    'longTermMemory': longTermMemory,
    'diaryMemory': diaryMemory,
    'projectMemory': projectMemory,
  };

  static HarnessAgent fromJson(Map<String, Object?> json) => HarnessAgent(
    id: json['id'] as String? ?? '',
    name: json['name'] as String? ?? '智能体',
    instructions: json['instructions'] as String? ?? '',
    longTermMemory: json['longTermMemory'] as String? ?? '',
    diaryMemory: json['diaryMemory'] as String? ?? '',
    projectMemory: json['projectMemory'] as String? ?? '',
  );
}

class HarnessAgents {
  const HarnessAgents({this.agents = const [], this.currentId = '', this.loaded = false});

  final List<HarnessAgent> agents;
  final String currentId;
  final bool loaded;

  HarnessAgent? get current {
    for (final agent in agents) {
      if (agent.id == currentId) return agent;
    }
    return agents.firstOrNull;
  }
}

const _agentsKey = 'harness_agents';
const _currentKey = 'harness_agent_current';

class HarnessAgentsNotifier extends Notifier<HarnessAgents> {
  @override
  HarnessAgents build() {
    _load();
    return const HarnessAgents(
      agents: [HarnessAgent(id: 'main', name: '主智能体')],
      currentId: 'main',
    );
  }

  Future<void> _load() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_agentsKey);
    if (raw == null) {
      state = HarnessAgents(agents: state.agents, currentId: state.currentId, loaded: true);
      return;
    }
    try {
      final list = (jsonDecode(raw) as List<Object?>)
          .map((e) => HarnessAgent.fromJson((e as Map).cast<String, Object?>()))
          .where((a) => a.id.isNotEmpty)
          .toList();
      if (list.isEmpty) return;
      state = HarnessAgents(
        agents: list,
        currentId: prefs.getString(_currentKey) ?? list.first.id,
        loaded: true,
      );
    } on FormatException {
      // 存量损坏时保留默认主智能体,不清数据。
    }
  }

  Future<void> _save() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_agentsKey, jsonEncode([for (final a in state.agents) a.toJson()]));
    await prefs.setString(_currentKey, state.currentId);
  }

  void setCurrent(String id) {
    state = HarnessAgents(agents: state.agents, currentId: id, loaded: true);
    _save();
  }

  void upsert(HarnessAgent agent) {
    final agents = [...state.agents];
    final index = agents.indexWhere((a) => a.id == agent.id);
    if (index >= 0) {
      agents[index] = agent;
    } else {
      agents.add(agent);
    }
    state = HarnessAgents(agents: agents, currentId: state.currentId, loaded: true);
    _save();
  }

  void remove(String id) {
    if (state.agents.length <= 1) return;
    final agents = state.agents.where((a) => a.id != id).toList();
    state = HarnessAgents(
      agents: agents,
      currentId: state.currentId == id ? agents.first.id : state.currentId,
      loaded: true,
    );
    _save();
  }
}

final harnessAgentsProvider = NotifierProvider<HarnessAgentsNotifier, HarnessAgents>(
  HarnessAgentsNotifier.new,
);
