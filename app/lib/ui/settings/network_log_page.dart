// 联网日志页:门控放行/拦截记录(域名/时间/开关归属)。

import 'package:flutter/material.dart';

import '../../state/network_log.dart';

class NetworkLogPage extends StatefulWidget {
  const NetworkLogPage({super.key});

  @override
  State<NetworkLogPage> createState() => _NetworkLogPageState();
}

class _NetworkLogPageState extends State<NetworkLogPage> {
  late Future<List<NetworkLogEntry>> _entries = NetworkLog.entries();

  String _serviceName(String name) => switch (name) {
    'market' => '市场',
    'workshop' => '创意工坊',
    'share' => '分享托管',
    'remoteServer' => '默认远程服务器',
    'updateMirror' => '作者更新镜像',
    _ => name,
  };

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('联网日志'),
        actions: [
          IconButton(
            icon: const Icon(Icons.delete_outline),
            tooltip: '清空',
            onPressed: () async {
              await NetworkLog.clear();
              if (mounted) setState(() => _entries = NetworkLog.entries());
            },
          ),
        ],
      ),
      body: FutureBuilder<List<NetworkLogEntry>>(
        future: _entries,
        builder: (context, snapshot) {
          final entries = snapshot.data ?? const <NetworkLogEntry>[];
          if (snapshot.connectionState == ConnectionState.done && entries.isEmpty) {
            return const Center(child: Text('暂无记录。开关关闭时被拦截的外连会出现在这里。'));
          }
          return ListView.builder(
            itemCount: entries.length,
            itemBuilder: (context, i) {
              final e = entries[i];
              final t = e.time;
              String two(int v) => v.toString().padLeft(2, '0');
              return ListTile(
                leading: Icon(
                  e.allowed ? Icons.check_circle_outline : Icons.block,
                  color: e.allowed ? Colors.green : Colors.red,
                ),
                title: Text(e.host),
                subtitle: Text(
                  '${t.year}-${two(t.month)}-${two(t.day)} ${two(t.hour)}:${two(t.minute)}:${two(t.second)}'
                  ' · ${_serviceName(e.service)} · ${e.allowed ? '放行' : '拦截'}',
                ),
              );
            },
          );
        },
      ),
    );
  }
}
