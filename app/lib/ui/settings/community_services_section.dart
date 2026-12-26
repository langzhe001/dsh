// 设置 › 社区与作者服务:总开关 + 每项服务一个分开关,全部默认关闭。
// 文案暂硬编码中文,待 l10n 生成器可用时再迁入 arb。

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../state/community_services_state.dart';
import '../theme/app_icons.dart';
import 'network_log_page.dart';
import 'settings_widgets.dart';

/// 通用分区的色相(SettingsHues.general),本分区紧随其后。
const _tint = 5;

class CommunityServicesSection extends ConsumerWidget {
  const CommunityServicesSection({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final services = ref.watch(communityServicesProvider);
    final controller = ref.read(communityServicesProvider.notifier);
    // 总开关关(或存储值未读入)时分开关可见但不可拨。
    final subEnabled = services.loaded && services.master;

    SettingsSwitchTile serviceTile({
      required CommunityService service,
      required IconData icon,
      required String title,
      required String subtitle,
    }) => SettingsSwitchTile(
      key: ValueKey('community-${service.name}'),
      icon: icon,
      tint: _tint,
      title: title,
      subtitle: subtitle,
      value: services.flag(service),
      onChanged: subEnabled ? (v) => unawaited(controller.setService(service, v)) : null,
    );

    return SettingsSection(
      title: '社区与作者服务',
      footer: const Text('全部默认关闭。只有总开关与对应分开关同时打开,服务才会连接所列域名。'),
      children: [
        SettingsSwitchTile(
          key: const ValueKey('community-master'),
          icon: AppIcons.community,
          tint: _tint,
          title: '社区与作者服务总开关',
          subtitle: '默认关闭;关闭时下方服务全部停用,不连接作者域名',
          value: services.master,
          onChanged: services.loaded ? (v) => unawaited(controller.setMaster(v)) : null,
        ),
        serviceTile(
          service: CommunityService.market,
          icon: AppIcons.plugin,
          title: '市场',
          subtitle: 'go.chimneys.ai、dl.chimneys.ai、dsh-market-pro.com、api.dshfind.com · 拉取目录与安装包',
        ),
        serviceTile(
          service: CommunityService.workshop,
          icon: AppIcons.workshop,
          title: '创意工坊',
          subtitle: 'go.chimneys.ai · 拉取内容与投稿',
        ),
        serviceTile(
          service: CommunityService.share,
          icon: AppIcons.share,
          title: '分享托管',
          subtitle: 'go.chimneys.ai · 上传分享内容',
        ),
        serviceTile(
          service: CommunityService.remoteServer,
          icon: AppIcons.remoteHosts,
          title: '默认远程服务器',
          subtitle: 'dsh.r2049.cn · 账号登录与远程控制',
        ),
        SettingsTile(
          key: const ValueKey('community-network-log'),
          icon: AppIcons.community,
          tint: _tint,
          title: '联网日志',
          subtitle: '门控放行与拦截记录:域名、时间、开关归属',
          onTap: () => Navigator.of(context).push(
            MaterialPageRoute<void>(builder: (_) => const NetworkLogPage()),
          ),
        ),
        serviceTile(
          service: CommunityService.updateMirror,
          icon: AppIcons.download,
          title: '作者更新镜像',
          subtitle: 'go.chimneys.ai、dl.chimneys.ai · 更新清单与安装包',
        ),
      ],
    );
  }
}
