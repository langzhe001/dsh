// 设置 › 隐私与分享 › 改进 DSH Go: usage statistics are permanently off in
// this build (lib/usage/usage_stats.dart), so the section is one line saying
// so — there is no switch. The sentence is hard-coded Chinese for now:
// adding a localized string means new keys in every language part plus a
// regeneration, which is out of scope for this change; the section title
// still comes from l10n.

import 'package:flutter/material.dart';

import '../../l10n/l10n.dart';
import 'settings_widgets.dart';

class UsageStatsSection extends StatelessWidget {
  const UsageStatsSection({super.key});

  @override
  Widget build(BuildContext context) {
    return SettingsSection(
      title: context.l10n.usageStatsSection,
      children: [
        SettingsTile(
          spot: Spots.usageStats,
          title: '使用统计已关闭',
          subtitle: '本版本不收集、不上报任何使用统计，也没有开启的开关',
        ),
      ],
    );
  }
}
