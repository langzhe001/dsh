import 'package:dsh_app/state/account_mainchat_bridge.dart';
import 'package:dsh_app/account_agents/mainchat/account_model_role.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('gate off refuses start, registers nothing', () async {
    var registered = 0;
    final bridge = AccountMainChatBridge(
      registerRoute: (draft) async {
        registered++;
        return 'custom-account-channels';
      },
      adapter: MainChatAccountRoleAdapter(loadAccounts: () async => const []),
    );
    await expectLater(bridge.start(), throwsA(isA<MainChatAccountRoleException>()));
    expect(registered, 0);
    expect(bridge.running, isFalse);
  });
}
