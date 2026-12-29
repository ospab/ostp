import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ostp_client/ui/more_settings_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  testWidgets('Settings can enable boot startup and open the feedback draft', (tester) async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    const channel = MethodChannel('com.ospab.ostp/vpn');
    final calls = <String>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getBootAutostart') return false;
      calls.add(call.method);
      if (call.method == 'setBootAutostart') {
        expect(call.arguments, {'enabled': true});
        return null;
      }
      throw PlatformException(code: 'NO_EMAIL_APP');
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(MaterialApp(home: MoreSettingsScreen(prefs: prefs)));
    final startup = find.widgetWithText(SwitchListTile, 'Start VPN at boot');
    await tester.scrollUntilVisible(startup, 250, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.ensureVisible(startup);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Start VPN at boot').hitTestable());
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(startup).value, isTrue);

    final button = find.text('Send feedback');
    await tester.scrollUntilVisible(button, 250, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.ensureVisible(button);
    await tester.pumpAndSettle();
    await tester.tap(button.hitTestable());
    await tester.pumpAndSettle();

    expect(calls, ['setBootAutostart', 'openFeedbackDraft']);
    expect(find.textContaining('feedback@ospab.org'), findsOneWidget);
  });
}
