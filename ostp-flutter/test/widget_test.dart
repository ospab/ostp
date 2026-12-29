import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ostp_client/ui/more_settings_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  testWidgets('Send feedback asks Android to open the mail draft', (tester) async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    const channel = MethodChannel('com.ospab.ostp/vpn');
    final calls = <String>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getBootAutostart') return false;
      calls.add(call.method);
      throw PlatformException(code: 'NO_EMAIL_APP');
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(MaterialApp(home: MoreSettingsScreen(prefs: prefs)));
    final button = find.text('Send feedback');
    await tester.scrollUntilVisible(button, 250, scrollable: find.byType(Scrollable).first);
    await tester.tap(button);
    await tester.pumpAndSettle();

    expect(calls, ['openFeedbackDraft']);
    expect(find.textContaining('feedback@ospab.org'), findsOneWidget);
  });
}
