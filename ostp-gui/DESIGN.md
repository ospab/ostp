# OSTP desktop: design

This describes the look the app already has. It is not a redesign; new UI keeps to it.

## Colours

- Night `#080808`: window background.
- Surface `#111111`: power button, dialogs. Cards are white at 4% over Night.
- Text `#f0f0f0`; muted text `#aaa`; placeholders and idle icons `#929292`.
- White `#ffffff`: the one accent (primary button, selected tab, toggle thumb).
- Green `#2ee66d`: only "connected" and success.
- Red `#ff5f5f` for errors and destructive actions; amber `#f0b840` for warnings.

## Type

- Inter (or the system UI font when it is not installed) for all text. No web fonts are loaded:
  the app must not contact a third party and must render offline.
- JetBrains Mono (or Consolas) for addresses, keys, logs and numbers that change.

## Layout

Use a side rail on desktop and a scrollable navigation strip below 760 px.
Keep the connection controls and throughput chart together. Pair profile lists
with a selection pane on desktop and put the same actions within reach on narrow
screens. Prefer labelled tabs for settings and server details. Display blocked
traffic separately from an ongoing handshake.

## Principles

1. The screen says what is true. The button shows "connected" only after the core reports it.
2. A button names its action ("Delete profile", not "OK"). One action has one name everywhere.
3. No decoration: no glows, gradients, grids, blur, entrance animations or all-caps labels.
   Motion only where something is in progress (the blinking button while connecting, spinners).
