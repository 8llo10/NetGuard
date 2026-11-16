# NetGuard — Unified visual identity & interface rules

**Status:** v2.0 · 16 November 2026 · Olive / Lime Bento

NetGuard uses a distinct **olive / lime Bento** visual identity inspired by the dashboard reference supplied for this project: charcoal navigation, a warm-paper workspace, lime accents, asymmetric rounded panels, bold type and compact evidence-driven controls. It continues to follow platform accessibility principles; it is not affiliated with Apple or the author of the visual reference, and copies no logos, proprietary assets, photography or fonts.

Sources for design principles:
- [Apple HIG — Design principles](https://developer.apple.com/design/human-interface-guidelines/design-principles/)
- [Apple HIG — Layout](https://developer.apple.com/design/human-interface-guidelines/layout)
- [Apple HIG — Color](https://developer.apple.com/design/human-interface-guidelines/color)
- [Apple — UI design guidance](https://developer.apple.com/design/tips/)

## Source of truth

Canonical browser style rules: `netguard/web/static/css/design-system.css`

Load sequence (in `netguard/web/templates/base.html`):
1. `app.css` — historical broad component styles
2. `clean.css` — existing NetGuard feature styles and responsive layout
3. **`design-system.css` — canonical colors, typography, surfaces, interaction, accessibility and responsive overrides**

All pages, including Login, Overview, Devices, Unknown, Trusted, Alerts, Live Wi-Fi, Scan history, Networks and Real network lab, share the same visual tokens. Future UI changes should use **`--ng-*` tokens** from the canonical stylesheet, not invent unrelated accent colors, font sizes, shadows, card shapes or layout standards. Avoid adding another overriding CSS file. The asymmetric Dashboard uses real database values; its orbit graphic is explicitly marked decorative.

## Core design tokens

| Role | Token | Value | Use |
|---|---|---|---|
| Canvas | `--ng-canvas` | `#E9E5D9` | Warm-paper workspace |
| Surface | `--ng-surface` | `#FFFCF6` | Cards, input fields, tables |
| Secondary surface | `--ng-surface-subtle` | `#F2F0E7` | Evidence notes, table headers |
| Primary text | `--ng-text-primary` | `#182019` | Headlines, IP/MAC, primary labels |
| Secondary text | `--ng-text-secondary` | `#465148` | Explanations, metadata |
| Border | `--ng-border` | `#D8DACD` | Hairlines, lists, cards |
| Brand accent | `--ng-accent` | `#385033` | NetGuard selection and approvals |
| Accent subtle | `--ng-accent-subtle` | `#E6ECCD` | Active tabs and restrained emphasis |
| Success | `--ng-success` | `#285B36` | Verified trust and fresh AP evidence |
| Warning | `--ng-warning` | `#7D5626` | Uncertain / caution states |
| Error | `--ng-danger` | `#A0373A` | Errors and destructive actions |

| Charcoal | `--ng-charcoal` | `#202522` | Navigation and dark feature tiles |
| Exterior olive | `--ng-deep-olive` | `#354A37` | Desktop frame |
| Lime | `--ng-lime` | `#C4D878` | Bento review tile and main scan action |

Color carries *consistent meaning*: olive and lime establish brand and selection, while text and labels distinguish actual statuses. Green labels mean verified/successful outcomes; amber indicates uncertainty and red means failure. The lime review tile is an attention-catching navigation feature, **not** a claim of device safety. Do not use an ARP response to imply confirmed online state.

## Typography and spacing

- Base font: native OS system UI stack (`-apple-system`, BlinkMacSystemFont, Segoe UI). No bundled or externally fetched fonts.
- Main page title: ~31–49px, bold and high contrast. Section heading ~18–27px. Body content 13–14px; dense network metadata may use 11.5–12px with adequate contrast. Avoid unreadable micro-labels.
- IP, MAC, timestamps: native monospace stack with tabular numerals and overflow handling.
- Spacing scale: **4 / 8 / 12 / 16 / 24 / 32px**. Use consistent gaps, not decorative emptiness.
- Radius scale: **8 / 13 / 21 / 30px** depending on element size, plus ~39px rounded desktop shell. Pills indicate navigation or controls, not decoration.
- Controls: target at least **44 CSS px** for touch/keyboard-critical actions. Some dense secondary controls use 42px and must be visually separated and usable.
- State and interaction: simple 170ms ease, focus-visible ring; `prefers-reduced-motion` removes nonessential motion.
- App style: **charcoal navigation + cream content + asymmetric Bento cards** with controlled lime and dark-feature contrast. The network orbit is decorative and labelled accordingly; it cannot suggest simulated live topology.

## Component rules

- **Top bar/sidebar:** charcoal navigation with lime active state; compact warm-paper topbar. Current network is visibly named on larger screens and remains accessible by name on narrow screens.
- **Dashboard:** asymmetrical responsive 12-column Bento grid featuring a real scan-observation metric, network profile, Unknown/Trusted shortcuts, recent devices, alerts and scan history. All values come from local SQLite; the orbit illustration is decorative. Observation count is *not* an "online now" measurement for ARP.
- **Devices:** a single per-profile identity per normalized MAC. All saved is the union of Trusted and Unknown, not a duplicate. Evidence and last observation are separate from trust decisions.
- **Review:** no auto-trust; visually clear verification checkboxes, native select/input controls, owner-guidance sharing remains opt-in. Keep open review panels stable while the monitor polls.
- **Alerts:** new unknown MAC events, administrative trust changes, resolved historical records and optional **admin-browser-only** notifications are distinct.
- **Settings / Lab:** preflight is informational, never a proof of network capture; physical acceptance can be recorded only by an operator.
- **Live Wi-Fi:** do not make generic TP-Link Deco ARP appear like a router-hostapd association feed.
- **Tables/cards:** same dividers, typography, hover, responsive spacing. On narrow screens device rows become accessible stacked cards; no user action disappears.
- **Authentication:** charcoal feature panel, warm-paper form, lime primary button, system font and accessible focus, without third-party brand logos or imitation.

## Accessibility and verification

- The UI provides focus-visible outlines, semantic labels, readable color contrast, responsive breakpoints, reduced-motion behavior and an increased-contrast preference.
- Automated CI tests verify the canonical stylesheet is linked and served, contains required tokens and accessibility features, and that core routes render correctly. **Automated tests do not prove real browser screenshots, visual alignment at every display width, keyboard/screen-reader usability, or real Wi-Fi association.**
- During on-device acceptance inspect: Login, Dashboard, Devices/Unknown/Trusted, Alerts, History, Networks, Lab and Live Wi-Fi on laptop plus a narrow mobile viewport. Check **320/375/430px** and desktop **1280/1440px**, 200% zoom, keyboard-only tab sequence, long MAC names, empty/loaded states, real alerts and expanded device forms.
- Preserve private screenshots of real data for client acceptance; redact actual MAC/IP/SSID and credentials before sharing publicly.

## What remains before client handover

1. Two consenting real phones + one approved local router/AP: verify real ARP, MAC/IP matches, durable trust, alerts, reappearance and missing-scan uncertainty.
2. Verify browser accessibility and visual layouts on the actual Windows browser, and record any defects from the physical test.
3. Test the optional OpenWrt connector on compatible authorized hardware **if** exact AP join/leave is a delivery requirement. The existing TP-Link Deco without a compatible connector does not satisfy it.
4. Replace draft report/defense screenshots and acceptance table with real demonstrated evidence. Complete security/deployment audit and packaging decisions for a client handover; do not claim a production router-NAC system based solely on the local MVP.
