# NetGuard — Unified visual identity & interface rules

**Status:** v1.0 · 14 November 2026

NetGuard uses an independent, calm, light-mode visual identity. Its approach is **informed by** Apple's published Human Interface Guidelines (clarity, simplicity, familiarity, accessibility, adaptive layouts), but it is not affiliated with Apple and does not copy Apple brand marks, screenshots, proprietary fonts or platform-owned controls.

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

All pages, including Login, Overview, Devices, Unknown, Trusted, Alerts, Live Wi-Fi, Scan history, Networks and Real network lab, share the same visual tokens. Future UI changes should use **`--ng-*` tokens** from the canonical stylesheet, not invent a new burgundy hue, font size, shadow, card shape, or layout standard. Avoid adding yet another overriding CSS file.

## Core design tokens

| Role | Token | Value | Use |
|---|---|---|---|
| Canvas | `--ng-canvas` | `#F5F5F7` | App background |
| Surface | `--ng-surface` | `#FFFFFF` | Cards, input fields, tables |
| Secondary surface | `--ng-surface-subtle` | `#FAFAFB` | Evidence notes, table headers, inactive groupings |
| Primary text | `--ng-text-primary` | `#1D1D1F` | Headlines, IP/MAC, primary labels |
| Secondary text | `--ng-text-secondary` | `#515158` | Explanations, metadata |
| Border | `--ng-border` | `#E5E5EA` | Hairlines, lists, cards |
| Brand accent | `--ng-accent` | `#70445B` | NetGuard active navigation, primary actions |
| Accent subtle | `--ng-accent-subtle` | `#F4EDF1` | Active tabs and restrained emphasis |
| Success | `--ng-success` | `#216D4A` | Verified trust and fresh AP evidence |
| Warning | `--ng-warning` | `#845B23` | Uncertain / caution states |
| Error | `--ng-danger` | `#AD333A` | Errors and destructive actions |

Color carries *consistent meaning*: neutral for ordinary information; burgundy for NetGuard selection/actions; green for verified/successful outcomes; amber for warnings; red for failures. Don't use green for unverified ARP replies or a missing device and don't use color alone to explain connection evidence.

## Typography and spacing

- Base font: native OS system UI stack (`-apple-system`, BlinkMacSystemFont, Segoe UI). No bundled or externally fetched fonts.
- Main page title: ~29–36px, high contrast, moderately bold. Section heading ~18px. Body content 13–14px; dense network metadata may use 11.5–12px with adequate contrast. Avoid unreadable ultra-small labels.
- IP, MAC, timestamps: native monospace stack with tabular numerals and overflow handling.
- Spacing scale: **4 / 8 / 12 / 16 / 24 / 32px**. Use consistent gaps, not decorative emptiness.
- Radius scale: **8 / 11 / 15 / 20px** depending on element size. No irregular one-off pill/cards except actual badges.
- Controls: target at least **44 CSS px** for touch/keyboard-critical actions. Some dense secondary controls use 42px and must be visually separated and usable.
- State and interaction: simple 170ms ease, focus-visible ring; `prefers-reduced-motion` removes nonessential motion.
- App style: **light** and consistent across routes. Deliberate neutral side navigation, white content surfaces, restrained interactive color. No large decorative dark gradients or simulated glowing network animations.

## Component rules

- **Top bar/sidebar:** constant sizes, typography, current-page selection and router context. Active network is always visibly named.
- **Dashboard:** real SQLite observations only; the large observation count is *not* an "online now" measurement for ARP. The decorative radar is muted and static; real status uses text + status badges.
- **Devices:** a single per-profile identity per normalized MAC. All saved is the union of Trusted and Unknown, not a duplicate. Evidence and last observation are separate from trust decisions.
- **Review:** no auto-trust; visually clear verification checkboxes, native select/input controls, owner-guidance sharing remains opt-in. Keep open review panels stable while the monitor polls.
- **Alerts:** new unknown MAC events, administrative trust changes, resolved historical records and optional **admin-browser-only** notifications are distinct.
- **Settings / Lab:** preflight is informational, never a proof of network capture; physical acceptance can be recorded only by an operator.
- **Live Wi-Fi:** do not make generic TP-Link Deco ARP appear like a router-hostapd association feed.
- **Tables/cards:** same dividers, typography, hover, responsive spacing. On narrow screens device rows become accessible stacked cards; no user action disappears.
- **Authentication:** use the same brand palette, input affordances, system font and focus ring without Apple logos or Apple product impersonation.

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
