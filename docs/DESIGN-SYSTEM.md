# NetGuard — Compact Operator Interface

**UI standard:** Compact v3 · 16 November 2026. This is an independent NetGuard identity, not an Apple-branded or copied interface.

## One visual identity, all routes

All pages use the same shell and canonical design tokens:
- `netguard/web/templates/base.html` loads `app.css`, `clean.css`, then **`design-system.css`**. The last file owns the current interface. Avoid appending new overriding CSS files.
- Charcoal `#202522` for navigation, muted olive `#354A37` for interactive accents, cream `#E9E5D9` for the workspace, pale surfaces `#FFFCF6`, and restrained lime `#C4D878` for selected/attention states. The same accent and neutral text colors are reused on Login, Overview, Devices, Unknown, Trusted, Alerts, History, Networks, Live Wi-Fi and Lab.
- Native system font only, monospace for MAC/IP/time; no external font dependency. Status labels always carry text; color is not the sole indicator.
- Main page titles ~25–31px, section headings ~16px, body 12–14px. Gaps follow a 4/8/12/16/24/32px scale; dense lists are deliberate but remain readable. Cards typically use 16px radius and subtle borders, not large illustrated/gradient hero surfaces.

## Intended workflows by route

| Route | Primary task | Visible first | Behind disclosure / secondary link |
|---|---|---|---|
| Overview | Understand status, act on issues | 4 compact stats, scan status, recent devices + alerts | Scan audit, network details |
| Devices / Unknown / Trusted | Locate and verify an identity | Tabs, IP/MAC/name search, trust, last scan evidence | Individual device metadata, naming/owner, optional phone setup help |
| Alerts | Review discoveries and trust revocations | Review unknown devices + filterable event timeline | Optional notifications to the **administrator's browser only** |
| History | Audit and export scans | Saved scan table and labeled CSV export | Nothing destructive |
| Networks | Select a network, verify adapter readiness | Monitor state, read-only readiness, selected network | Advanced connection details, add another network, **collapsed destructive data management** |
| Live Wi-Fi | View AP association evidence | Support limitations clearly identified | Router-specific details, where supported |
| Real network lab | Document actual physical tests | Readiness and short acceptance navigation | Detailed evidence fields and CSV export |

### Actions and navigation
- Primary actions say what they do: **Scan now**, **Verify device**, **Mark as trusted**, **Save changes**. Icon-only actions must have an accessible label and browser title.
- Only one high-priority call to action appears in a region; repeated metrics and permanent explanations are compressed or shown on demand.
- Unknown and Trusted are mutually exclusive views of one MAC-based inventory. All saved intentionally includes both. The device can remain trusted even when it is not seen in the latest scan.
- The Devices toolbar provides a clearable search by IP/MAC/name and a simple sort selector (recently seen, numeric IP, name). Press **/** to jump to the device search unless a text field or modal is already active.
- Device details and manual trust verification open in a native, keyboard-accessible dialog, with a close button and Escape support. This keeps forms out of dense data-table cells; an inline disclosure remains available as the no-JavaScript fallback.
- Preserve open verification forms while monitoring updates; never erase entered input automatically. Sorting and search remain in place as new scan data arrives.
- Destructive data reset remains behind explicit disclosure, confirmation text and the administrator password.

### Motion
- One 160–210ms fade/translate (4px maximum) on compact summary panels; small hover feedback and active focus ring.
- No animated pseudo network diagrams, orbits, bouncing counters or pulses implying active traffic.
- Respect `prefers-reduced-motion` by disabling nonessential motion.

### Evidence and security
- In ARP-only mode, **Seen in latest scan** is not synonymous with online/connected. **Not seen in latest scan** is not synonymous with disconnected.
- Confirmed association requires fresh, authorized router-side evidence from a supported AP connector.
- Optional desktop notification settings affect only the signed-in operator's browser. Unknown phones cannot be silently messaged or have their settings changed.

## Live scan and guided setup (November 2026)

The Dashboard now opens with a compact **Live Scan workbench**, not a simulated network graph. The 4-stage path (Adapter → ARP Scan → Save to SQLite → Results) is driven by `/api/status.scan.scan_phase` from real scan execution. Motion is only active while `scan.running` is true; the UI never shows arbitrary percentages, generated device events, or a fake online roster. The observed count is always a completed, saved scan result. The lower 7-day bars display **actual counts from the most recent 60 SQLite scans**, refreshed from `/api/scan-activity` when a saved scan ID changes. A zero day must remain a zero-height bar.

**Networks** exposes a single flow: select the authorized network, run **Check again** for readiness, then use the Dashboard for Live Scan. The older extra "3 steps" card and duplicated monitoring status were removed; a single Adapter select fills observed CIDR, IPv4 and Gateway into the add-network form. Details and destructive management remain optional disclosures. Readiness alone never proves Npcap is working. If Windows has no active Wi-Fi adapter, the operator must fix connectivity before rescanning.

**Real network lab** owns only the formal acceptance evidence flow. Duplicated links back to network setup, repeated dashboard metrics, and a second status counter were removed. Its eight acceptance checks remain unchanged: with JavaScript one is shown through the selector and Previous/Next; without JS every check remains accessible. The operator still records status, notes and a real scan ID when required; PASS is never automatic.

**No-repeat ownership:** Dashboard owns the single visible Scan now CTA and 7-day activity chart (with one Scan history link); the top bar does not repeat the Scan action on Dashboard. The Dashboard no longer embeds a second recent-scans panel or extra network/device shortcut duplicates. Networks owns the Adapter selection and readiness check; the lab owns only physical acceptance forms and export. All links elsewhere navigate to that task's primary owner instead of reproducing its widgets.

**Usability QA:** test entering Networks with no profiles, with a saved but disconnected Wi-Fi adapter, and with a correct adapter. Verify the scan workbench shows a real error on mismatch, a moving stage only during an actual scan, and recorded values afterward. Test lab step navigation with keyboard and no JS. Arabic/English text must remain legible in both directions; MAC/IP remain literal.

## Quality gates

CI runs Windows + Linux unit/integration tests and checks the canonical CSS contract, the required dashboard fragment IDs, authentication, and persisted evidence. CI is **not** a screenshot review. In physical acceptance, inspect on the real Windows browser at laptop width, 200% zoom, and phone-sized viewports of 320/375/430px; open/close review forms; tab by keyboard; test long MAC/device names, visible focus and status labels.

Keep the real-test acceptance notes and redacted screenshots in the private handover package. See [PHYSICAL-TEST-SESSION.md](PHYSICAL-TEST-SESSION.md). Do not mark the project fully delivered without physical evidence and required PDF/PowerPoint outputs.

For background layout/accessibility principles, refer to [Apple Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines/) and [WCAG](https://www.w3.org/WAI/standards-guidelines/wcag/); NetGuard uses an independent brand and implementation.
