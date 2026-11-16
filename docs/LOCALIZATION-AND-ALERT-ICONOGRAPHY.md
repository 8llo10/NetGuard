# NetGuard — Arabic/English interface & security-state artwork

## Language policy

The interface offers **English** and **العربية** from the login form and the authenticated sidebar. Selecting Arabic switches the page to `lang="ar"`, `dir="rtl"`; English uses `lang="en"`, `dir="ltr"`. The preference is retained **locally in this browser** using `localStorage` and remains after signing out or reopening NetGuard. It is not stored in the server database or sent to other users.

Translation is handled by `netguard/web/static/js/i18n.js` using a local dictionary, with no external translation APIs, fonts or downloaded assets. It runs on initial page load and on genuine asynchronous UI updates: device rows, Alerts, History, Live Wi-Fi, and scan status. URLs, SQL field names, form names/values, MACs, IPs, router SSIDs, user-entered device names, timestamps, and audit evidence are not modified.

**Keep standardized names and technical vocabulary in English** in both modes: `NetGuard`, `Dashboard`, `Devices`, `Alerts`, `Networks`, `Live Wi-Fi`, `Real network lab`, `Trusted`, `Unknown`, `Scan`, `IP`, `MAC`, `ARP`, `CIDR`, `SSID`, `SSH`, `AP`, `OpenWrt`, `Npcap`, `CSV`, and `PASS / FAIL / BLOCKED`. Translate explanations, prompts, accessible labels, verification steps, headings that are not product names, and common validation messages.

Specialized raw scanner/OS errors and stored operator notes can remain in English/the original language because they are original evidence or low-level diagnostics, not interface copy. Do not machine-translate user data or persist translations to the evidence database. If JavaScript is disabled, the app falls back to the original functional English templates.

## Required visual assets (implemented as locally owned SVG, not stock images)

All icons are in `netguard/web/static/img/icons.svg`; templates use `icon('symbol-name')`. These are *state indicators*, not decorative claims about online status.

| Actual situation | SVG symbol | Color | Location | Meaning |
|---|---|---|---|---|
| First observation of a MAC that is still Unknown | `device-unknown` | Amber | Alerts and Dashboard event preview | Review the physical device; it was seen, not proven connected |
| Historical first-seen event whose MAC is **now Trusted** | `device-approved` | Green | Alerts and Dashboard event preview | Historically discovered; administrator subsequently approved MAC |
| Administrator removed approval | `trust-revoked` | Red | Alerts, Dashboard event preview and in-page notice | Trust policy changed; not a LAN disconnection |
| No security events in the selected history | `empty-alerts` | Neutral/green | Empty Alerts and Dashboard preview | No recorded events; NOT proof the network is safe |
| Successful form action | `notice-success` | Green | Flash message | Operation completed |
| Invalid input/operation | `notice-error` | Red | Flash message | Action failed |
| Warning / uncertain information | `notice-warning` | Amber | Flash message | User must verify a condition |
| Informational notice | `info` | Neutral olive | UI notes and banners | Explanation, not a security incident |

Do **not** place staged phone/router photos, neon radar scans, green "connected" dots or fake threat severity badges in live evidence sections. For device rows use the existing neutral `devices` icon; if reliable device type detection is added, introduce a verified type icon before changing the label.

The alert stream intentionally retains previous `First seen` entries even when a MAC is subsequently approved. The icon switches to `device-approved` and the text explains it is now Trusted. The system must never silently rewrite scan/audit records or assert that ARP absence means an AP disconnect.

## Browser acceptance (still a manual test)

1. Log in and switch **English → العربية → English**, then refresh and sign out/in. The same language should persist.
2. Inspect Dashboard, Devices, Unknown, Trusted, Alerts, Scan history, Networks, Live Wi-Fi and Real network lab. Arabic prose must read right-to-left; English MAC/IP/CIDR and user device names must retain their literal values.
3. Trigger real non-destructive scan events and verify the correct Unknown versus Trust revoked icon/label; confirm historic First seen becomes **Now Trusted** after manual verification.
4. Test a genuine unknown MAC only on a consented LAN. A new Unknown alert is not proof of unauthorized access or router association.
5. Open and close Device details and Verify device; type a note and confirm it is not overwritten by live polling or language switching.
6. Check 320, 375, 430, 1280 and 1440 CSS-pixel viewports, keyboard navigation, `prefers-reduced-motion`, and 200% zoom. On mobile, RTL side navigation must enter from the right.
7. Check notifications to the administrator's **own browser**, if opted in. Never claim a notification was pushed to the unknown device.

CI verifies syntax, structural icon semantics, and the presence of language controls. A passing CI run is not a human visual QA sign-off.
