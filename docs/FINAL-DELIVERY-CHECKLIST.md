# NetGuard | Graduation Project Delivery Gate

Status checked: 2026-11-29 (code and PDF documentation prepared; physical acceptance pending). This is an evidence-based checklist, not a promise of 100% online-client coverage.

## Code and web features

- [x] Seven required Flask pages plus Network Settings
- [x] Username/password login, protected session and CSRF
- [x] Python + Flask + Scapy ARP + SQLite + HTML/CSS/JS
- [x] Scan real approved private local IPv4 CIDR, bounded at /24, adapter validation
- [x] Observed IP, MAC and best-effort name
- [x] Unknown and Trusted workflows including revocation
- [x] First-seen unknown MAC alert in SQLite and in-app alert notification
- [x] OpenWrt MAC-only associated stations appear in Unknown and create first-seen alerts without invented IP addresses
- [x] Existing SQLite scan/alert/trust history retained through nullable-IP schema upgrade
- [x] Scan history with UTC timestamps and per-network SQLite data
- [x] Automatic single-pass scan approx. every 10 seconds (while server running)
- [x] Status and UI refresh every 1 second without full-page reload
- [x] Dashboard actual Live Scan stages and 7-day saved scan activity refresh with persisted database evidence
- [x] Event-aware dashboard/alert/device refresh, including alert changes without a new scan ID
- [x] Optional consent-based browser notifications for new unknown identifiers (administrator browser only, no phone push)
- [x] Open review forms protect unsaved input and explicitly display when the device list is paused

- [x] Scan errors and last success scoped to the selected profile; repeated missing-adapter exceptions deduplicated in terminal logs
- [x] Validate an actual connected local adapter before any optional OpenWrt SSH read
- [x] Real network lab records one physical acceptance check at a time; read-only readiness is under Networks
- [x] Physical test runbook with real phones, trusted/unknown checks, MAC/IP search, exports and failure notes
- [x] Latest scan observations and historical inventory clearly separated
- [x] Five editable Mermaid diagrams in PROJECT-DIAGRAMS.md
- [x] Automated cross-platform tests (CI); see GitHub Actions for latest count
- [x] Canonical UI design tokens, system font and consistent NetGuard identity across all core pages
- [x] Shared accessible focus, state colors, responsive layouts and reduced-motion preferences
- [x] CI checks stylesheet contract and login-route integration
- [ ] On-device visual acceptance: review every screen at 320/375/430 and 1280/1440 widths, plus keyboard and zoom

## Pending mandatory physical acceptance evidence (not verifiable by CI)

- [ ] Real, permissioned physical router/AP demonstrated (model, subnet, host adapter logged privately)
- [ ] At least 2 real test clients join the same LAN, with device-owner consent
- [ ] Phone IP and private Wi-Fi MAC matched to NetGuard row on that phone
- [ ] New previously unseen MAC produces new UNKNOWN record and timestamped alert
- [ ] Verify approve -> Trusted, revoke -> Unknown, data persistence after restart
- [ ] Check latest scan vs saved inventory when a phone disconnects
- [ ] Screenshots of Login, Dashboard, Devices, Unknown, Trusted, Alerts, History, Settings
- [x] Five project diagrams and a consolidated PDF documentation report prepared\n- [ ] Client/supervisor to review the five diagrams, PDF and real evidence

## Scope limitations that must be disclosed

- ARP misses non-responsive, sleeping, isolated and cross-VLAN devices; not a full list of currently connected clients.
- MAC address randomization can cause false 'new device' classification.
- A missed ARP scan is NOT proven disconnection. Optional OpenWrt hostapd integration supplies event-sourced associations only on a supported, validated AP; ARP alone cannot prove connection/disconnection.
- Router brand/model/gateway in generic ARP mode are only metadata. OpenWrt SSH hostapd integration is implemented in code but has not yet been validated on a physical router; other vendors need their own connector.
- Trusted is an administrator's label, not cryptographic identity verification.
- Local Flask runner binds localhost. No production public hosting, multi-tenant auth or enterprise-scale claim.
- Real runtime SQLite databases are in gitignored results/ on the testing PC and must not be published.

## Handover checklist

- [x] Client handover procedure and video plan documented in [CLIENT-HANDOVER-2026-11-29.md](CLIENT-HANDOVER-2026-11-29.md)\n- [ ] GitHub main pulled and dependencies installed on client's computer
- [ ] Npcap installed with appropriate permissions; password created privately
- [ ] Real network profile entered from actual ipconfig; consent recorded
- [ ] Full source and dependencies exported (no credentials, private SQLite or IP/MAC list shared publicly)
- [ ] Copy/backup local results/ delivered securely to authorized owner if needed
- [x] Final software documentation PDF prepared (21 pages; five diagrams)\n- [ ] Genuine sanitized screenshots reviewed and added by the physical tester\n- [ ] Client video review and final feedback recorded (no PowerPoint in agreed developer scope)
- [ ] Supervisor/client approval recorded with date

Use REAL-NETWORK-LAB-ACCEPTANCE.md and REAL-NETWORK-TEST-RECORD.md for the lab script and signature.

## Identity verification upgrade (not a proof of endpoint ownership)

- [x] Network-specific Off-only (default) or Off/Fixed policy persisted with profiles
- [x] IP/gateway/CIDR/derived subnet mask and detected Windows host IP displayed per active adapter
- [x] Locally administered address flagged as **possibly** private; no certain random-MAC claim
- [x] Server rejects direct approve POST unless user confirms real device MAC, reconnection and permitted mode
- [x] Review metadata saved (verified mode, reviewing admin, timestamp) per network
- [x] Legacy trusted MAC without verification is treated as pending re-review in UI
- [x] Copy and share device instructions; no unsupported device-control endpoint
- [ ] Physical test: privacy mode changed on phone, new MAC matched after reconnect
- [x] Optional OpenWrt router-originated hostapd event integration implemented in code
- [ ] Physical OpenWrt event timing and connection/disconnection validation with two real phones

## Newly completed developer capabilities

- [x] Read-only active-adapter/CIDR/gateway preflight check and matching report
- [x] Windows IPv4 default gateway read from its actual active adapter (when unique)
- [x] Never guess the gateway from host IP or another adapter; require manual entry when unknown
- [x] Login-protected CSV export of actual locally stored scan evidence (excluding per-device MAC/IP)
- [x] Automated Python tests of gateway selection, preflight and CSV export
- [ ] Capture the new readiness screen and CSV from a **real** router on an authorized laptop
- [ ] Verify official AP/router association feed if exact joins/leaves are required

## Operator-managed in-app physical acceptance

- [x] New authenticated Real network lab page with per-network, SQLite-backed status records
- [x] Eight explicit operator checks; no automatic PASS and no mock-device evidence
- [x] Link an existing same-network scan ID for a scan-dependent PASS
- [x] Save who recorded a check and UTC timestamp; allow FAIL / BLOCKED
- [x] Export a sanitized acceptance CSV without MAC/IP or free-form notes
- [ ] Mark LAB-01 through LAB-08 only after completing genuine tests with real phones/router
- [ ] Attach redacted screenshots of final app and local operator checklist to submission

## Continuous monitoring and reset
- [x] Actual local background ARP loop starts automatically with the supported Windows launch script
- [x] Monitoring remains scheduled with closed browser while server is running, at ~10-second intervals
- [x] Scans, profile changes and resets serialized to prevent re-populated evidence during deletion
- [x] UI differentiates last successful scan, error, unavailable network and scheduled monitoring
- [x] Reset selected network's devices, trust decisions, alerts, observations, scans and lab record
- [x] Reset all configured network profiles and all local network evidence; preserve admin login
- [x] Password, exact confirmation, CSRF and authenticated endpoints required for both reset scopes
- [x] Optional Windows autostart task script, never automatically installed
- [ ] Real physical-router proof that continuous scans succeed unattended and recover from Wi-Fi loss
- [ ] Real Windows login autostart test (when user explicitly enables it)

## Router association connector — OpenWrt proof of concept

- [x] Optional OpenWrt key-only SSH access configured per saved private network
- [x] Parse live AP association objects directly from hostapd `get_clients`, including devices with no known IP
- [x] Stream and parse `AP-STA-CONNECTED` / `AP-STA-DISCONNECTED` log messages where OpenWrt provides them
- [x] Store router-originated AP events and snapshot-inferred changes separately with honest provenance
- [x] Live Wi-Fi UI refreshes data from the current network's local SQLite state and shows stale/connection errors
- [x] Preserve historical AP evidence on lost SSH connection, with no invented disconnections
- [x] Reset router association logs and stations with selected-network or all-data erase
- [ ] Verify on a physical OpenWrt router with authorized SSH key and two consenting test phones
- [ ] Add a vendor-specific connector for any non-OpenWrt router specified by the client

**A successful OpenWrt connection is conditional on the actual AP firmware, enabled services, SSH access and a verified router host key. OpenWrt clients on other APs (mesh/repeaters) are not automatically visible.**
