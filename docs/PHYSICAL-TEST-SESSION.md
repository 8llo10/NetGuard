# NetGuard — Physical Test Session Runbook

Use this checklist with the real local installation. Automated CI is a code check; it **cannot** prove a phone joined or left Wi-Fi, verify a homeowner's approval or certify router coverage. Never insert synthetic device records to pass a physical check.

## Before starting (Windows)

1. Connect the **laptop and consenting test phones** to the same permitted local Wi-Fi. Avoid a guest network with client isolation. Do not assume the home router supports OpenWrt; TP-Link Deco without a supported integration uses **Local ARP**.
2. Open PowerShell in the NetGuard project. Stop any existing local server first; do not run duplicate servers on port 8765.
3. If updating the project, back up the private `results/` folder **outside the repository**, then run:

   ```powershell
   git status
   git switch main
   git pull --ff-only origin main
   .\scripts\start-netguard.bat
   ```

   Resolve local uncommitted changes instead of deleting or overwriting them. **Never commit or share `results/`**; it contains local network evidence and credentials.
4. Visit `http://127.0.0.1:8765` and sign in with your own administrator credentials. Refresh the page with **Ctrl+F5** if the old interface is cached.
5. In a separate PowerShell terminal run `ipconfig`. Record the actual active Wi-Fi adapter, IPv4, subnet mask, and default IPv4 gateway (keep identifying screenshots private).
6. In **Networks** use the profile matching that actual adapter/subnet. A saved virtual hotspot profile may be disconnected; selecting it cannot scan your current home Wi-Fi. Use **Network readiness → Check again**.
7. Open **Real network lab → Test-session launchpad**. The readiness status is a **read-only check** of local settings, not confirmation of router reachability, installed Npcap, or detected phones.
8. Review the unified NetGuard interface visually on the actual Windows browser: Login, Dashboard, Devices/Unknown/Trusted, Alerts, Scan history, Networks, Live Wi-Fi and Lab. Check keyboard focus, 200% browser zoom, a narrow viewport and a long device name. Use [DESIGN-SYSTEM.md](DESIGN-SYSTEM.md) as the visual acceptance baseline. The computer test, not CI, confirms visual rendering.

If readiness reports a CIDR/interface mismatch, update only the authorized network profile (example: switch away from a disconnected `Local Area Connection*` hotspot adapter to the currently connected `Wi-Fi`). Do not turn off Windows firewall, router security, MAC privacy or client isolation as an unapproved workaround.

## Actual field test — perform in this order

| Step | Action and expected real evidence | Failure / limitation |
| --- | --- | --- |
| 01 · Adapter | Networks readiness identifies the active authorized adapter, subnet and gateway. Record **LAB-01** after physically checking `ipconfig`. | A readiness result says settings are consistent, **not** that ARP packets work. |
| 02 · Two devices | Connect two consenting phones to the same Wi-Fi. Record **LAB-02** with notes about the real devices, without public identifiers. | A phone on mobile data/guest Wi-Fi is not a valid same-LAN comparison. |
| 03 · First scan | Select active profile and click **Scan now**. In Devices use **Latest scan** and **All saved**. Match one phone's exact IP and **per-network MAC** in phone Wi-Fi settings to its real row. Record **LAB-03** and attach the saved scan ID. | A phone may ignore ARP, sleep, be isolated, or use a private MAC. A scan cannot guarantee all connected devices. |
| 04 · Unknown alert | Identify a **previously unseen** verified MAC. It appears once under **Unknown**, and **Alerts** records a first-seen event. Repeat the scan; the same MAC should not create another first-seen alert. Record **LAB-04**. | Old recorded MACs cannot establish a brand-new first-seen event by rescanning. Do not erase evidence to force a passing test. |
| 05 · Trust review | Review the phone's **actual MAC privacy setting**. Follow your selected network's **Off-only** or **Off/Fixed** verification policy with the owner's consent. Reconnect, compare the MAC, confirm both checks, approve and optionally name it. Record **LAB-05**. | Do not call a device Trusted merely because its IP is known. A changed private MAC is a new identifier requiring verification. |
| 06 · Persistence | Confirm the verified MAC is **only in Trusted**, not Unknown. It will still appear in **All saved** because that tab intentionally includes both categories. Click Scan now twice and restart the local app; the trusted label, owner and history should remain. Record **LAB-06**. | A historical first-seen alert is retained for audit but should show **NOW TRUSTED**. It is not a current unknown device. |
| 07 · Presence evidence | Disconnect one consenting phone and rescan; the app must not claim it is definitively offline from a missing ARP reply. A trusted MAC remains Trusted. Record **LAB-07**; note whether the MAC responded. | **Connected · AP verified** is only available from a fresh compatible OpenWrt hostapd association. Generic Deco ARP mode does not produce exact join/leave events. |
| 08 · Submission evidence | Capture Login (without password), Dashboard, Networks/readiness, Devices, Unknown, Trusted, Alerts, History, and Lab. Export **Scan History CSV** and **Real network lab → Export record CSV**, and record **LAB-08**. | Redact names, IP/MAC, public SSID and credentials before sharing outside the authorized test team. |

For LAB-03 through LAB-07, select the matching **real scan ID** when the form requires it. A linked scan is a reference, not independent proof of which phone was connected. Record PASS only after physically confirming the action; use FAIL or BLOCKED honestly if the environment cannot demonstrate it.

## Extra usability checks (do not require a data reset)

- **Search:** Find a real device by its IPv4 address, colon-delimited MAC, compact MAC (without colons), saved friendly name and owner. Search must not mix devices from another saved network profile.
- **No duplicates:** For each actual MAC, SQLite maintains one device record in the current profile. `Trusted ∩ Unknown` is empty. `All saved` contains both categories intentionally.
- **Edit labels:** On an existing device open **Details**, change friendly name/owner and save. Scan again: the verified trust state and edited name should persist.
- **Review guidance:**
- **Live UI:** Keep two authenticated NetGuard browser tabs open. In one, verify the Dashboard audit feed updates after a real scan; in the other, revoke/reapprove a test MAC. The Alerts/Devices view should update based on saved audit changes, even without a new scan ID. Open a Review/Details panel before a scan: the page should show that list refresh is paused, leave entered input intact, then catch up when the panel is closed.
- **Optional admin desktop alerts:** On Alerts, select **Enable on this computer**, respond to the browser permission prompt and keep NetGuard open. A truly new unapproved MAC should show an OS notification without disclosing device MAC/IP in the notification body. This does not alert the phone itself, and browser background throttling can delay delivery. Test this with consenting devices only; do not clear the database merely to fabricate new alerts.
 On an Unknown device click **Share iPhone steps** or **Share Android steps**. Use the OS share sheet or clipboard and manually send to a consenting owner. **NetGuard cannot silently notify or open settings on unknown phones**.
- **Revocation:** Revoke a test device in Trusted; it moves to Unknown and creates an administrative audit entry. Reapprove only after rechecking the same MAC.
- **Wrong network safety:** If the selected profile uses a disconnected hotspot adapter or a CIDR not on the laptop, the scan must show an actionable mismatch, not send a probe to an unrelated network. Correct the profile; monitoring can retry automatically.
- **Evidence clarity:** An ARP-only dashboard says **Seen in latest scan** or **Not seen in latest scan**; neither means confirmed Online or Offline. Do not report the animated radar artwork as packet capture.

## If a step fails

| Symptom | First safe check |
| --- | --- |
| `Configured network ... does not match an active local network adapter` | Networks → choose the currently active profile; check Windows `ipconfig`, CIDR and selected adapter. A disconnected Windows Mobile Hotspot interface is not your home Wi-Fi. |
| Zero devices / missing phone | Verify the laptop and consenting phone share the same permitted subnet, Windows Npcap setup, device sleep and AP client isolation. Check the phone's per-network IP and MAC. An incomplete scan is not a router failure by itself. |
| Appears Unknown after previously being Trusted | Check whether the phone rotated/changed its per-SSID MAC, whether another network profile is selected, or whether the saved approval requires re-verification under the current policy. |
| More than one row for the same phone | Compare the actual MACs: one physical phone can present multiple private MAC identities. Each **MAC** is a distinct identity until manually verified. |
| "Live Wi-Fi not enabled" on TP-Link Deco | Expected for generic ARP mode. No compatible Deco association connector is implemented; do not select OpenWrt unless the AP genuinely supports hostapd/SSH. |
| Browser shows old design | Stop duplicate servers, update `main`, restart the local app, and press **Ctrl+F5** to reload CSS/JS. |
| Export cannot prove live online users | Correct: CSV records stored scans and operator statements, not a signed AP association record. |

## Acceptance output

After the test, preserve privately: the **Lab record CSV**, the **scan-history CSV**, redacted screenshots, the actual router/phone details reviewed by the operator, and any FAIL/BLOCKED notes. The project's five editable diagrams and any final PDF/presentation must be reviewed separately; do not mark a project handover or real-time AP monitoring complete until its corresponding physical evidence exists.
