# NetGuard — Acceptance lab with **real phones and a real network**

**Purpose:** prove the local Web MVP detects real devices from an authorized network, saves their IP/MAC/available names, labels Trusted/Unknown and raises first-seen alerts. **No demo/fake clients count as network evidence.**

## Preferred lab: phone hotspot backed by actual mobile data (zero changes to home router)

Equipment: one Android/iPhone with an active cellular-data plan serving as the **Wi-Fi hotspot/router**, one Windows laptop running NetGuard, two other consenting test phones. The hotspot phone is acting as a **real access point, DHCP server and mobile-data router**, not a software simulation. This is an isolated temporary WLAN: the household router configuration does not change.

1. On the hotspot phone, turn on **cellular data**, enable *Personal Hotspot* (iPhone) or *Wi-Fi hotspot* (Android) and choose a strong password and non-identifying SSID, e.g. \`NetGuard-Lab\`. On iPhone: Settings > Personal Hotspot > Allow Others to Join. On Android: Quick Settings > Hotspot, or Settings > Network/Connections > Hotspot. Some providers charge for tethering.
2. Turn off Wi-Fi **auto-join for the home network on the test laptop**, and join \`NetGuard-Lab\` instead. Join the other two phones to the exact same SSID. Their connection permission must be explicit.
3. Open Windows PowerShell in the NetGuard repository. Run:
   \`\`\`powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\lab-preflight.ps1
   \`\`\`
   The script **only reads local adapter metadata**: Interface name, IPv4, prefix/CIDR, gateway. Do **not** scan the previous home LAN \`192.168.68.0/24\` unless this is still the real, authorized active network. Phone hotspot subnets vary by phone and OS. The command does not reveal saved Wi-Fi passwords.
4. In the browser open \`http://127.0.0.1:8765\` (start using \`.\scripts\start-netguard.bat\` if needed). Log in. In **Network Settings** create a new profile named \`Mobile Lab\`. Set the gateway and Network CIDR *from preflight*, and optionally set the selected Windows network adapter. Brand/model may be marked \`Android Hotspot\` or \`iPhone Hotspot\`, but these labels are **metadata, not a live authenticated router integration**. Confirm explicit authorization.
5. Run **Run scan** and observe a real ARP result with timestamps. Verify IP/MAC of at least one second test device using that device's own Wi-Fi detail screen. New, previously unseen MACs become \`UNKNOWN\` and generate a first-seen alert. If this MAC was already recorded in the current profile, use a fresh **distinct** test phone or record that this requirement was not independently re-proven.
6. Approve a verified device in Unknown -> Trusted with a confirmed friendly name. Confirm that Alerts and Scan History contain real records.
7. Leave one phone connected, then disconnect another and run a new scan: both should remain in persistent inventory, with **last observed** timestamps. A missed ARP reply is **not** proof of an offline device.
8. Gather screenshots of Web Dashboard, Settings, Devices, Unknown, Trusted, Alerts, History and genuine test device Wi-Fi settings. **Redact IP/MAC, device name and owner before any public GitHub/reports**.

**Important caveat:** Some iOS/Android tethering implementations may **isolate hotspot clients**. Even with real phones online, Scapy running on another client may only see the gateway or laptop. This is a visibility limit, not proof of a defective phone. If peer ARP fails, move to a Windows Mobile Hotspot hosted by the laptop (which puts NetGuard on the AP host), or a physically separate test router/AP. Those alternatives also require an empirical visibility check and are *not* guaranteed.

## Alternative lab: Windows Mobile Hotspot as a real access point

1. In Windows 11: **Settings > Network & internet > Mobile hotspot**.
2. Select source internet connection (Wi-Fi, Ethernet or cellular where supported), choose **Share over Wi-Fi**, set \`NetGuard-Lab\` and a strong password, and enable Mobile hotspot.
3. Join consenting phones to this SSID. This does **not** require modifying the upstream router's administration settings.
4. Run \`lab-preflight.ps1\`. Identify the hosted Wi-Fi Direct / local-area virtual adapter, which can have **a local IP without a default gateway** (the Windows host's local hotspot address serves as client gateway).
5. Set the correct network and adapter in NetGuard Settings and run a local ARP scan. If Scapy/Npcap cannot send/receive on that particular Windows virtual adapter, do not fake coverage; use a supported physical AP/router and document the limitation.

Reference: https://support.microsoft.com/en-us/windows/experience/connectivity-networking/use-your-windows-device-as-a-mobile-hotspot

## Final acceptance: **real physical router with real clients**

A mobile hotspot is a genuine AP/router for a cellular-data WLAN, but enterprise use must also be proven with a supported physical router or AP.

If you have permission to use an existing router **without modifying its configuration**, connect the NetGuard laptop and phones to the same permitted LAN, confirm IP/gateway/CIDR, run the existing local scan and document results. Prior tests on \`192.168.68.0/24\` proved actual ARP responses but counts varied widely; **this is not evidence of complete live client coverage**.

For an accurate, authoritative client list, integrate and validate a **model-supported authenticated router/AP client API** (e.g. selected RouterOS v7/OpenWrt devices), not merely an IP/address profile. An optional read-only OpenWrt hostapd SSH connector is implemented, but it is **not yet physically validated** and does not support arbitrary router brands. Generic ARP coverage must still be explicitly labeled *Partial*. Some enterprise networks additionally require per-VLAN sensors or controller access.

## Acceptance matrix — do not mark pass without actual evidence

| ID | Test on **real** local WLAN | Evidence / result |
|---|---|---|
| LAB-01 | Wi-Fi hotspot/router gives Windows PC a private IPv4 + gateway | Screenshot of device connection + preflight; check CIDR matches |
| LAB-02 | At least two test phones join the same real SSID | Wi-Fi connected indicators; no simulated devices |
| LAB-03 | At least one phone in addition to laptop is visible by NetGuard ARP | Exact IP+MAC matched to phone Wi-Fi page, private evidence |
| LAB-04 | First-seen unknown MAC generates one new alert | Unknown page + timestamped alert |
| LAB-05 | Verified phone moves from Unknown to Trusted | Approval action + Trusted page |
| LAB-06 | A subsequent scan saves history without falsely deleting missed devices | Scan History + last-seen evidence |
| LAB-07 | Name shows only if from DNS/OS/router source or verified admin label | Name source visible; Unknown otherwise |
| LAB-08 | Separate physical router test, if required for client's delivery | Actual router/AP model, clients and scan evidence; not a mock |

If any test fails, document the exact device, adapter, version, source and reason. Do not claim all-connected coverage or successful API integration if this was not demonstrated.

## Documentation and product scope

Real phone tethering is a lab network, not proof that NetGuard reads the administrative online-client list of arbitrary customer routers. The MVP includes a secure local web UI, SQLite persistence, Scapy ARP, first-seen alerts and review workflows; production commercial support needs hardened installation, least-privilege vendor connectors and open-source licensing review.

## Additional mandatory test: random/private MAC safety

| ID | Real network acceptance | Evidence |
|---|---|---|
| LAB-09 | Unknown device approval without both checks or mode is rejected | Error text and unchanged Unknown record |
| LAB-10 | Strict network denies Fixed and Rotating modes | Settings policy and verification error |
| LAB-11 | Change one consenting phone from Rotating to Off (or Fixed if allowed), reconnect, compare device-reported MAC | Device screenshots, new ARP reply, fresh unknown record if MAC changed |
| LAB-12 | Approve re-observed matching MAC, verify reviewer/mode/time persisted, revoke returns Unknown | Inventory and audit screenshots |

Do not mark an OFF/FIXED checkbox until verified **on the actual phone**. A MAC can be spoofed. The app does not remotely alter a phone's Wi-Fi configuration or detect exact join/disconnect events. Do not switch off private addressing on third-party devices without their informed agreement.

## Added acceptance evidence: OS route validation and CSV export

| ID | Physical / local result | Required proof |
|---|---|---|
| LAB-13 | Active network readiness checks match the actual Windows Wi-Fi/adapter | Screenshot of Networks readiness; compare with `ipconfig` |
| LAB-14 | When Windows exposes a unique default gateway, the chosen adapter populates Gateway IP | Device details + screenshot; manually verify gateway is the correct physical router |
| LAB-15 | Missing or ambiguous Windows gateway is not guessed | Blank gateway input; user supplies correct real IP |
| LAB-16 | A completed real scan appears in exported Scan History CSV | Authenticated export and matching database timestamp/count (never fabricate rows) |

The readiness panel does **not** independently verify Npcap, ARP capture permissions, router admin access, or Wi-Fi association/disassociation. Check those separately with the physical test devices.

## In-app operator evidence (new)

After completing each stage on the **actual physical network**, open `http://127.0.0.1:8765/lab` and mark the corresponding `LAB-01` through `LAB-08` check with your observed result. Link the relevant stored scan for tests 03–07. The web interface rejects PASS with a missing scan for these stages and refuses IDs from other network profiles. Note that a valid scan is a reference, **not proof of consent, Wi-Fi association or a matched phone MAC**. Keep the screenshots and authorized device-owner notes in a private project folder.

After the test, export both:
1. Scan History > **Export real scans (CSV)**, reflecting persisted scan counts from SQLite.
2. Real network lab > **Export record CSV**, reflecting what the signed-in human reviewer stated.

Do not present either CSV as a live device-association table or an independent signed acceptance certificate. If a physical step cannot be demonstrated, mark FAIL or BLOCKED with the reason.

## Live AP-side verification (new)

- [ ] Actual router proven to run OpenWrt with the necessary `hostapd`, `ubus` and SSH services
- [ ] Windows user manually verifies SSH host key and installs SSH public key authorization
- [ ] Read actual `hostapd.<interface> get_clients` results from one live consented station
- [ ] Check successful hostapd snapshot is not stale; compare MAC to phone's Wi-Fi settings
- [ ] Connect/disconnect phone; confirm source-specific event rows (router event vs inferred transition)
- [ ] Disable SSH briefly and verify no invented disconnect event or fabricated station address
- [ ] Confirm direct router data and events clear with selected network or all-network reset
