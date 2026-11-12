# NetGuard — First Paid Client Review Checkpoint

**Status:** Prototype / client review, not an enterprise production security appliance.  
**Review date:** 12 Nov 2026.  
**Primary goal:** Demonstrate the requested seven-page web workflow and secure the client's feedback/approval to continue the paid implementation.

## What exists in the live local Flask repository

| Requirement from customer | Implementation evidence | What must still be verified |
|---|---|---|
| Login | Flask session, password hashing, CSRF protections | Run on customer's chosen Windows PC |
| Dashboard | Real SQLite counts and scan status | Visual browser review / UX feedback |
| Connected Devices | Historical device inventory, IP/MAC/name and source | **ARP responses do not guarantee all online devices**; test on real lab |
| Unknown Devices | New/unapproved MAC entries and review | Verify an actual newly joined test phone |
| Trusted Devices | Administrator approval / revocation | Real-device repeatability |
| Alerts | First-seen MAC event recorded in database | End-to-end newly joined phone test |
| Scan History | SQLite timestamps and per-scan counts | Confirm local timezone presentation if needed |
| Settings | Saved router metadata, CIDR, Windows adapter choice, per-network local SQLite | **Not** a universal live router API; connector testing remains |
| Automated tests | 56 tests passed on Linux Python 3.11 and Windows Python 3.14 (prior CI run) | Automated tests cannot validate a real home/hotspot network |

## Separate portable client preview

A standalone bilingual-style Arabic interactive HTML package was prepared *outside the production code* for UI review. The preview has obvious SAMPLE / SIMULATED markings on every page and contains **no real network scans or credentials**. It is meant for approval of page organization, visual theme and approval/alert workflows. It is not evidence of actual ARP functionality.

**Expected review sequence (5–8 minutes)**

1. Show Login + Overview and discuss the desired brand identity.
2. Show Devices with IP/MAC/name fields and clarify that names may be Unknown.
3. From Unknown, approve one sample device and show it under Trusted.
4. Click Simulated Scan to illustrate a new Unknown event and the resulting Alert and History.
5. Show Router Settings; distinguish saved LAN parameters from an actual authenticated vendor connector.
6. Ask the client which labels, table columns and dashboard cards should change before implementation is finalized.

## Real-lab proof required before final graduation delivery

Install on Windows, connect to an authorized LAN/hotspot, identify the **actual adapter and subnet** with `scripts/lab-preflight.ps1`, then configure and run NetGuard from the local Flask UI. Verify at least one consented test phone's **actual** IP/MAC, record first-seen alert and Trusted approval and save privacy-redacted screenshots. Do not substitute the preview's fake addresses as real network proof.

## Release-gate / what's pending

- A completed real-device end-to-end run on the user's Windows laptop.
- Vendor-specific authenticated router API connector(s) and capability checks for actual online-client inventory.
- Commercial installation, support/updates, security audit, backup and licensing review.
- Final customer-specific academic report and presentation.

## Approved client reply to request

Ask for written confirmation of (a) screen flow, (b) mandatory fields, (c) Arabic/English preference, (d) any additions/removals and (e) authorization to proceed with the final real-network build. The review is about scope and direction, **not a claim that the final network coverage has already been proven**.

## Working sources

- `netguard/web/` - Flask interfaces, authentication, settings.
- `scanner/arp_scan.py` - local authorized ARP discovery.
- `netguard/inventory.py` - SQLite devices, trust, events and scans.
- `docs/REAL-NETWORK-LAB-ACCEPTANCE.md` - actual phone/router proof plan.
- `docs/PROJECT-DIAGRAMS.md` - five academic architecture diagrams.
