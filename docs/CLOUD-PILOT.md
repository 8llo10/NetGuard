# NetGuard Cloud Pilot — Real database and same website

Live URL: https://netguard-client-preview.vercel.app/

## Implemented
- Flask API on Vercel, with dedicated Neon PostgreSQL database.
- Independent customer workspaces, scrypt password hashes, signed secure cookies and origin-protected writes.
- A Windows Cloud Agent collects real ARP replies on the authorized LAN and uploads IP/MAC observations over HTTPS using a unique per-customer key. Only the SHA-256 of that key is stored in the DB.
- Seven pages plus Settings display actual customer-scoped devices, first-seen alerts and scan history, no fake devices.
- Scan Now button requests an immediate scan from the connected local agent. Agent polls every 5 seconds; background scan around every 90 seconds.

## Limitations
- Vercel cannot directly scan a private client LAN; client runs the local Windows agent.
- ARP scanning is partial discovery: not all online devices can be discovered, and absent reply is not proof of disconnection. Router APIs are not universally implemented.
- Agent key is shown once, rotate in Settings; no passwords of routers are collected.
- This is a customer evaluation pilot, not security-audited enterprise production.
- The project uses the Vercel Hobby plan, which **restricts usage to personal, noncommercial purposes**. For paid customer usage, upgrade Vercel to Pro or move to compliant hosting. No paid plan was purchased.
- The database currently resides in EU Central. Confirm the customer's consent to sending network IP/MAC and cross-border retention under applicable privacy laws.
- Review Scapy GPL and Npcap redistribution licensing before commercial distribution.

## Getting real results
1. Sign up or sign in at the live website.
2. In Settings, copy the generated Agent Key.
3. On a Windows PC inside the authorized Wi-Fi/Ethernet network, install Python 3.11+ and Npcap, then download the Cloud Agent ZIP from Settings.
4. Run start-cloud-agent.bat, paste private key, select the real local network adapter and type yes to authorize scanning and cloud upload.
5. Keep the agent running. Use Scan Now on the website or the automated periodic scans.
6. Verify actual devices' MAC/IP, approve trusted devices and review alerts/history.

## Server structure
cloud-web/app.py: Flask API and session-based multi-customer access.
cloud-web/index.html: Arabic responsive pages and Settings.
client-lab/agent.py: bounded Scapy discovery on authorized local network.
client-lab/cloud_agent.py: HTTPS authenticated upload and Scan Now polling.
client-lab/start-cloud-agent.bat: Windows setup/launch.
