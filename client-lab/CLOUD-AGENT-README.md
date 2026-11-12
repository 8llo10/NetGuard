# NetGuard Cloud Agent — real customer network monitoring

This code enables the **same public NetGuard dashboard** to show real IP/MAC observations, alerts, trust and scan history stored in private PostgreSQL tables.

The hosted website is a dashboard/API, not a remote LAN scanner. An authorized Windows PC **inside the customer's LAN** runs this agent. It sends evidence to that customer's workspace over HTTPS. No inbound router port forwarding is needed.

## Steps
1. On the website **https://netguard-client-preview.vercel.app/** create an account with a strong password and your organization name.
2. In Settings obtain your **private Agent Key**. A key is shown once. Create a new one to revoke the old one.
3. On a Windows PC inside the test network, install Python 3.11+ (https://python.org/downloads/) and Npcap (https://npcap.com/, read license before commercial redistribution).
4. Extract this ZIP and run \`start-cloud-agent.bat\` (Windows Terminal/PowerShell). It installs Python requirements in a fresh virtual environment. If using existing environment, run \`python cloud_agent.py\`.
5. When prompted, **paste Agent Key**, select the real authorized Wi-Fi/Ethernet adapter and type \`yes\` to consent to uploading its device IP/MAC observations to the cloud.
6. Keep the terminal running. Revisit the same public web URL and sign in. After a successful scan, devices, unknown/ trusted, alerts and history will populate from real observations. Data stays in the customer's account, not visible to another company's account.
7. New MACs show UNKNOWN and trigger a first-seen alert. Trust approval stays saved between scans.

## Security and accuracy
- Only RFC1918 active local networks no wider than /24 are selectable. No arbitrary remote target field.
- The Agent Key travels over HTTPS, is hashed in cloud PostgreSQL, and is not saved on disk by this agent. The user pastes it when the agent starts.
- No router password is collected, no spoofing, no Wi-Fi password changes, no firewall blocking.
- The site stores device IP/MAC in the cloud **only with customer authorization**. Review Saudi privacy and data agreements before production use.
- ARP replies are partial evidence. Wi-Fi client isolation or guest networks can hide clients; missing ARP reply does not mean offline.
- Different MAC randomization by mobile OS may create new identifiers for the same physical device.
- Pilot only: agent lacks managed service installer, offline queue, automatic upgrades and enterprise monitoring SLOs. Cloud website is separate from the legacy offline Flask demo.
