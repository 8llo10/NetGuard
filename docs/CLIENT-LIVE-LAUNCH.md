# Customer LIVE ARP Evaluation — Published launch

**Public evaluation entry:** https://netguard-client-preview.vercel.app/  
**Interactive UI-only preview:** https://netguard-client-preview.vercel.app/preview.html  
**Windows local scanner download:** https://netguard-client-preview.vercel.app/downloads/NetGuard-Live-Agent.zip

The public website is a **launcher and review portal**. A remote hosted web server cannot sniff the customer's private LAN or read connected device MAC addresses without a local probe. The customer must run the companion agent on a Windows laptop/PC connected to a network they own or are authorized to scan.

## Evaluation steps

1. Open the public evaluation link on a **Windows PC** on the target real Wi-Fi/Ethernet.
2. Install Python 3.11+ and Npcap via the official links if not already available. The Npcap license applies separately.
3. Download `NetGuard-Live-Agent.zip`, extract it, run `start-agent.bat`. It creates an isolated virtual environment and installs dependencies from PyPI.
4. Browse to **http://127.0.0.1:17888/** from the *same* PC.
5. Choose a detected active Windows network adapter, check the permission/ownership box and start **Real Scan**.
6. Observe actual responding devices (IP, MAC, optional real name); mark verified devices Trusted, check first-seen alerts and scan history. Device observations are saved to a local SQLite file under `local-data`.
7. Disconnect or add an authorized test device and repeat scanning; remember ARP nonresponses do not establish disconnection.

**Customer data stay local:** no scan payloads are sent to Vercel. The remote preview at /preview.html still uses synthetic values and is labeled as such. **The agent is a local test companion, not an installable commercial enterprise release, full AP/router API or continuous monitoring appliance.**

## What client should confirm

- They can run the companion on a Windows device with Npcap, permission to scan the connected LAN, and at least one responding network device.
- A real newly detected MAC creates an Unknown entry and first-seen alert.
- A verified device can be approved in Trusted.
- Scan records survive a refresh/restart.

If the Wi-Fi isolates clients or Npcap is unavailable, document that limitation instead of claiming all-connected device visibility.
