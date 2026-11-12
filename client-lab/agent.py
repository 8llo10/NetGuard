"""NetGuard Client Lab Agent (Windows/desktop only).

Runs ONLY on 127.0.0.1:17888. Authorized, bounded ARP scan via Scapy/Npcap.
No cloud transmission, passwords, router login, TCP port scan or blocking.
This is a companion acceptance lab, not enterprise router integration.
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import psutil
from flask import Flask, abort, jsonify, request, render_template_string
from scapy.all import ARP, Ether, conf, srp

PORT = 17888
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "local-data"
DB = DATA / "client-lab.sqlite3"
SESSION_TOKEN = secrets.token_urlsafe(35)
SCAN_LOCK = threading.Lock()
app = Flask(__name__)
app.config.update(JSON_AS_ASCII=False, MAX_CONTENT_LENGTH=16 * 1024)


def utc_time():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def db_conn():
    DATA.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=10000")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            name TEXT,
            trusted INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            seen_scan INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stamp TEXT NOT NULL,
            network TEXT NOT NULL,
            seen INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            stamp TEXT NOT NULL,
            event TEXT NOT NULL
        );
    """)
    return db


def local_networks():
    """Only real, active interfaces' private IPv4; cap subnet to /24."""
    infos = []
    states = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if not states.get(name) or not states[name].isup:
            continue
        for entry in addresses:
            if entry.family != socket.AF_INET or not entry.netmask:
                continue
            try:
                ip = ipaddress.IPv4Address(entry.address)
                interface = ipaddress.IPv4Interface(f"{ip}/{entry.netmask}")
            except ValueError:
                continue
            approved_private = (
                ip in ipaddress.IPv4Network("10.0.0.0/8") or
                ip in ipaddress.IPv4Network("172.16.0.0/12") or
                ip in ipaddress.IPv4Network("192.168.0.0/16")
            )
            if not approved_private or ip.is_loopback or ip.is_link_local:
                continue
            if interface.network.prefixlen < 24:
                scope = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                limited = True
            else:
                scope = interface.network
                limited = False
            if scope.num_addresses > 256:
                continue
            infos.append({
                "id": f"{name}|{ip}",
                "name": name, "ip": str(ip), "cidr": str(scope),
                "limited": limited,
            })
    return sorted(infos, key=lambda n: (n["name"],n["ip"]))


def _choose_interface(ip):
    # Matching IP prevents silently probing on the wrong adapter.
    for scapy_iface in conf.ifaces.values():
        if str(getattr(scapy_iface, "ip", "")) == ip:
            return scapy_iface
    raise ValueError(
        "Scapy could not match this Windows adapter. Check Npcap installation "
        "and select an active Wi-Fi/Ethernet adapter."
    )


def discover(network: str, local_ip: str, passes: int = 3):
    """Union real ARP replies, one count per MAC/IP per pass."""
    iface = _choose_interface(local_ip)
    recorded = {}
    for _ in range(passes):
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        answered, _ = srp(packet, iface=iface, timeout=2.5,
                          retry=0, verbose=False)
        current = set()
        for _, received in answered:
            addr = str(received.psrc)
            mac = str(received.hwsrc).lower()
            if ipaddress.IPv4Address(addr) not in ipaddress.IPv4Network(network):
                continue
            key = (addr, mac)
            if key in current:
                continue
            current.add(key)
            if key not in recorded:
                recorded[key] = {"ip": addr, "mac": mac, "responses": 0}
            recorded[key]["responses"] += 1
    return list(recorded.values())


@app.before_request
def local_only():
    if request.host not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
        abort(403)
    if request.method != "GET":
        origin = request.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"):
            abort(403)
        if request.headers.get("X-NetGuard-Token") != SESSION_TOKEN:
            abort(403)


@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; object-src 'none'"
    )
    return response


@app.get("/")
def index():
    return render_template_string(PAGE, token=SESSION_TOKEN)


@app.get("/api/status")
def status():
    with closing(db_conn()) as db:
        rows = [dict(x) for x in db.execute(
            "SELECT * FROM devices ORDER BY last_seen DESC, ip ASC"
        )]
        latest = db.execute("SELECT MAX(id) FROM scans").fetchone()[0]
        history = [dict(x) for x in db.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 30"
        )]
        alerts = [dict(x) for x in db.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 30"
        )]
    for row in rows:
        row["seen"] = row["seen_scan"] == latest
    return jsonify({
        "networks": local_networks(), "devices": rows, "history": history,
        "alerts": alerts, "source": "REAL_ARP_PARTIAL",
        "lab_only": True,
    })


@app.post("/api/scan")
def scan():
    if not SCAN_LOCK.acquire(blocking=False):
        return jsonify({"error": "A scan is already running."}), 409
    try:
        body = request.get_json(silent=True) or {}
        if body.get("authorized") is not True:
            return jsonify({"error": "Network owner authorization is required."}), 400
        target = next(
            (n for n in local_networks() if n["id"] == body.get("network_id")),
            None,
        )
        if not target:
            return jsonify({"error": "Select an active local adapter/network."}), 400
        try:
            found = discover(target["cidr"], target["ip"])
        except Exception as exc:
            # Return actionable error, not a fabricated successful scan.
            return jsonify({"error": f"Actual ARP discovery failed: {exc}"}), 503
        stamp = utc_time()
        with closing(db_conn()) as db:
            with db:
                sid = db.execute(
                    "INSERT INTO scans(stamp,network,seen) VALUES (?,?,?)",
                    (stamp,target["cidr"],len(found))
                ).lastrowid
                for dev in found:
                    existing = db.execute(
                        "SELECT mac FROM devices WHERE mac=?", (dev["mac"],)
                    ).fetchone()
                    if existing is None:
                        name = socket.gethostname() if dev["ip"] == target["ip"] else None
                        db.execute(
                            "INSERT INTO devices(mac,ip,name,first_seen,last_seen,seen_scan) VALUES (?,?,?,?,?,?)",
                            (dev["mac"],dev["ip"],name,stamp,stamp,sid),
                        )
                        db.execute(
                            "INSERT INTO alerts(mac,stamp,event) VALUES (?,?,?)",
                            (dev["mac"],stamp,"NEW_UNKNOWN_MAC"),
                        )
                    else:
                        db.execute(
                            "UPDATE devices SET ip=?,last_seen=?,seen_scan=? WHERE mac=?",
                            (dev["ip"],stamp,sid,dev["mac"]),
                        )
        return jsonify({"ok": True, "scan_id": sid, "observed": len(found),
                        "network": target["cidr"],
                        "notice": "ARP response count; coverage may be incomplete."})
    finally:
        SCAN_LOCK.release()


@app.post("/api/trust")
def trust():
    body = request.get_json(silent=True) or {}
    mac = str(body.get("mac", "")).lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        return jsonify({"error": "Invalid MAC address."}), 400
    approved = body.get("trusted")
    if type(approved) is not bool:
        return jsonify({"error": "trusted must be true or false."}), 400
    name = body.get("name")
    if name is not None and (not isinstance(name, str) or len(name) > 100):
        return jsonify({"error": "Invalid device name."}), 400
    with closing(db_conn()) as db:
        with db:
            cur = db.execute(
                "UPDATE devices SET trusted=?,name=COALESCE(?,name) WHERE mac=?",
                (int(approved),name.strip() or None if name is not None else None,mac),
            )
        if cur.rowcount == 0:
            return jsonify({"error": "Device not found."}), 404
    return jsonify({"ok": True})


PAGE = r'''<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard | فحص الشبكة الحقيقي</title>
<style>
:root{--ink:#342633;--muted:#887583;--wine:#6b2846;--border:#eee0e7;--bg:#fcf8fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:Segoe UI,Tahoma,Arial,sans-serif;line-height:1.75}
header{background:linear-gradient(120deg,#59213b,#842f51);color:white;padding:20px max(22px,5vw);display:flex;align-items:center;justify-content:space-between;gap:12px}
.logo{font-size:24px;font-weight:900;letter-spacing:-.7px}header small{opacity:.85}.badge{font-size:12px;padding:6px 11px;border-radius:20px;background:#f7e2e9;color:#7b3150;font-weight:700}
header .badge{color:white;background:#ffffff20}main{max-width:1160px;margin:auto;padding:34px 20px}
h1{font-size:clamp(25px,3vw,35px);margin:0 0 9px}h2{font-size:19px;margin:0 0 16px}.muted{color:var(--muted);font-size:13px}
.notice{background:#fff2e2;border:1px solid #f2e0bd;border-radius:12px;padding:12px 17px;font-size:13px;margin:16px 0;color:#72532c}
.setup{display:flex;flex-wrap:wrap;align-items:center;gap:11px;margin:23px 0}
select,button,input{font:inherit;border-radius:11px;padding:12px 15px}
select,input{border:1px solid #dfcdd5;background:#fff;max-width:100%;min-width:240px}
button{border:1px solid #d7b4c2;background:white;color:var(--wine);font-weight:750;cursor:pointer}
button.primary{background:var(--wine);color:white;border-color:var(--wine)}
button:disabled{opacity:.5;cursor:not-allowed}.check{font-size:13px;display:inline-flex;gap:7px;align-items:center}.check input{min-width:0;accent-color:var(--wine)}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:22px 0}
.stat,.card{background:white;border:1px solid var(--border);border-radius:16px;padding:22px}.stat small{color:var(--muted);font-size:12px}.stat strong{display:block;font-size:35px;line-height:1.3;margin-top:8px}
.card{margin-top:20px;overflow-x:auto}.tabs{display:flex;gap:8px;flex-wrap:wrap}.tabs button.active{background:#f7e8ef;color:#70233f;border-color:#d8b3c2}
table{border-collapse:collapse;width:100%;min-width:710px;font-size:13px}th{text-align:right;background:#f9f5f7;color:#806876;font-size:12px}
th,td{padding:13px 12px;border-bottom:1px solid #f0e6ec}.mono{direction:ltr;display:inline-block;font-family:Consolas,monospace}.state{padding:4px 9px;border-radius:20px;font-size:11px;font-weight:700;background:#fff0d7;color:#98601b}.state.ok{background:#e6f6ec;color:#287847}.actions{display:flex;gap:7px}.actions button{padding:7px 10px;font-size:11px}
.empty{padding:30px;color:var(--muted);text-align:center}.error{color:#a33147}.success{color:#2d7853}
footer{text-align:center;padding:25px;color:var(--muted);font-size:11px}
@media(max-width:720px){.stats{grid-template-columns:1fr 1fr}.stat,.card{padding:15px}header{padding:15px}main{padding:18px 12px}.setup select{width:100%}}
</style></head><body><header><div><div class="logo">◈ NetGuard</div><small>Rogue Device Detection System</small></div><span class="badge">LIVE · LOCAL NETWORK</span></header>
<main><h1>فحص الشبكة الحقيقي</h1><p class="muted">نتائج من جهازك الحالي فقط · Scapy + Npcap + SQLite · لا تُرسل البيانات إلى الإنترنت</p>
<div class="notice">هذا فحص ARP حقيقي وليس محاكاة. قد لا ترد بعض أجهزة الشبكة؛ عدم ظهور جهاز لا يثبت أنه غير متصل. استخدم شبكة تملكها أو لديك إذن صريح بفحصها.</div>
<section class="setup"><select id="network" aria-label="شبكة الفحص"><option>جاري قراءة الشبكات...</option></select>
<label class="check"><input id="authorized" type="checkbox"> أملك صلاحية فحص هذه الشبكة</label>
<button class="primary" id="scan">بدء فحص حقيقي</button></section><p id="message" role="status" class="muted">جاهز</p>
<div class="stats"><div class="stat"><small>الأجهزة المحفوظة</small><strong id="total">0</strong></div><div class="stat"><small>شوهدت آخر فحص</small><strong id="seen">0</strong></div><div class="stat"><small>غير معروفة</small><strong id="unknown">0</strong></div><div class="stat"><small>موثوقة</small><strong id="trusted">0</strong></div></div>
<div class="card"><nav class="tabs"><button data-tab="devices" class="active">الأجهزة</button><button data-tab="unknown">غير المعروفة</button><button data-tab="trusted">الموثوقة</button><button data-tab="alerts">التنبيهات</button><button data-tab="history">سجل الفحص</button></nav>
<div id="content" class="empty">لم يجرِ فحص بعد.</div></div>
</main><footer>NetGuard Client Lab · Local loopback only · Partial ARP discovery</footer>
<script>
const CSRF={{ token|tojson }};
let model={},tab='devices';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,payload){
 let init=payload===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-NetGuard-Token':CSRF},body:JSON.stringify(payload)};
 const r=await fetch(path,init);const data=await r.json();
 if(!r.ok)throw Error(data.error||'فشلت العملية');return data;
}
async function refresh(){
 model=await api('/api/status');
 const el=$('network'),selected=el.value;el.replaceChildren();
 model.networks.forEach(n=>{const o=document.createElement('option');o.value=n.id;o.textContent=n.name+' · '+n.ip+' · '+n.cidr+(n.limited?' (جزء /24)':'');el.append(o)});
 if(model.networks.some(n=>n.id===selected))el.value=selected;
 if(!model.networks.length){const o=document.createElement('option');o.textContent='لا توجد شبكة IPv4 خاصة نشطة';el.append(o)}
 $('total').textContent=model.devices.length;
 $('seen').textContent=model.devices.filter(d=>d.seen).length;
 $('unknown').textContent=model.devices.filter(d=>!d.trusted).length;
 $('trusted').textContent=model.devices.filter(d=>d.trusted).length;
 render();
}
function render(){
 document.querySelectorAll('[data-tab]').forEach(x=>x.classList.toggle('active',x.dataset.tab===tab));
 let out='';
 if(['devices','unknown','trusted'].includes(tab)){
  let ds=model.devices.filter(d=>tab==='unknown'?!d.trusted:tab==='trusted'?d.trusted:true);
  out='<table><thead><tr><th>اسم الجهاز</th><th>IP</th><th>MAC</th><th>الثقة</th><th>رصد حديث</th><th>الإجراء</th></tr></thead><tbody>'+ds.map(d=>'<tr><td>'+esc(d.name||'غير معروف')+'</td><td class="mono">'+esc(d.ip)+'</td><td class="mono">'+esc(d.mac)+'</td><td><span class="state '+(d.trusted?'ok':'')+'">'+(d.trusted?'موثوق':'غير معروف')+'</span></td><td>'+esc(d.seen?'شوهد آخر فحص':'لم يظهر آخر فحص')+'</td><td><button data-mac="'+esc(d.mac)+'" data-trust="'+(d.trusted?'0':'1')+'">'+(d.trusted?'إلغاء الثقة':'اعتماد')+'</button></td></tr>').join('')+'</tbody></table>';
  if(!ds.length)out='<div class="empty">لا توجد أجهزة في هذه القائمة حتى الآن.</div>';
 }else if(tab==='alerts'){
 out='<table><thead><tr><th>الحدث</th><th>عنوان MAC</th><th>الوقت UTC</th></tr></thead><tbody>'+model.alerts.map(a=>'<tr><td>جهاز جديد غير معتمد</td><td class="mono">'+esc(a.mac)+'</td><td>'+esc(a.stamp)+'</td></tr>').join('')+'</tbody></table>';if(!model.alerts.length)out='<div class="empty">لا توجد تنبيهات بعد.</div>';
 }else{
 out='<table><thead><tr><th>رقم الفحص</th><th>الشبكة</th><th>عدد ردود ARP</th><th>الوقت UTC</th></tr></thead><tbody>'+model.history.map(h=>'<tr><td>#'+h.id+'</td><td class="mono">'+esc(h.network)+'</td><td>'+h.seen+'</td><td>'+esc(h.stamp)+'</td></tr>').join('')+'</tbody></table>';if(!model.history.length)out='<div class="empty">لا يوجد سجل فحص بعد.</div>';
 }
 $('content').innerHTML=out;
 document.querySelectorAll('[data-mac]').forEach(btn=>btn.onclick=async()=>{
   const approved=btn.dataset.trust==='1';const name=approved?prompt('اكتبي اسم الجهاز المؤكد (اختياري):',''):null;
   if(approved&&name===null)return;
   try{await api('/api/trust',{mac:btn.dataset.mac,trusted:approved,name});await refresh()}catch(e){$('message').textContent=e.message}
 });
}
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;render()});
$('scan').onclick=async()=>{
 const btn=$('scan');btn.disabled=true;$('message').textContent='الفحص جارٍ على الشبكة المصرح بها...';
 try{let res=await api('/api/scan',{network_id:$('network').value,authorized:$('authorized').checked});
 $('message').textContent='تم فحص '+res.network+' · '+res.observed+' جهازًا استجاب فعليًا (قد تكون النتائج ناقصة).';
 await refresh();
 }catch(e){$('message').textContent=e.message;$('message').className='error'}
 finally{btn.disabled=false}
};
refresh().catch(e=>$('message').textContent=e.message);
</script></body></html>'''


if __name__ == "__main__":
    print(f"NetGuard local agent: http://127.0.0.1:{PORT}")
    print("Authorized local scanning only; close this terminal to stop.")
    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True, use_reloader=False)
