import tempfile
from pathlib import Path
from contextlib import closing
from netguard.web import create_app
from netguard.web.auth import create_admin
from netguard.web.services import device_database
from netguard.inventory import connect, ingest_scan

temp = tempfile.TemporaryDirectory(prefix="netguard-guide-")
app = create_app({"TESTING": True, "DATA_DIR": Path(temp.name)})
password = "GuideDemoOnly-123456!"
create_admin(app.config["AUTH_DB"], "guide-demo", password)
client = app.test_client()
client.get("/login")
with client.session_transaction() as s:
    csrf = s["_csrf"]
assert client.post("/login", data={"username":"guide-demo","password":password,"_csrf":csrf},follow_redirects=True).status_code == 200
with client.session_transaction() as s:
    csrf = s["_csrf"]
response = client.post("/settings/router",data={"_csrf":csrf,"action":"add","name":"Demo Network","vendor":"Example","model":"Training","gateway":"192.168.10.1","network":"192.168.10.0/24","mode":"arp","authorized":"yes"},follow_redirects=True)
assert response.status_code == 200
with closing(connect(str(device_database(app)))) as con:
    ingest_scan(con, "192.168.10.0/24", [
        {"mac":"02:00:00:00:00:05","ip":"192.168.10.5","device_name":"Demo phone"},
        {"mac":"02:00:00:00:00:06","ip":"192.168.10.6","device_name":"Demo tablet"},
        {"mac":"02:00:00:00:00:08","ip":"192.168.10.8","device_name":"Demo printer"},
    ])
    with con:
        con.execute("UPDATE devices SET trust_status='TRUSTED',custom_name='Demo phone' WHERE mac='02:00:00:00:00:05'")
app.run(host="127.0.0.1",port=8766,debug=False,use_reloader=False)
