"""Run against an empty disposable DATABASE_URL with cargo build output."""
import base64, hashlib, hmac, json, os, secrets, socket, struct, subprocess, tempfile, threading, time, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib import request, error

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:%s" % sock.getsockname()[1]

def uid():
    return str(uuid.uuid4())

def seed():
    return base64.b32encode(secrets.token_bytes(20)).decode()

def otp(secret, offset=0):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30 + offset), hashlib.sha1).digest()
    n = digest[-1] & 15
    return "%06d" % ((int.from_bytes(digest[n:n+4], "big") & 0x7fffffff) % 1000000)

public, panel = port(), port()
def call(path, body=None, token="", status=200, admin=False, key=None, method=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    req = request.Request(
        "http://" + (panel if admin else public) + path,
        None if body is None else json.dumps(body).encode(),
        headers,
        method=method,
    )
    try:
        response = request.urlopen(req, timeout=10)
    except error.HTTPError as ex:
        response = ex
    assert response.status == status, (path, response.status, status)
    return json.load(response)

sessions = {}
def signup(login, admin):
    secret = seed()
    invite = call("/manage", {"action": "invite"}, admin, admin=True)["invite"]
    pw = secrets.token_urlsafe(18)
    data = dict(login=login, secret=secret, password=pw, code=otp(secret), invite=invite)
    result = call("/api/v1/login", data)
    call("/api/v1/login", data, status=401)
    result["_password"] = pw
    result["_secret"] = secret
    sessions[login] = result
    return result["token"]

def check():
    if time.time() % 30 > 22:
        time.sleep(31 - time.time() % 30)
    info = call("/api/v1/info")
    server_id = info["serverId"]
    assert uuid.UUID(server_id)
    spec = call("/api/v1/openapi.json")
    assert spec["openapi"] == "3.1.0"

    previous = dict(login=login, password=pw, code=otp(secret, -1))
    admin = call("/login", previous, admin=True)["token"]
    call("/login", previous, status=401, admin=True)

    alice = signup("alice", admin)
    bob = signup("bob", admin)
    assert len(sessions["alice"]["recoveryCodes"]) == 8
    assert sessions["alice"]["serverId"] == server_id

    # Verify cryptographic server-identity proof before sending credentials to a new domain.
    nonce = secrets.token_hex(16)
    proof_resp = call("/api/v1/identity/verify", dict(family=sessions["alice"]["family"], nonce=nonce))
    expected_proof = hmac.new(
        sessions["alice"]["serverProofKey"].encode(),
        f"{server_id}:{sessions['alice']['family']}:{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    assert proof_resp["serverId"] == server_id and proof_resp["proof"] == expected_proof

    # Verify recovery code login & single-use invalidation.
    rc = sessions["bob"]["recoveryCodes"][0]
    rc_login = call("/api/v1/login", dict(login="bob", password=sessions["bob"]["_password"], recoveryCode=rc, device="RecoveryPhone"))
    call("/api/v1/login", dict(login="bob", password=sessions["bob"]["_password"], recoveryCode=rc), status=401)
    sess_list = call("/api/v1/sessions", None, rc_login["token"])
    assert sess_list["recoveryCodesRemaining"] == 7 and len(sess_list["sessions"]) == 2
    call("/api/v1/sessions/" + rc_login["family"], None, alice, status=404, method="DELETE")
    call("/api/v1/sessions/" + rc_login["family"], None, bob, method="DELETE")

    call("/manage", {"action": "list"}, alice, 401, True)
    call("/api/v1/sync", {"changes": []}, admin, 401)

    def refresh(key, status=200):
        return call("/api/v1/refresh", dict(refresh=key), status=status)

    eve = signup("eve", admin)
    family = sessions["eve"]["refresh"]
    fresh = refresh(family)
    call("/api/v1/sync", {"changes": []}, eve, 401)
    call("/api/v1/sync", {"changes": []}, fresh["token"])
    refresh(family, 401)
    refresh(fresh["refresh"], 401)
    call("/api/v1/sync", {"changes": []}, fresh["token"], 401)

    # Projects CRUD, color, showCompleted, preferences sync.
    project = uid()
    call("/api/v1/projects", dict(id=project, name="Home", icon="🏠", color="#5947ba"), alice)
    updated_proj = call("/api/v1/projects/" + project, dict(color="#ff7043", showCompleted=True), alice, method="PATCH")
    assert updated_proj["color"] == "#ff7043" and updated_proj["showCompleted"] is True

    prefs = call("/api/v1/preferences", None, alice)
    assert prefs["defaultReminderTime"] == "09:00"
    prefs2 = call("/api/v1/preferences", dict(defaultReminderTime="08:30", sortMode="priority"), alice, method="PATCH")
    assert prefs2["defaultReminderTime"] == "08:30" and prefs2["sortMode"] == "priority"

    task = dict(id=uid(), title="Kitchen", priority=4, project=project, color="#4caf50", tags=["home", "repair"], sortOrder="a")
    def sync(token, *changes, status=200):
        return call("/api/v1/sync", dict(changes=changes), token, status)

    create = dict(body=task, mutation=uid())
    sync(bob, create, status=403)
    first_snapshot = sync(alice, create)
    baseline = first_snapshot["tasks"][0]
    assert first_snapshot["preferences"]["defaultReminderTime"] == "08:30"

    def delta(who, prev, *edits):
        return call("/api/v1/sync", dict(changes=edits, versions=prev["versions"]), who)

    assert delta(alice, first_snapshot)["delta"] and not delta(alice, first_snapshot)["tasks"]
    assert delta(alice, first_snapshot, create)["tasks"] == [baseline]
    assert sync(alice, create)["tasks"] == [baseline]
    assert not sync(bob)["tasks"]

    call("/api/v1/projects", dict(project=project, share="bob", color="#33766a"), alice)
    call("/api/v1/projects/" + project + "/member", dict(notifyEdit=False, color="#2e7d32"), bob, method="PATCH")
    shared = sync(bob)
    assert shared["tasks"] == [baseline]
    shared_proj = next(p for p in shared["projects"] if p["id"] == project)
    assert shared_proj["members"][0]["notifyEdit"] is False

    from concurrent.futures import ThreadPoolExecutor
    executor = ThreadPoolExecutor(max_workers=1)
    wake = executor.submit(call, "/api/v1/watch", dict(cursor=shared["cursor"]), bob)
    time.sleep(0.15)
    def change(**kw):
        return dict(body={**baseline, **kw}, mutation=uid(), base=baseline)
    sync(alice, change(title="Hall"))
    assert wake.result(timeout=5)["changed"]
    assert delta(bob, shared)["tasks"][0]["title"] == "Hall"
    executor.shutdown()
    merged = sync(bob, change(priority=1))["tasks"][0]
    assert merged["title"] == "Hall" and merged["priority"] == 1
    sync(bob, change(title="Stairs"), status=409)

    # Granular integration tokens & webhooks.
    def grant(kind, write, permissions=None):
        payload = dict(project=project, kind=kind, write=write, name=f"test-{kind}")
        if permissions is not None:
            payload["permissions"] = permissions
        return call("/api/v1/grants", payload, alice)

    api_grant = grant("api", True)
    api = api_grant["token"]
    mcp_ro = grant("mcp", False)["token"]
    grants_list = call("/api/v1/grants", None, alice)["grants"]
    assert len(grants_list) == 2

    # Webhook SSRF check (must block private IPs when loopback override is off; enabled in smoke for delivery check).
    wh_received = []
    class WhHandler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            wh_received.append((self.headers.get("X-Hina-Event"), self.headers.get("X-Hina-Signature-256"), raw))
            self.send_response(200)
            self.end_headers()
    wh_srv = HTTPServer(("127.0.0.1", 0), WhHandler)
    threading.Thread(target=wh_srv.serve_forever, daemon=True).start()
    wh = call("/api/v1/webhooks", dict(name="n8n", url=f"http://127.0.0.1:{wh_srv.server_port}/hook", projectIds=[project], events=["task.created"]), alice)

    k = uid()
    for _ in range(2):
        assert call("/api/v1/tasks", dict(title="Lamp", tags=["lighting"]), api, key=k)["id"] == k
    assert len(call("/api/v1/tasks", None, api)["tasks"]) == 2
    assert len(call("/api/v1/tasks?q=lamp&tag=lighting", None, api)["tasks"]) == 1
    assert any(t["name"] == "lighting" for t in call("/api/v1/tags", None, api)["tags"])

    # Wait briefly for webhook delivery and verify HMAC signature.
    for _ in range(30):
        if wh_received:
            break
        time.sleep(0.1)
    wh_srv.shutdown()
    assert wh_received and wh_received[0][0] == "task.created"
    expected_sig = "sha256=" + hmac.new(wh["secret"].encode(), wh_received[0][2], hashlib.sha256).hexdigest()
    assert wh_received[0][1] == expected_sig
    call("/api/v1/webhooks/" + wh["id"], None, alice, method="DELETE")

    revised = call("/api/v1/tasks/" + k, dict(rev=1, title="Blue lamp"), api, method="PATCH")
    assert revised["rev"] == 2
    call("/api/v1/tasks/" + k, dict(rev=1, title="Changed"), api, 409, method="PATCH")
    commented = call("/api/v1/tasks/" + k + "/comments", dict(text="Check wattage"), api)
    assert commented["comments"][0]["text"] == "Check wattage"
    call("/api/v1/tasks/" + k, None, api, method="DELETE")
    restored = call("/api/v1/tasks/" + k + "/restore", {}, api)
    assert restored["deleted"] is False

    # Image upload to local storage + thumbnail endpoint.
    import zlib
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(5))) + chunk(b"IEND", b"")
    def media(path, who, body=None):
        return request.urlopen(request.Request("http://" + public + "/api/v1/" + path, body, {"Authorization": "Bearer " + who}))
    try:
        media("uploads/" + project, api, png[:10])
        assert False
    except error.HTTPError as ex:
        assert ex.code == 400
    image = json.load(media("uploads/" + project, api, png + b"private-metadata"))["uploadId"]
    content = media("images/" + image, bob).read()
    assert content.startswith(png[:8]) and b"private-metadata" not in content
    thumb = media("images/" + image + "?thumb=1", bob).read()
    assert thumb.startswith(png[:8])
    call("/api/v1/tasks", dict(title="bad upload", images=[dict(uploadId=uid())]), api, 403)
    call("/api/v1/tasks", None, mcp_ro, 403)

    # Full MCP tools & permission checks.
    ro_tools = {t["name"] for t in call("/mcp", dict(id=1, method="tools/list"), mcp_ro)["result"]["tools"]}
    assert {"list_tasks", "search_tasks", "get_task", "list_tags", "list_projects"} == ro_tools
    call("/mcp", dict(id=1, method="tools/call", params={"name": "create_task", "arguments": {"title": "x"}}), mcp_ro, 403)

    mcp_write = grant("mcp", True)["token"]
    rw_tools = {t["name"] for t in call("/mcp", dict(id=1, method="tools/list"), mcp_write)["result"]["tools"]}
    assert {"create_task", "update_task", "complete_task", "delete_task", "restore_task", "move_task", "create_subtask", "add_comment", "add_attachment", "create_project", "update_project"} <= rw_tools

    fields = dict(
        title="Monthly",
        recurrence=dict(mode="scheduled", freq="monthly", interval=1, monthlyMode="last_day"),
        day="2027-01-31",
        time="12:30",
        offset="15",
        tags="home",
        fileUrl="nfs://storage/docs",
        subtasks=[dict(id=uid(), title="Review", done=True)],
    )
    issued = call("/mcp", dict(id=2, method="tools/call", params={"name": "create_task", "arguments": fields}), mcp_write)["result"]
    monthly = json.loads(issued["content"][0]["text"])
    assert monthly["repeat"] == "monthly" and monthly["daily"] and monthly["subtasks"] == fields["subtasks"]
    closed = call("/api/v1/tasks/" + monthly["id"] + "/complete", {}, api)
    successor = next(t for t in sync(bob)["tasks"] if t["id"] == closed["successor"])
    assert successor["done"] is False and not successor["subtasks"][0]["done"]

    # After-completion recurrence test.
    plant = call("/api/v1/tasks", dict(
        title="Water plants",
        day="2026-01-01",
        recurrence=dict(mode="after_completion", freq="daily", interval=5),
    ), api)
    plant_done = call("/api/v1/tasks/" + plant["id"] + "/complete", {}, api)
    assert plant_done["successor"]

    call("/api/v1/tasks", dict(title="bad", fileUrl="smb://user@host/share"), api, 400)
    daily = dict(id=uid(), title="Daily", day="2026-01-01", daily=True, project=project)
    current = sync(alice, dict(body=daily, mutation=uid()))["tasks"][0]
    for who in [alice, bob]:
        out = sync(who, dict(base=current, body=dict(current, done=True), mutation=uid()))
        assert len([t for t in out["tasks"] if t.get("daily") and t["title"] == "Daily" and not t.get("done")]) == 1
    following = next(t for t in out["tasks"] if t["title"] == "Daily" and not t.get("done"))
    second = sync(bob, dict(base=following, body=dict(following, done=True), mutation=uid()))
    assert len([t for t in second["tasks"] if t["title"] == "Daily" and not t.get("done")]) == 1

    # Admin status, settings, quota, trash purge.
    report = call("/manage", {"action": "list"}, admin, admin=True)
    assert report["status"]["serverId"] == server_id
    assert report["settings"]["trashRetentionDays"] == 30
    updated_admin = call("/manage", {"action": "update_settings", "trashRetentionDays": 45, "defaultQuotaMb": 1024}, admin, admin=True)
    assert updated_admin["settings"]["trashRetentionDays"] == 45 and updated_admin["settings"]["defaultQuotaMb"] == 1024
    call("/manage", {"action": "purge_trash"}, admin, admin=True)

    call("/api/v1/projects", dict(project=project, share="bob", remove=True), alice)
    reset = delta(bob, shared)
    assert not reset["delta"] and not reset["tasks"]
    assert not sync(bob)["tasks"]
    call("/api/v1/images/" + image, None, bob, 403)
    call("/api/v1/grants", dict(revoke=True), alice)
    call("/api/v1/tasks", None, api, 401)
    call("/api/v1/logout", {}, alice)
    sync(alice, status=401)
    refresh(sessions["alice"]["refresh"], 401)

    report = call("/manage", {"action": "list"}, admin, admin=True)
    assert any(e["action"] == "refresh_reuse" for e in report["log"])
    device = next(d for d in report["devices"] if d["login"] == "bob")
    call("/manage", {"action": "revoke_device", "id": device["id"]}, admin, admin=True)
    refresh(sessions["bob"]["refresh"], 401)
    sync(bob, status=401)

    for i in range(9):
        call("/api/v1/login", dict(login="locked", password="invalid", code="000000", invite="invalid"), status=401 if i < 8 else 429)
    subprocess.run([binary, "reset-admin"], env=dict(env, HINA_ADMIN=login, HINA_ADMIN_PASSWORD=secrets.token_urlsafe(18), HINA_ADMIN_TOTP=seed()), check=True)
    call("/manage", {"action": "list"}, admin, 401, True)
    print("OK full server contract suite passed")

if __name__ == "__main__":
    assert os.environ.get("HINA_DISPOSABLE") == "yes"
    login, pw, secret = "root", secrets.token_urlsafe(18), seed()
    binary = "target/debug/hina-server"
    data_dir = tempfile.TemporaryDirectory()
    env = dict(
        os.environ,
        HINA_PUBLIC=public,
        HINA_PANEL=panel,
        HINA_KEY=secrets.token_hex(32),
        HINA_DATA_DIR=data_dir.name,
        HINA_ALLOW_LOOPBACK_WEBHOOKS="yes",
    )
    subprocess.run([binary, "bootstrap"], env=dict(env, HINA_ADMIN=login, HINA_ADMIN_PASSWORD=pw, HINA_ADMIN_TOTP=secret), check=True)
    proc = subprocess.Popen([binary], env=env)
    try:
        for _ in range(100):
            try:
                request.urlopen("http://" + public + "/health", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        check()
    finally:
        proc.terminate()
        proc.wait()
        data_dir.cleanup()
