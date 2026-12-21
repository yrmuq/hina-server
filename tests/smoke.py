"""Run against an empty disposable DATABASE_URL with cargo build output."""
import base64, hashlib, hmac, json, os, secrets, socket, struct, subprocess, time, uuid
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
    headers = {"Content-Type":"application/json"}
    if token:
        headers["Authorization"]="Bearer "+token
    if key:
        headers["Idempotency-Key"]=key
    req = request.Request("http://"+(panel if admin else public)+path, None if body is None else json.dumps(body).encode(),headers,method=method)
    try:
        response=request.urlopen(req,timeout=10)
    except error.HTTPError as ex:
        response=ex
    assert response.status==status,(path,response.status,status)
    return json.load(response)

def signup(login, admin):
    secret=seed()
    invite=call("/manage",{"action":"invite"},admin,admin=True)["invite"]
    data=dict(login=login,secret=secret,password=secrets.token_urlsafe(),code=otp(secret),invite=invite)
    result=call("/api/v1/login",data)
    call("/api/v1/login",data,status=401)
    return result["token"]

def check():
    if time.time()%30>22:
        time.sleep(31-time.time()%30)
    previous=dict(login=login,password=pw,code=otp(secret,-1))
    admin=call("/login",previous,admin=True)["token"]
    call("/login",previous,status=401,admin=True)
    alice=signup("alice",admin)
    bob=signup("bob",admin)
    call("/manage",{"action":"list"},alice,401,True)
    call("/api/v1/sync",{"changes":[]},admin,401)
    project=uid()
    call("/api/v1/projects",dict(id=project,name="Home"),alice)
    task=dict(id=uid(),title="Kitchen",priority=4,project=project)
    def sync(token,*changes,status=200):
        return call("/api/v1/sync",dict(changes=changes),token,status)
    create=dict(body=task,mutation=uid())
    sync(bob,create,status=403)
    baseline=sync(alice,create)["tasks"][0]
    assert sync(alice,create)["tasks"]==[baseline]
    assert not sync(bob)["tasks"]
    call("/api/v1/projects",dict(project=project,share="bob"),alice)
    assert sync(bob)["tasks"]==[baseline]
    def change(**kw):
        return dict(body={**baseline,**kw},mutation=uid(),base=baseline)
    sync(alice,change(title="Hall"))
    merged=sync(bob,change(priority=1))["tasks"][0]
    assert merged["title"]=="Hall" and merged["priority"]==1
    sync(bob,change(title="Stairs"),status=409)
    def grant(kind,write):
        return call("/api/v1/grants",dict(project=project,kind=kind,write=write),alice)["token"]
    api=grant("api",True)
    mcp=grant("mcp",False)
    k=uid()
    for _ in range(2):
        assert call("/api/v1/tasks",dict(title="Lamp"),api,key=k)["id"]==k
    assert len(call("/api/v1/tasks",None,api)["tasks"])==2
    revised=call("/api/v1/tasks/"+k,dict(rev=1,title="Blue lamp"),api,method="PATCH")
    assert revised["rev"]==2
    call("/api/v1/tasks/"+k,dict(rev=1,title="Changed"),api,409,method="PATCH")
    png=base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M/wHwAF/gL+X2NDWQAAAABJRU5ErkJggg==")
    def media(path,who,body=None):
        return request.urlopen(request.Request("http://"+public+"/api/v1/"+path,body,{"Authorization":"Bearer "+who}))
    image=json.load(media("uploads/"+project,api,png))["uploadId"]
    assert media("images/"+image,bob).read()==png
    call("/api/v1/tasks",None,mcp,403)
    assert len(call("/mcp",dict(id=1,method="tools/list"),mcp)["result"]["tools"])==1
    call("/mcp",dict(id=1,method="tools/call",params={"name":"create_task"}),mcp,403)
    daily=dict(id=uid(),title="Daily",day="2026-01-01",daily=True,project=project)
    current=sync(alice,dict(body=daily,mutation=uid()))["tasks"][0]
    for who in [alice,bob]:
        out=sync(who,dict(base=current,body=dict(current,done=True),mutation=uid()))
        assert len([t for t in out["tasks"] if t.get("daily") and not t.get("done")])==1
    call("/api/v1/projects",dict(project=project,share="bob",remove=True),alice)
    assert not sync(bob)["tasks"]
    call("/api/v1/images/"+image,None,bob,403)
    call("/api/v1/grants",dict(revoke=True),alice)
    call("/api/v1/tasks",None,api,401)
    call("/api/v1/logout",{},alice)
    sync(alice,status=401)
    print("OK bootstrap, TOTP, invitations, isolation, sharing, retries, merge, conflict, n8n, MCP, revocation")

if __name__=="__main__":
    assert os.environ.get("HINA_DISPOSABLE")=="yes"
    login,pw,secret="root",secrets.token_urlsafe(),seed()
    binary="target/debug/hina-server"
    env=dict(os.environ,HINA_PUBLIC=public,HINA_PANEL=panel,HINA_KEY=secrets.token_hex(32))
    subprocess.run([binary,"bootstrap"],env=dict(env,HINA_ADMIN=login,HINA_ADMIN_PASSWORD=pw,HINA_ADMIN_TOTP=secret),check=True)
    proc=subprocess.Popen([binary],env=env)
    try:
        for i in range(100):
            try:
                request.urlopen("http://"+public+"/health",timeout=1)
                break
            except OSError:
                time.sleep(.1)
        check()
    finally:
        proc.terminate()
        proc.wait()
