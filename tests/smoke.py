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

sessions={}
def signup(login, admin):
    secret=seed()
    invite=call("/manage",{"action":"invite"},admin,admin=True)["invite"]
    data=dict(login=login,secret=secret,password=secrets.token_urlsafe(),code=otp(secret),invite=invite)
    result=call("/api/v1/login",data)
    call("/api/v1/login",data,status=401)
    sessions[login]=result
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
    def refresh(key,status=200):
        return call("/api/v1/refresh",dict(refresh=key),status=status)
    eve=signup("eve",admin)
    family=sessions["eve"]["refresh"]
    fresh=refresh(family)
    call("/api/v1/sync",{"changes":[]},eve,401)
    call("/api/v1/sync",{"changes":[]},fresh["token"])
    refresh(family,401)
    refresh(fresh["refresh"],401)
    call("/api/v1/sync",{"changes":[]},fresh["token"],401)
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
    shared=sync(bob)
    assert shared["tasks"]==[baseline]
    from concurrent.futures import ThreadPoolExecutor
    executor=ThreadPoolExecutor(max_workers=1)
    wake=executor.submit(call,"/api/v1/watch",dict(cursor=shared["cursor"]),bob)
    time.sleep(.15)
    def change(**kw):
        return dict(body={**baseline,**kw},mutation=uid(),base=baseline)
    sync(alice,change(title="Hall"))
    assert wake.result(timeout=5)["changed"]
    executor.shutdown()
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
    import zlib
    def chunk(tag,data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data))
    png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(bytes(5)))+chunk(b"IEND",b"")
    def media(path,who,body=None):
        return request.urlopen(request.Request("http://"+public+"/api/v1/"+path,body,{"Authorization":"Bearer "+who}))
    try:
        media("uploads/"+project,api,png[:10])
        assert False
    except error.HTTPError as ex:
        assert ex.code==400
    image=json.load(media("uploads/"+project,api,png+b"private-metadata"))["uploadId"]
    content=media("images/"+image,bob).read()
    assert content.startswith(png[:8]) and b"private-metadata" not in content
    call("/api/v1/tasks",dict(title="bad upload",images=[dict(uploadId=uid())]),api,403)
    call("/api/v1/tasks",None,mcp,403)
    assert len(call("/mcp",dict(id=1,method="tools/list"),mcp)["result"]["tools"])==1
    call("/mcp",dict(id=1,method="tools/call",params={"name":"create_task"}),mcp,403)
    mcp_write=grant("mcp",True)
    fields=dict(title="Monthly",repeat="monthly",day="2027-01-31",time="12:30",offset="15",tags="home",fileUrl="nfs://storage/docs",subtasks=[dict(id=uid(),title="Review",done=True)])
    issued=call("/mcp",dict(id=2,method="tools/call",params={"name":"create_task","arguments":fields}),mcp_write)["result"]
    monthly=json.loads(issued["content"][0]["text"])
    assert monthly["repeat"]=="monthly" and monthly["daily"] and monthly["subtasks"]==fields["subtasks"]
    closed=call("/api/v1/tasks/"+monthly["id"],dict(rev=1,done=True),api,method="PATCH")
    successor=next(t for t in sync(bob)["tasks"] if t["id"]==closed["successor"])
    assert successor["done"]==False and not successor["subtasks"][0]["done"]
    call("/api/v1/tasks",dict(title="bad",fileUrl="smb://user@host/share"),api,400)
    daily=dict(id=uid(),title="Daily",day="2026-01-01",daily=True,project=project)
    current=sync(alice,dict(body=daily,mutation=uid()))["tasks"][0]
    for who in [alice,bob]:
        out=sync(who,dict(base=current,body=dict(current,done=True),mutation=uid()))
        assert len([t for t in out["tasks"] if t.get("daily") and t["title"]=="Daily" and not t.get("done")])==1
    following=next(t for t in out["tasks"] if t["title"]=="Daily" and not t.get("done"))
    second=sync(bob,dict(base=following,body=dict(following,done=True),mutation=uid()))
    assert len([t for t in second["tasks"] if t["title"]=="Daily" and not t.get("done")])==1
    call("/api/v1/projects",dict(project=project,share="bob",remove=True),alice)
    assert not sync(bob)["tasks"]
    call("/api/v1/images/"+image,None,bob,403)
    call("/api/v1/grants",dict(revoke=True),alice)
    call("/api/v1/tasks",None,api,401)
    call("/api/v1/logout",{},alice)
    sync(alice,status=401)
    refresh(sessions["alice"]["refresh"],401)
    report=call("/manage",{"action":"list"},admin,admin=True)
    assert any(e["action"]=="refresh_reuse" for e in report["log"])
    device=next(d for d in report["devices"] if d["login"]=="bob")
    call("/manage",{"action":"revoke_device","id":device["id"]},admin,admin=True)
    refresh(sessions["bob"]["refresh"],401)
    sync(bob,status=401)
    for i in range(9):
        call("/api/v1/login",dict(login="locked",password="invalid",code="000000",invite="invalid"),status=401 if i<8 else 429)
    subprocess.run([binary,"reset-admin"],env=dict(env,HINA_ADMIN=login,HINA_ADMIN_PASSWORD=secrets.token_urlsafe(),HINA_ADMIN_TOTP=seed()),check=True)
    call("/manage",{"action":"list"},admin,401,True)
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
