"""Loopback-only HTTPS integration fixture. Requires an empty disposable Postgres cluster."""
import json, os, secrets, ssl, subprocess, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import request, error
import smoke, shutil
from pathlib import Path

assert os.environ.get("HINA_DISPOSABLE")=="yes"
host="localhost.test"
private=tempfile.TemporaryDirectory()
root=Path(private.name)
config=root/"configure-proxy.py"
shutil.copy("configure-proxy.py",config)
settings=root/".env"
settings.write_text("APP_PASSWORD="+secrets.token_hex(32)+"\n")
settings.chmod(0o600)
for name in ["previous.test",host]:
    subprocess.run(["python3",str(config),name],check=True)
snippet=root/"npm-private.conf"
assert snippet.stat().st_mode & 0o077==0
assert settings.read_text().count("HINA_PROXY_KEY=")==1
key=next(line.split("=",1)[1] for line in settings.read_text().splitlines() if line.startswith("HINA_PROXY_KEY="))
binary="target/debug/hina-server"
env=dict(os.environ,HINA_PUBLIC=smoke.public,HINA_PANEL=smoke.panel,HINA_KEY=secrets.token_hex(32),
         HINA_PUBLIC_HOST=host,HINA_PROXY_KEY=key,APP_PASSWORD=secrets.token_hex(32),
         POSTGRES_DB="proxy_test",POSTGRES_USER=os.environ["USER"])
subprocess.run(["psql","-X","-d","postgres","-c","CREATE DATABASE proxy_test"],check=True)
subprocess.run(["bash","db-init.sh"],env=env,check=True)
env["DATABASE_URL"]="postgresql://"+env["USER"]+"@localhost/proxy_test?host="+env["PGHOST"]
assert subprocess.run([binary],env=env,timeout=10).returncode!=0
env["DATABASE_URL"]="postgresql://hina_app@localhost/proxy_test?host="+env["PGHOST"]
secret=smoke.seed()
pw=secrets.token_urlsafe()
subprocess.run([binary,"bootstrap"],env=dict(env,HINA_ADMIN="operator",HINA_ADMIN_PASSWORD=pw,HINA_ADMIN_TOTP=secret),check=True)

def upstream(headers,data=b"{}"):
    req=request.Request("http://"+smoke.public+"/api/v1/sync",data,headers)
    try:
        return request.urlopen(req,timeout=5)
    except error.HTTPError as ex:
        return ex

headers={"Host":host,"X-Real-IP":"127.0.0.1","X-Forwarded-Proto":"https","X-Hina-Proxy":key,"Content-Type":"application/json"}

class Proxy(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        upstream_response=upstream({**headers,"Authorization":self.headers["Authorization"]},self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(upstream_response.status)
        for k in ("Strict-Transport-Security","Cache-Control"):
            self.send_header(k,upstream_response.headers[k])
        self.end_headers()
        self.wfile.write(upstream_response.read())

proc=subprocess.Popen([binary],env=env)
try:
    for _ in range(80):
        try:
            request.urlopen("http://"+smoke.public+"/health",timeout=1)
            break
        except OSError:
            time.sleep(.1)
    assert upstream({}).status==403
    for field,value in [("X-Hina-Proxy","invalid"),("Host","other.test"),("X-Forwarded-Proto","http"),("X-Real-IP","invalid"),("Origin","https://other.test")]:
        assert upstream({**headers,field:value}).status==403
    assert upstream(headers).status==401
    admin=smoke.call("/login",dict(login="operator",password=pw,code=smoke.otp(secret)),admin=True)["token"]
    invite=smoke.call("/manage",dict(action="invite"),admin,admin=True)["invite"]
    member=smoke.seed()
    data=dict(login="member",password=secrets.token_urlsafe(),secret=member,invite=invite,code=smoke.otp(member))
    login=request.Request("http://"+smoke.public+"/api/v1/login",json.dumps(data).encode(),headers)
    access=json.load(request.urlopen(login,timeout=10))["token"]
    with tempfile.TemporaryDirectory() as path:
        cert=path+"/loopback.pem"
        pem=path+"/key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-keyout",pem,"-out",cert],check=True,stderr=subprocess.DEVNULL)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,pem)
        with ThreadingHTTPServer(("127.0.0.1",0),Proxy) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            req=request.Request("https://127.0.0.1:%s/api/v1/sync"%server.server_port,b'{"changes":[]}',{"Authorization":"Bearer "+access})
            response=request.urlopen(req,context=ssl.create_default_context(cafile=cert),timeout=10)
            assert "no-store" in response.headers["Cache-Control"]
            assert "max-age" in response.headers["Strict-Transport-Security"]
            assert len(json.load(response)["projects"])==2
            server.shutdown()
        if shutil.which("nginx"):
            listen=smoke.port()
            nginx_conf=root/"nginx.conf"
            nginx_conf.write_text(f"""
daemon off;
pid {root}/nginx.pid;
error_log {root}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {root}/client;
    proxy_temp_path {root}/proxy;
    fastcgi_temp_path {root}/fastcgi;
    uwsgi_temp_path {root}/uwsgi;
    scgi_temp_path {root}/scgi;
    server {{
        listen {listen} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {pem};
        set $forward_scheme http;
        set $server 127.0.0.1;
        set $port {smoke.public.split(':')[1]};
        include {snippet};
        location / {{ return 404; }}
    }}
}}""")
            nginx=subprocess.Popen(["nginx","-p",str(root),"-c",str(nginx_conf)])
            try:
                time.sleep(1)
                assert nginx.poll() is None
                req=request.Request("https://"+listen+"/api/v1/sync",b'{"changes":[]}',{"Host":host,"Content-Type":"application/json","Authorization":"Bearer "+access,"X-Hina-Proxy":"discard","X-Real-IP":"discard"})
                with request.urlopen(req,context=ssl.create_default_context(cafile=cert),timeout=10) as response:
                    assert len(json.load(response)["projects"])==2
                print("PASS generated Advanced configuration over nginx HTTPS")
            finally:
                nginx.terminate()
                nginx.wait()
    print("PASS HTTPS proxy, required headers, limited database role, authenticated sync")
finally:
    proc.terminate()
    proc.wait()
