#!/usr/bin/env python3
"""Configure the local installation and generate a private NPM Advanced snippet."""
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

def private_write(path, data):
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,delete=False) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name,path)

def main():
    if len(sys.argv)!=2:
        raise SystemExit("Usage: python3 configure-proxy.py planner.example.org")
    host=sys.argv[1].lower()
    if len(host)>253 or "." not in host or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in host.split(".")):
        raise SystemExit("Use the plain public DNS hostname without port, path or scheme")
    root=Path(__file__).resolve().parent
    env=root/".env"
    if env.is_symlink() or env.stat().st_mode & 0o077:
        raise SystemExit("Use a regular .env file with permissions 0600")
    lines=env.read_text().splitlines()
    if not any(re.fullmatch(r"APP_PASSWORD=[a-f0-9]{64}",line) for line in lines):
        raise SystemExit("Migrate the database role first. See docs/proxy-ru.md")
    key=secrets.token_hex(32)
    entries=[line for line in lines if not re.match(r"^\s*(?:export\s+)?HINA_(?:PUBLIC_HOST|PROXY_KEY)\s*=",line)]
    entries.extend(["HINA_PUBLIC_HOST="+host,"HINA_PROXY_KEY="+key])
    block="""client_max_body_size 8m;
client_body_timeout 15s;
send_timeout 30s;
"""
    for route in ("^~ /api/v1/", "= /mcp"):
        block+="location "+route+""" {
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Hina-Proxy SECRET;
    proxy_request_buffering on;
    proxy_connect_timeout 5s;
    proxy_read_timeout 35s;
    proxy_pass $forward_scheme://$server:$port$request_uri;
}
""".replace("SECRET",key)
    private_write(root/"npm-private.conf",block)
    private_write(env,"\n".join(entries)+"\n")
    print("Private .env and npm-private.conf updated. Replace the Advanced snippet and recreate the server container.")

if __name__=="__main__":
    main()
