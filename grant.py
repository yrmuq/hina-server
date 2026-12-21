#!/usr/bin/env python3
"""Issue a project-scoped Hina token without placing credentials in arguments."""
import getpass
import http.client
import json
import os
from pathlib import Path
import sys
import urllib.parse


def request(origin, method, body, bearer=None):
    connection = http.client.HTTPSConnection(origin, timeout=15)
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    try:
        connection.request("POST", "/api/v1/" + method, json.dumps(body), headers)
        response = connection.getresponse()
        if response.status != 200:
            raise SystemExit(f"Request rejected (HTTP {response.status})")
        return json.load(response)
    finally:
        connection.close()


def main():
    if not sys.stdin.isatty():
        raise SystemExit("Use an interactive terminal.")
    url = urllib.parse.urlsplit(input("Trusted HTTPS origin: ").strip())
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        raise SystemExit("Expected an HTTPS origin without credentials or a path.")
    origin = url.netloc
    kind = input("Grant type (api/mcp) or revoke-all: ").strip()
    if kind not in ("api", "mcp", "revoke-all"):
        raise SystemExit("Unknown action")
    user = request(origin, "login", {
        "login": input("Login: ").strip(),
        "password": getpass.getpass("Password: "),
        "code": getpass.getpass("TOTP: "),
    })
    token = user["token"]
    try:
        if kind == "revoke-all":
            if input("Type revoke to revoke all your API and MCP tokens: ") == "revoke":
                request(origin, "grants", {"revoke": True}, token)
            return
        roots = [p for p in request(origin, "sync", {"changes": []}, token)["projects"]
                 if p["owner"] == user["id"] and p["root"] == p["id"]]
        for i, project in enumerate(roots, 1):
            print(i, repr(project["name"]), project["id"])
        number = int(input("Root project number: "))
        if not 1 <= number <= len(roots):
            raise SystemExit("Invalid selection")
        root = roots[number - 1]
        write = input("Read-only by default. Type write to permit editing: ") == "write"
        path = Path.home() / ".config" / "hina" / (kind + "-" + root["id"] + ".token")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            try:
                grant = request(origin, "grants", {
                    "project": root["id"], "kind": kind, "write": write,
                }, token)
                file.write(grant["token"])
            except BaseException:
                path.unlink(missing_ok=True)
                raise
        print("Private token file", path)
    finally:
        request(origin, "logout", {}, token)


if __name__ == "__main__":
    main()
