//! End-to-end contract suite against a disposable PostgreSQL database.
//! Run with: HINA_DISPOSABLE=yes DATABASE_URL=... cargo test --test contracts -- --ignored --nocapture

use image::ImageFormat;
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    io::{BufRead, BufReader, Cursor, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret};
use uuid::Uuid;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn rand_hex(n: usize) -> String {
    let b: Vec<u8> = (0..n).map(|_| rand::random::<u8>()).collect();
    hex::encode(b)
}

fn seed() -> String {
    let raw: [u8; 20] = rand::random();
    Secret::new_stack(raw).to_base32()
}

fn otp(secret: &str, offset_steps: i64) -> String {
    let secret = Secret::try_from_base32(secret).unwrap();
    let totp = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(0)
        .with_step_duration(30)
        .with_secret(secret)
        .with_account_name("Hina")
        .build()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let t = ((now / 30 + offset_steps) * 30) as u64;
    totp.generate(t).to_string()
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut o = [0x5cu8; 64];
    let mut i = [0x36u8; 64];
    for idx in 0..64 {
        o[idx] ^= kb[idx];
        i[idx] ^= kb[idx];
    }
    let mut inner = Sha256::new();
    inner.update(i);
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(o);
    outer.update(ih);
    hex::encode(outer.finalize())
}

struct Client {
    public: String,
    panel: String,
    agent: ureq::Agent,
}

impl Client {
    fn new(public: String, panel: String) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        Self {
            public,
            panel,
            agent,
        }
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&V>,
        token: &str,
        expected: u16,
        admin: bool,
        idempotency: Option<&str>,
    ) -> V {
        let base = if admin { &self.panel } else { &self.public };
        let url = format!("http://{base}{path}");
        let mut resp = match method {
            "GET" => {
                let mut r = self.agent.get(&url);
                if !token.is_empty() {
                    r = r.header("Authorization", format!("Bearer {token}"));
                }
                r.call().unwrap()
            }
            "DELETE" => {
                let mut r = self.agent.delete(&url);
                if !token.is_empty() {
                    r = r.header("Authorization", format!("Bearer {token}"));
                }
                r.call().unwrap()
            }
            "PATCH" => {
                let mut r = self.agent.patch(&url);
                if !token.is_empty() {
                    r = r.header("Authorization", format!("Bearer {token}"));
                }
                r.send_json(body.unwrap_or(&json!({}))).unwrap()
            }
            _ => {
                let mut r = self.agent.post(&url);
                if !token.is_empty() {
                    r = r.header("Authorization", format!("Bearer {token}"));
                }
                if let Some(k) = idempotency {
                    r = r.header("Idempotency-Key", k);
                }
                r.send_json(body.unwrap_or(&json!({}))).unwrap()
            }
        };
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        assert_eq!(status, expected, "{method} {path} -> {status}: {text}");
        serde_json::from_str(&text).unwrap_or(V::Null)
    }

    fn media(&self, method: &str, path: &str, token: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
        let url = format!("http://{}/api/v1/{path}", self.public);
        let mut resp = if method == "POST" {
            self.agent
                .post(&url)
                .header("Authorization", format!("Bearer {token}"))
                .send(body.unwrap_or(&[]))
                .unwrap()
        } else {
            self.agent
                .get(&url)
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .unwrap()
        };
        let status = resp.status().as_u16();
        let bytes = resp.body_mut().read_to_vec().unwrap_or_default();
        (status, bytes)
    }
}

fn spawn_webhook_receiver() -> (u16, Arc<Mutex<Vec<(String, String, Vec<u8>)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Arc<Mutex<Vec<(String, String, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let store = captured.clone();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = handle_webhook_conn(&mut stream, &store);
        }
    });
    (port, captured)
}

fn handle_webhook_conn(
    stream: &mut TcpStream,
    store: &Arc<Mutex<Vec<(String, String, Vec<u8>)>>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    reader.read_line(&mut first)?;
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    store.lock().unwrap().push((
        headers.get("x-hina-event").cloned().unwrap_or_default(),
        headers
            .get("x-hina-signature-256")
            .cloned()
            .unwrap_or_default(),
        body,
    ));
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
    Ok(())
}

fn check_move_and_complete(client: &Client, alice: &str, from: &str, to: &str, image: &str) {
    let series = Uuid::new_v4().to_string();
    let child = Uuid::new_v4().to_string();
    let nested = Uuid::new_v4().to_string();
    let other = Uuid::new_v4().to_string();
    let sync = |request: &V| {
        client.call(
            "POST",
            "/api/v1/sync",
            Some(request),
            alice,
            200,
            false,
            None,
        )
    };
    let initial = sync(&json!({"only":series, "changes":[
        {"mutation":Uuid::new_v4(),"body":{"id":series,"title":"Move series","project":from,
            "daily":true,"repeat":"daily","day":"2040-01-02","done":false}},
        {"mutation":Uuid::new_v4(),"body":{"id":child,"parent":series,"title":"Move child",
            "project":from,"images":[{"uploadId":image}]}},
        {"mutation":Uuid::new_v4(),"body":{"id":nested,"parent":child,"title":"Nested","project":from}},
        {"mutation":Uuid::new_v4(),"body":{"id":other,"parent":series,"title":"Separate","project":to}}
    ]}));
    let base = &initial["tasks"][0];
    let request = json!({"changes":[{"mutation":Uuid::new_v4(),"base":base,
        "body":{"id":series,"project":to,"done":true}}]});
    let result = sync(&request);
    let all = result["tasks"].as_array().unwrap();
    let original = |id: &str| all.iter().find(|t| t["id"] == id).unwrap();
    for id in [&series, &child, &nested] {
        assert_eq!(original(id)["project"], to);
    }
    let next = &original(&series)["successor"];
    assert_eq!(original(next.as_str().unwrap())["project"], to);
    let copies: Vec<_> = all.iter().filter(|t| t["parent"] == *next).collect();
    assert_eq!(copies.len(), 1);
    let copy = copies[0];
    assert_eq!(copy["title"], "Move child");
    assert_eq!(copy["project"], to);
    let relocated = &original(&child)["images"][0]["uploadId"];
    assert!(relocated.is_string() && relocated != image);
    assert_eq!(copy["images"][0]["uploadId"], *relocated);
    assert!(
        all.iter()
            .any(|t| t["parent"] == copy["id"] && t["title"] == "Nested" && t["project"] == to)
    );
    assert_eq!(sync(&request)["versions"], result["versions"]);
    client.call(
        "POST",
        &format!("/api/v1/tasks/{series}/undo"),
        Some(&json!({})),
        alice,
        200,
        false,
        None,
    );
    let undone = sync(&json!({"changes":[]}));
    let remaining = undone["tasks"].as_array().unwrap();
    assert!(
        remaining
            .iter()
            .all(|t| t["id"] != *next && t["parent"] != *next && t["parent"] != copy["id"])
    );
    assert!(
        remaining
            .iter()
            .any(|t| t["id"] == other && t["parent"] == series)
    );
    assert!(
        remaining
            .iter()
            .any(|t| t["id"] == nested && t["parent"] == child)
    );
}

fn check_separate_project_restore(client: &Client, alice: &str, bob: &str, shared: &str) {
    let add = |name: &str, parent: &str| {
        let id = Uuid::new_v4().to_string();
        client.call(
            "POST",
            "/api/v1/projects",
            Some(&json!({"id":id,"name":name,"parent":parent})),
            alice,
            200,
            false,
            None,
        );
        id
    };
    let outer = add("Outer", shared);
    let middle = add("Middle", &outer);
    let inner = add("Inner", &middle);
    let projects =
        |actor: &str| client.call("GET", "/api/v1/projects", None, actor, 200, false, None);
    assert!(
        projects(bob)["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == inner)
    );
    for id in [&inner, &outer] {
        client.call(
            "DELETE",
            &format!("/api/v1/projects/{id}"),
            None,
            alice,
            200,
            false,
            None,
        );
    }
    let restore = |id: &str| {
        client.call(
            "POST",
            &format!("/api/v1/projects/{id}/restore"),
            Some(&json!({})),
            alice,
            200,
            false,
            None,
        )
    };
    assert_eq!(restore(&middle)["restored"], 1);
    let result = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes":[],"includeTrash":true})),
        alice,
        200,
        false,
        None,
    );
    assert!(
        result["trashedProjects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == inner && p["root"] == middle)
    );
    assert_eq!(restore(&inner)["restored"], 1);
    assert!(
        projects(alice)["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == inner && p["parent"] == middle && p["root"] == middle)
    );
    assert!(
        projects(bob)["projects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != inner && p["id"] != middle)
    );
}

#[test]
#[ignore = "requires disposable PostgreSQL via HINA_DISPOSABLE=yes and DATABASE_URL"]
fn full_server_contracts() {
    assert_eq!(env::var("HINA_DISPOSABLE").as_deref(), Ok("yes"));
    let db_url = env::var("DATABASE_URL").expect("DATABASE_URL required");
    let binary = env!("CARGO_BIN_EXE_hina-server");
    let public = free_addr();
    let panel = free_addr();
    let data_dir = env::temp_dir().join(format!("hina-contracts-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&data_dir).unwrap();
    let hina_key = rand_hex(32);
    let admin_login = "root";
    let admin_pw = rand_hex(18);
    let admin_secret = seed();

    let status = Command::new(binary)
        .arg("bootstrap")
        .env("DATABASE_URL", &db_url)
        .env("HINA_KEY", &hina_key)
        .env("HINA_DATA_DIR", &data_dir)
        .env("HINA_ADMIN", admin_login)
        .env("HINA_ADMIN_PASSWORD", &admin_pw)
        .env("HINA_ADMIN_TOTP", &admin_secret)
        .status()
        .unwrap();
    assert!(status.success());

    let _proc = ChildGuard(
        Command::new(binary)
            .env("DATABASE_URL", &db_url)
            .env("HINA_KEY", &hina_key)
            .env("HINA_DATA_DIR", &data_dir)
            .env("HINA_PUBLIC", &public)
            .env("HINA_PANEL", &panel)
            .env("HINA_ALLOW_LOOPBACK_WEBHOOKS", "yes")
            .spawn()
            .unwrap(),
    );

    let client = Client::new(public.clone(), panel.clone());
    let mut ready = false;
    for _ in 0..100 {
        if client
            .agent
            .get(format!("http://{public}/health"))
            .call()
            .is_ok_and(|r| r.status().as_u16() == 200)
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "server failed to start");
    let existing = client.call("GET", "/setup", None, "", 200, true, None);
    assert_eq!(existing["required"], false);
    client.call(
        "POST",
        "/setup/start",
        Some(&json!({})),
        "",
        404,
        true,
        None,
    );
    client.call("GET", "/setup", None, "", 404, false, None);

    // Avoid TOTP window rollover mid-test.
    let rem = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        % 30;
    if rem > 22 {
        thread::sleep(Duration::from_secs(31 - rem));
    }

    let info = client.call("GET", "/api/v1/info", None, "", 200, false, None);
    let server_id = info["serverId"].as_str().unwrap().to_owned();
    assert!(Uuid::parse_str(&server_id).is_ok());
    assert_eq!(info["protocolVersion"], 2);
    let openapi = client.call("GET", "/api/v1/openapi.json", None, "", 200, false, None);
    assert_eq!(openapi["openapi"], "3.1.0");

    // Admin login & TOTP replay protection
    let prev_login =
        json!({"login": admin_login, "password": admin_pw, "code": otp(&admin_secret, -1)});
    let admin_tok = client.call("POST", "/login", Some(&prev_login), "", 200, true, None)["token"]
        .as_str()
        .unwrap()
        .to_owned();
    client.call("POST", "/login", Some(&prev_login), "", 401, true, None);

    let signup = |name: &str| -> (V, String) {
        let sec = seed();
        let pw = rand_hex(16);
        let inv = client.call(
            "POST",
            "/manage",
            Some(&json!({"action": "invite"})),
            &admin_tok,
            200,
            true,
            None,
        )["invite"]
            .as_str()
            .unwrap()
            .to_owned();
        let req = json!({"login": name, "secret": sec, "password": pw, "code": otp(&sec, 0), "invite": inv});
        let res = client.call("POST", "/api/v1/login", Some(&req), "", 200, false, None);
        client.call("POST", "/api/v1/login", Some(&req), "", 401, false, None);
        (res, pw)
    };

    let (alice_sess, _alice_pw) = signup("alice");
    let (bob_sess, bob_pw) = signup("bob");
    let alice = alice_sess["token"].as_str().unwrap().to_owned();
    let bob = bob_sess["token"].as_str().unwrap().to_owned();
    assert_eq!(alice_sess["recoveryCodes"].as_array().unwrap().len(), 8);
    assert_eq!(alice_sess["serverId"], server_id);

    // Cryptographic server-identity verification before domain change
    let nonce = rand_hex(16);
    let fam = alice_sess["family"].as_str().unwrap();
    let proof_key = alice_sess["serverProofKey"].as_str().unwrap();
    let proof_resp = client.call(
        "POST",
        "/api/v1/identity/verify",
        Some(&json!({"family": fam, "nonce": nonce})),
        "",
        200,
        false,
        None,
    );
    let expected_proof = hmac_sha256_hex(
        proof_key.as_bytes(),
        format!("{server_id}:{fam}:{nonce}").as_bytes(),
    );
    assert_eq!(proof_resp["serverId"], server_id);
    assert_eq!(proof_resp["proof"], expected_proof);

    // Recovery code login (single use) & session management
    let rc = bob_sess["recoveryCodes"][0].as_str().unwrap();
    let rc_login = client.call(
        "POST",
        "/api/v1/login",
        Some(&json!({"login": "bob", "password": bob_pw, "recoveryCode": rc, "device": "Phone"})),
        "",
        200,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/login",
        Some(&json!({"login": "bob", "password": bob_pw, "recoveryCode": rc})),
        "",
        401,
        false,
        None,
    );
    let sess_info = client.call(
        "GET",
        "/api/v1/sessions",
        None,
        rc_login["token"].as_str().unwrap(),
        200,
        false,
        None,
    );
    assert_eq!(sess_info["recoveryCodesRemaining"], 7);
    assert_eq!(sess_info["sessions"].as_array().unwrap().len(), 2);
    let rc_fam = rc_login["family"].as_str().unwrap();
    client.call(
        "DELETE",
        &format!("/api/v1/sessions/{rc_fam}"),
        None,
        &alice,
        404,
        false,
        None,
    );
    client.call(
        "DELETE",
        &format!("/api/v1/sessions/{rc_fam}"),
        None,
        &bob,
        200,
        false,
        None,
    );

    // Realm separation & refresh reuse detection
    client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "list"})),
        &alice,
        401,
        true,
        None,
    );
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": []})),
        &admin_tok,
        401,
        false,
        None,
    );
    let (eve_sess, _) = signup("eve");
    let eve_tok = eve_sess["token"].as_str().unwrap();
    let eve_ref = eve_sess["refresh"].as_str().unwrap();
    let fresh = client.call(
        "POST",
        "/api/v1/refresh",
        Some(&json!({"refresh": eve_ref})),
        "",
        200,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": []})),
        eve_tok,
        401,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": []})),
        fresh["token"].as_str().unwrap(),
        200,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/refresh",
        Some(&json!({"refresh": eve_ref})),
        "",
        401,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/refresh",
        Some(&json!({"refresh": fresh["refresh"]})),
        "",
        401,
        false,
        None,
    );

    // Projects CRUD, preferences, sync, delta, watch, sharing & member settings
    let project = Uuid::new_v4().to_string();
    client.call(
        "POST",
        "/api/v1/projects",
        Some(&json!({"id": project, "name": "Home", "icon": "🏠", "color": "#5947ba"})),
        &alice,
        200,
        false,
        None,
    );
    let up_proj = client.call(
        "PATCH",
        &format!("/api/v1/projects/{project}"),
        Some(&json!({"color": "#ff7043", "showCompleted": true})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(up_proj["showCompleted"], true);
    let prefs = client.call(
        "PATCH",
        "/api/v1/preferences",
        Some(&json!({"defaultReminderTime": "08:30", "sortMode": "priority"})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(prefs["defaultReminderTime"], "08:30");

    let task = json!({"id": Uuid::new_v4(), "title": "Kitchen", "priority": 4, "project": project, "color": "#4caf50", "tags": ["home", "repair"], "sortOrder": "a"});
    let create = json!({"body": task, "mutation": Uuid::new_v4()});
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [create]})),
        &bob,
        403,
        false,
        None,
    );
    let first = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [create]})),
        &alice,
        200,
        false,
        None,
    );
    let baseline = first["tasks"][0].clone();
    assert_eq!(first["preferences"]["defaultReminderTime"], "08:30");

    let delta_empty = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [], "versions": first["versions"]})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(delta_empty["delta"], true);
    assert!(delta_empty["tasks"].as_array().unwrap().is_empty());

    client.call(
        "POST",
        "/api/v1/projects",
        Some(&json!({"project": project, "share": "bob", "color": "#33766a"})),
        &alice,
        200,
        false,
        None,
    );
    client.call(
        "PATCH",
        &format!("/api/v1/projects/{project}/member"),
        Some(&json!({"notifyEdit": false, "color": "#2e7d32"})),
        &bob,
        200,
        false,
        None,
    );
    let shared = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": []})),
        &bob,
        200,
        false,
        None,
    );
    assert_eq!(shared["tasks"][0], baseline);
    assert!(
        shared["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "invite" && e["project"] == project && e["task"].is_null())
    );

    // Watch long-poll + concurrent field merge + conflict
    let watch_client = Client::new(public.clone(), panel.clone());
    let bob_clone = bob.clone();
    let cursor = shared["cursor"].clone();
    let watch_handle = thread::spawn(move || {
        watch_client.call(
            "POST",
            "/api/v1/watch",
            Some(&json!({"cursor": cursor})),
            &bob_clone,
            200,
            false,
            None,
        )
    });
    thread::sleep(Duration::from_millis(150));
    let mut edit_title = baseline.clone();
    edit_title["title"] = json!("Hall");
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [{"base": baseline, "body": edit_title, "mutation": Uuid::new_v4()}]})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(watch_handle.join().unwrap()["changed"], true);

    let mut edit_prio = baseline.clone();
    edit_prio["priority"] = json!(1);
    let merged = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [{"base": baseline, "body": edit_prio, "mutation": Uuid::new_v4()}]})),
        &bob,
        200,
        false,
        None,
    );
    assert_eq!(merged["tasks"][0]["title"], "Hall");
    assert_eq!(merged["tasks"][0]["priority"], 1);
    let mut conflict_edit = baseline.clone();
    conflict_edit["title"] = json!("Stairs");
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [{"base": baseline, "body": conflict_edit, "mutation": Uuid::new_v4()}]})),
        &bob,
        409,
        false,
        None,
    );

    // Grants, Webhooks (HMAC-SHA256 verified), REST API, Images + thumbnails, MCP tools
    let api_tok = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"project": project, "kind": "api", "write": true, "name": "n8n"})),
        &alice,
        200,
        false,
        None,
    )["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mcp_ro = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"project": project, "kind": "mcp", "write": false, "name": "ro"})),
        &alice,
        200,
        false,
        None,
    )["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mcp_rw = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"project": project, "kind": "mcp", "write": true, "name": "rw"})),
        &alice,
        200,
        false,
        None,
    )["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (wh_port, wh_captured) = spawn_webhook_receiver();
    let wh = client.call(
        "POST",
        "/api/v1/webhooks",
        Some(&json!({"name": "n8n", "url": format!("http://127.0.0.1:{wh_port}/hook"), "projectIds": [project], "events": ["task.created"]})),
        &alice,
        200,
        false,
        None,
    );
    let idem = Uuid::new_v4().to_string();
    for _ in 0..2 {
        let created = client.call(
            "POST",
            "/api/v1/tasks",
            Some(&json!({"title":"Lamp","tags":["lighting"],"subtasks":[{"title":"Choose"},{"title":"Install"}]})),
            &api_tok,
            200,
            false,
            Some(&idem),
        );
        assert_eq!(created["id"], idem);
    }
    client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title":"Different"})),
        &api_tok,
        409,
        false,
        Some(&idem),
    );
    client.call(
        "PATCH",
        &format!("/api/v1/tasks/{idem}"),
        Some(&json!({"subtasks":[{"title":"Extra"}]})),
        &api_tok,
        200,
        false,
        None,
    );
    let lamp = client.call("GET", "/api/v1/tasks", None, &api_tok, 200, false, None);
    let children: Vec<_> = lamp["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["parent"] == idem)
        .collect();
    assert_eq!(children.len(), 3);
    assert!(children.iter().any(|t| t["title"] == "Extra"));
    client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"page":0,"changes":[{"mutation":Uuid::new_v4(),
        "privateOnly":true,"body":{"id":Uuid::new_v4(),"title":"Private","project":project}}]})),
        &alice,
        403,
        false,
        None,
    );
    let q_res = client.call(
        "GET",
        "/api/v1/tasks?q=lamp&tag=lighting",
        None,
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(q_res["tasks"].as_array().unwrap().len(), 1);
    let tags_res = client.call("GET", "/api/v1/tags", None, &api_tok, 200, false, None);
    assert!(
        tags_res["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "lighting")
    );

    for _ in 0..30 {
        if !wh_captured.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let received = wh_captured.lock().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].0, "task.created");
    let expected_sig = format!(
        "sha256={}",
        hmac_sha256_hex(wh["secret"].as_str().unwrap().as_bytes(), &received[0].2)
    );
    assert_eq!(received[0].1, expected_sig);
    client.call(
        "DELETE",
        &format!("/api/v1/webhooks/{}", wh["id"].as_str().unwrap()),
        None,
        &alice,
        200,
        false,
        None,
    );

    // Image upload + thumbnail
    let mut png = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(4, 4)
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    let mut png_bytes = png.into_inner();
    assert_eq!(
        client
            .media(
                "POST",
                &format!("uploads/{project}"),
                &api_tok,
                Some(&png_bytes[..8])
            )
            .0,
        400
    );
    png_bytes.extend_from_slice(b"private-exif");
    let (up_code, up_body) = client.media(
        "POST",
        &format!("uploads/{project}"),
        &api_tok,
        Some(&png_bytes),
    );
    assert_eq!(up_code, 200);
    let img_id = serde_json::from_slice::<V>(&up_body).unwrap()["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (dl_code, dl_bytes) = client.media("GET", &format!("images/{img_id}"), &bob, None);
    assert_eq!(dl_code, 200);
    assert!(!dl_bytes.windows(12).any(|w| w == b"private-exif"));
    let (th_code, th_bytes) = client.media("GET", &format!("images/{img_id}?thumb=1"), &bob, None);
    assert_eq!(th_code, 200);
    assert!(th_bytes.starts_with(b"\x89PNG"));

    // MCP tools & permissions + recurrence advancement
    let ro_list = client.call(
        "POST",
        "/mcp",
        Some(&json!({"id": 1, "method": "tools/list"})),
        &mcp_ro,
        200,
        false,
        None,
    );
    assert_eq!(ro_list["result"]["tools"].as_array().unwrap().len(), 5);
    client.call("POST", "/mcp", Some(&json!({"id": 2, "method": "tools/call", "params": {"name": "create_task", "arguments": {"title": "x"}}})), &mcp_ro, 403, false, None);
    let rw_list = client.call(
        "POST",
        "/mcp",
        Some(&json!({"id": 1, "method": "tools/list"})),
        &mcp_rw,
        200,
        false,
        None,
    );
    assert_eq!(rw_list["result"]["tools"].as_array().unwrap().len(), 16);

    let issued = client.call(
        "POST",
        "/mcp",
        Some(&json!({
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "create_task",
                "arguments": {
                    "title": "Monthly",
                    "day": "2027-01-31",
                    "recurrence": {"mode": "scheduled", "freq": "monthly", "interval": 1, "monthlyMode": "last_day"},
                    "subtasks": [{"id": Uuid::new_v4(), "title": "Review", "done": true}]
                }
            }
        })),
        &mcp_rw,
        200,
        false,
        None,
    );
    let monthly: V =
        serde_json::from_str(issued["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    // Verify legacy inline subtask materialized into a real child task row with parent link.
    let after_mat = client.call("GET", "/api/v1/tasks", None, &api_tok, 200, false, None);
    let mat_child = after_mat["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["parent"] == monthly["id"] && t["title"] == "Review")
        .expect("legacy inline subtask should be materialized as real child task");
    assert_eq!(mat_child["done"], true);

    // Full-fledged child task via MCP create_subtask (with description, due date, priority, tags, reminders)
    let full_sub_res = client.call(
        "POST",
        "/mcp",
        Some(&json!({
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "create_subtask",
                "arguments": {
                    "taskId": monthly["id"],
                    "title": "Deep audit",
                    "description": "Full **Markdown** body",
                    "day": "2027-01-25",
                    "time": "16:45",
                    "priority": 1,
                    "tags": ["audit", "finance"],
                    "reminders": [15, 60]
                }
            }
        })),
        &mcp_rw,
        200,
        false,
        None,
    );
    let full_sub: V = serde_json::from_str(
        full_sub_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(full_sub["parent"], monthly["id"]);
    assert_eq!(full_sub["description"], "Full **Markdown** body");
    assert_eq!(full_sub["priority"], 1);
    assert_eq!(full_sub["time"], "16:45");
    assert_eq!(full_sub["reminders"], json!([15, 60]));

    // Reject parent cycle
    client.call(
        "PATCH",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        Some(&json!({"parent": full_sub["id"]})),
        &api_tok,
        400,
        false,
        None,
    );

    // Completing recurring parent advances series and clones real child tasks with done=false
    let closed = client.call(
        "POST",
        &format!("/api/v1/tasks/{}/complete", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        200,
        false,
        None,
    );
    assert!(closed["successor"].is_string());
    let after_complete = client.call("GET", "/api/v1/tasks", None, &api_tok, 200, false, None);
    let succ_children: Vec<&V> = after_complete["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["parent"] == closed["successor"])
        .collect();
    assert_eq!(succ_children.len(), 2);
    assert!(succ_children.iter().all(|c| c["done"] == false));

    // Undo recurring completion removes untouched successor and cloned children, then re-complete
    let undone = client.call(
        "POST",
        &format!("/api/v1/tasks/{}/undo", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(undone["done"], false);
    assert!(undone.get("successor").is_none() || undone["successor"].is_null());
    let after_undo = client.call("GET", "/api/v1/tasks", None, &api_tok, 200, false, None);
    assert!(
        after_undo["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["id"] != closed["successor"] && t["parent"] != closed["successor"])
    );
    let closed_again = client.call(
        "POST",
        &format!("/api/v1/tasks/{}/complete", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        200,
        false,
        None,
    );
    assert!(closed_again["successor"].is_string());
    // A new untouched child is still user work, never part of the generated set.
    let manual_child = client.call("POST", "/api/v1/tasks", Some(&json!({
        "title":"New after repeat", "parent":closed_again["successor"], "project":monthly["project"]
    })), &api_tok, 200, false, None);
    client.call(
        "POST",
        &format!("/api/v1/tasks/{}/undo", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        409,
        false,
        None,
    );
    client.call(
        "GET",
        &format!("/api/v1/tasks/{}", manual_child["id"].as_str().unwrap()),
        None,
        &api_tok,
        200,
        false,
        None,
    );
    // Editing the successor blocks undo with 409 conflict
    client.call(
        "PATCH",
        &format!(
            "/api/v1/tasks/{}",
            closed_again["successor"].as_str().unwrap()
        ),
        Some(&json!({"title": "Modified successor"})),
        &api_tok,
        200,
        false,
        None,
    );
    client.call(
        "POST",
        &format!("/api/v1/tasks/{}/undo", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        409,
        false,
        None,
    );

    let only_delete = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"project":project,"kind":"api","permissions":["tasks:delete"]})),
        &alice,
        200,
        false,
        None,
    );
    let next_id = closed_again["successor"].as_str().unwrap();
    let next_url = format!("/api/v1/tasks/{next_id}");
    client.call(
        "DELETE",
        &next_url,
        None,
        only_delete["token"].as_str().unwrap(),
        200,
        false,
        None,
    );
    let undo = format!("/api/v1/tasks/{}/undo", monthly["id"].as_str().unwrap());
    client.call("POST", &undo, Some(&json!({})), &api_tok, 409, false, None);
    client.call(
        "DELETE",
        &format!("/api/v1/trash/{next_id}"),
        None,
        &alice,
        200,
        false,
        None,
    );
    client.call("POST", &undo, Some(&json!({})), &api_tok, 409, false, None);
    // Zone field round-trip + API token preferences access
    let zoned = client.call(
        "PATCH",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        Some(&json!({"zone": "Europe/Moscow"})),
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(zoned["zone"], "Europe/Moscow");
    let api_prefs = client.call(
        "GET",
        "/api/v1/preferences",
        None,
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(api_prefs["defaultReminderTime"], "08:30");

    // Cascading soft-delete & restore on subtree
    client.call(
        "DELETE",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        None,
        &api_tok,
        200,
        false,
        None,
    );
    let sub_trashed = client.call(
        "GET",
        &format!("/api/v1/tasks/{}", full_sub["id"].as_str().unwrap()),
        None,
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(sub_trashed["deleted"], true);
    client.call(
        "POST",
        &format!("/api/v1/tasks/{}/restore", monthly["id"].as_str().unwrap()),
        Some(&json!({})),
        &api_tok,
        200,
        false,
        None,
    );
    let sub_restored = client.call(
        "GET",
        &format!("/api/v1/tasks/{}", full_sub["id"].as_str().unwrap()),
        None,
        &api_tok,
        200,
        false,
        None,
    );
    assert_eq!(sub_restored["deleted"], false);

    // Cascading project move across authorized projects
    let proj2 = client.call(
        "POST",
        "/api/v1/projects",
        Some(&json!({"name": "Archive"})),
        &alice,
        200,
        false,
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let imported = Uuid::new_v4();
    let offline = client.call(
        "POST",
        "/api/v1/sync",
        Some(
            &json!({"changes":[{"mutation":Uuid::new_v4(),"privateOnly":true,
            "body":{"id":imported,"project":proj2,"title":"Offline completion","day":"2025-01-01",
                "zone":"Europe/Moscow","recurrence":{"freq":"daily","mode":"after_completion"},
                "done":true,"completedAt":"2025-01-02T22:30:00Z"}}]}),
        ),
        &alice,
        200,
        false,
        None,
    );
    let all = offline["tasks"].as_array().unwrap();
    let done = all
        .iter()
        .find(|t| t["id"] == imported.to_string())
        .unwrap();
    let next = all.iter().find(|t| t["id"] == done["successor"]).unwrap();
    assert_eq!(next["day"], "2025-01-04");
    assert_eq!(next["recurrence"]["completedCount"], 1);
    assert_eq!(next["recurrence"]["consumedCount"], 1);
    let move_tok = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"allProjects": true, "kind": "api", "write": true, "name": "mover"})),
        &alice,
        200,
        false,
        None,
    )["token"]
        .as_str()
        .unwrap()
        .to_owned();
    client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title":"Other copy","project":project,"images":[{"uploadId":img_id}]})),
        &move_tok,
        200,
        false,
        None,
    );
    client.call(
        "PATCH",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        Some(&json!({"images": [{"uploadId": img_id}]})),
        &move_tok,
        200,
        false,
        None,
    );
    client.call(
        "PATCH",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        Some(&json!({"project": proj2})),
        &move_tok,
        200,
        false,
        None,
    );
    let sub_moved = client.call(
        "GET",
        &format!("/api/v1/tasks/{}", full_sub["id"].as_str().unwrap()),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    assert_eq!(sub_moved["project"], proj2);
    let moved = client.call(
        "GET",
        &format!("/api/v1/tasks/{}", monthly["id"].as_str().unwrap()),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    let relocated = moved["images"][0]["uploadId"].as_str().unwrap();
    assert_ne!(relocated, img_id);
    assert_eq!(
        client
            .media("GET", &format!("images/{relocated}"), &alice, None)
            .0,
        200
    );
    assert_eq!(
        client
            .media("GET", &format!("images/{img_id}"), &bob, None)
            .0,
        200
    );
    assert_eq!(
        client
            .media("GET", &format!("images/{img_id}"), &alice, None)
            .0,
        200
    );

    check_move_and_complete(&client, &alice, &project, &proj2, &img_id);
    check_separate_project_restore(&client, &alice, &bob, &project);

    // Archived projects filter & permanent trash purge endpoints
    let arch_proj = client.call(
        "POST",
        "/api/v1/projects",
        Some(&json!({"name": "OldStuff"})),
        &alice,
        200,
        false,
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    client.call(
        "PATCH",
        &format!("/api/v1/projects/{arch_proj}"),
        Some(&json!({"archived": true})),
        &alice,
        200,
        false,
        None,
    );
    let only_arch = client.call(
        "GET",
        "/api/v1/projects?archived=true",
        None,
        &alice,
        200,
        false,
        None,
    );
    assert!(
        only_arch["projects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["archived"] == true)
    );
    assert!(
        only_arch["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == arch_proj)
    );
    // A project restore must not bring back tasks trashed independently.
    let prior = client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title":"Previously trashed","project":arch_proj})),
        &move_tok,
        200,
        false,
        None,
    );
    let prior_path = format!("/api/v1/tasks/{}", prior["id"].as_str().unwrap());
    client.call("DELETE", &prior_path, None, &move_tok, 200, false, None);
    // Delete & restore project (plus its tasks) via server API
    let del_task_id = client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title": "InsideDeletedProj", "project": arch_proj})),
        &move_tok,
        200,
        false,
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    client.call(
        "DELETE",
        &format!("/api/v1/projects/{arch_proj}"),
        None,
        &alice,
        200,
        false,
        None,
    );
    let owned_trash = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes":[],"includeTrash":true})),
        &alice,
        200,
        false,
        None,
    );
    assert!(
        owned_trash["trashedProjects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == arch_proj && p["deleted"] == true)
    );
    let after_del_projs = client.call("GET", "/api/v1/projects", None, &alice, 200, false, None);
    assert!(
        after_del_projs["projects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != arch_proj)
    );
    client.call(
        "POST",
        &format!("/api/v1/projects/{arch_proj}/restore"),
        Some(&json!({})),
        &alice,
        200,
        false,
        None,
    );
    let after_res_projs = client.call("GET", "/api/v1/projects", None, &alice, 200, false, None);
    assert!(
        after_res_projs["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == arch_proj)
    );
    let restored_inner = client.call(
        "GET",
        &format!("/api/v1/tasks/{del_task_id}"),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    assert_eq!(restored_inner["deleted"], false);
    assert_eq!(
        client.call("GET", &prior_path, None, &move_tok, 200, false, None)["deleted"],
        true
    );
    let imported_id = Uuid::new_v4();
    let imported = json!({"id":imported_id,"title":"Completed import","icsUid":"import-a","project":arch_proj,"done":true,"completedAt":"2020-05-01T10:00:00Z","day":"2020-05-01","daily":true,"repeat":"daily"});
    let historical = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"only":imported_id,"changes":[{"mutation":Uuid::new_v4(),"body":imported}]})),
        &alice,
        200,
        false,
        None,
    );
    let item = &historical["tasks"][0];
    assert!(item["successor"].is_null());
    assert!(
        item["completedAt"]
            .as_str()
            .unwrap()
            .starts_with("2020-05-01T10:00:00")
    );
    let ack = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes":[],"ackOnly":true})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(ack["tasks"], json!([]));

    // More than 100 children must be copied.
    let series = Uuid::new_v4();
    let mut group = vec![
        json!({"mutation":Uuid::new_v4(),"body":{"id":series,"title":"Large series","project":project,"daily":true,"repeat":"daily","day":"2040-01-02","done":false}}),
    ];
    for n in 0..101 {
        group.push(json!({"mutation":Uuid::new_v4(),"body":{"id":Uuid::new_v4(),"title":format!("Part {n}"),"project":project,"parent":series}}));
    }
    let before = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes":group,"only":series})),
        &alice,
        200,
        false,
        None,
    );
    let base = &before["tasks"][0];
    let mut edit = base.clone();
    edit["done"] = json!(true);
    let repeated = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes":[{"mutation":Uuid::new_v4(),"base":base,"body":edit}]})),
        &alice,
        200,
        false,
        None,
    );
    let all = repeated["tasks"].as_array().unwrap();
    let next = &all.iter().find(|t| t["id"] == series.to_string()).unwrap()["successor"];
    assert!(next.is_string());
    assert_eq!(all.iter().filter(|t| t["parent"] == *next).count(), 101);
    let mut after = 0;
    let mut seen = 0;
    loop {
        let batch = client.call(
            "POST",
            "/api/v1/sync",
            Some(&json!({"changes":[],"afterEvent":after,"ackOnly":true})),
            &bob,
            200,
            false,
            None,
        );
        for event in batch["events"].as_array().unwrap() {
            let seq = event["id"].as_i64().unwrap();
            assert!(seq > after);
            after = seq;
            seen += 1;
        }
        if batch["moreEvents"] != true {
            break;
        }
    }
    assert!(seen >= 103);
    // Load & webhook failure recovery check: sync 1200 tasks in batches + verify delta + dead webhook
    let dead_port = free_addr();
    let dead_wh = client.call(
        "POST",
        "/api/v1/webhooks",
        Some(&json!({
            "name": "dead",
            "url": format!("http://{dead_port}/hook"),
            "projectIds": [proj2],
            "events": ["task.created"]
        })),
        &alice,
        200,
        false,
        None,
    );
    let mut last_versions = V::Null;
    let mut sample_task = V::Null;
    for batch_i in 0..12 {
        let mut changes = Vec::with_capacity(100);
        for j in 0..100 {
            let body = json!({
                "id": Uuid::new_v4(),
                "project": proj2,
                "title": format!("Load task {batch_i}-{j}"),
                "priority": (j % 4) + 1
            });
            changes.push(json!({"mutation": Uuid::new_v4(), "body": body}));
        }
        let resp = client.call(
            "POST",
            "/api/v1/sync",
            Some(&json!({"changes": changes})),
            &alice,
            200,
            false,
            None,
        );
        last_versions = resp["versions"].clone();
        if batch_i == 11 {
            sample_task = resp["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["project"] == proj2)
                .unwrap()
                .clone();
        }
    }
    let mut previous_page = Vec::new();
    for page in [0, 80] {
        let reply = client.call(
            "POST",
            "/api/v1/sync",
            Some(&json!({"changes":[],"page":page})),
            &alice,
            200,
            false,
            None,
        );
        assert_eq!(reply["moreTasks"], true);
        assert_eq!(reply["versions"], last_versions);
        let batch = reply["tasks"].as_array().unwrap();
        assert_eq!(batch.len(), 80);
        assert!(batch.iter().all(|t| !previous_page.contains(&t["id"])));
        previous_page.extend(batch.iter().map(|t| t["id"].clone()));
    }
    for count in [80, 81, 160] {
        let ids: Vec<_> = previous_page.iter().take(count).cloned().collect();
        // Page 2 requests acknowledged rows without reapplying the original changes.
        let page = client.call(
            "POST",
            "/api/v1/sync",
            Some(&json!({"changes":[], "page":80,
            "versions":last_versions,"acknowledgedIds":ids})),
            &alice,
            200,
            false,
            None,
        );
        assert_eq!(page["supportsAcknowledgedIds"], true);
        assert_eq!(page["supportsPrivateOnly"], true);
        assert_eq!(page["tasks"].as_array().unwrap().len(), count - 80);
        assert_eq!(page["moreTasks"], false);
        assert_eq!(page["versions"], last_versions);
    }
    let limited = client.call(
        "GET",
        "/api/v1/tasks?limit=3&offset=2&q=Load",
        None,
        &move_tok,
        200,
        false,
        None,
    );
    assert_eq!(limited["tasks"].as_array().unwrap().len(), 3);
    let delta_noop = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [], "versions": last_versions})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(delta_noop["delta"], true);
    assert!(delta_noop["tasks"].as_array().unwrap().is_empty());
    let mut edited_one = sample_task.clone();
    edited_one["title"] = json!("Load task edited");
    let delta_one = client.call(
        "POST",
        "/api/v1/sync",
        Some(&json!({"changes": [{"mutation": Uuid::new_v4(), "base": sample_task, "body": edited_one}], "versions": last_versions})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(delta_one["delta"], true);
    assert_eq!(delta_one["tasks"].as_array().unwrap().len(), 1);
    let mut wh_failed = false;
    for _ in 0..30 {
        let list_wh = client.call("GET", "/api/v1/webhooks", None, &alice, 200, false, None);
        if list_wh["webhooks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] == dead_wh["id"] && w["lastError"].is_string())
        {
            wh_failed = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert!(
        wh_failed,
        "webhook worker should record failure without crashing"
    );
    client.call(
        "DELETE",
        &format!("/api/v1/webhooks/{}", dead_wh["id"].as_str().unwrap()),
        None,
        &alice,
        200,
        false,
        None,
    );

    let trash_single = client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title": "PurgeOne", "project": proj2})),
        &move_tok,
        200,
        false,
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let trash_bulk = client.call(
        "POST",
        "/api/v1/tasks",
        Some(&json!({"title": "PurgeBulk", "project": proj2})),
        &move_tok,
        200,
        false,
        None,
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    client.call(
        "DELETE",
        &format!("/api/v1/tasks/{trash_single}"),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    client.call(
        "DELETE",
        &format!("/api/v1/tasks/{trash_bulk}"),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    let purged_one = client.call(
        "DELETE",
        &format!("/api/v1/trash/{trash_single}"),
        None,
        &move_tok,
        200,
        false,
        None,
    );
    assert_eq!(purged_one["purged"], 1);
    assert_eq!(purged_one["removedIds"], json!([trash_single]));
    let purged_rest = client.call(
        "POST",
        "/api/v1/trash/purge",
        None,
        &move_tok,
        200,
        false,
        None,
    );
    assert!(purged_rest["purged"].as_u64().unwrap() >= 1);
    assert!(
        purged_rest["removedIds"]
            .as_array()
            .unwrap()
            .contains(&json!(trash_bulk))
    );
    let api_prefs_patched = client.call(
        "PATCH",
        "/api/v1/preferences",
        Some(&json!({"sortMode": "date"})),
        &move_tok,
        200,
        false,
        None,
    );
    assert_eq!(api_prefs_patched["sortMode"], "date");

    // Non-expiring API & MCP integration tokens
    client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"allProjects": true, "kind": "api", "name": "bad", "neverExpires": "yes"})),
        &alice,
        400,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"allProjects": true, "kind": "api", "name": "bad0", "expiresInDays": 0})),
        &alice,
        400,
        false,
        None,
    );
    let perm_res = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"allProjects": true, "kind": "api", "write": true, "name": "n8n-perm", "neverExpires": true})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(perm_res["neverExpires"], true);
    assert!(perm_res["expiresInDays"].is_null());
    let perm_tok = perm_res["token"].as_str().unwrap().to_owned();
    let perm_id = perm_res["id"].as_str().unwrap().to_owned();
    let perm_mcp = client.call(
        "POST",
        "/api/v1/grants",
        Some(&json!({"project": project, "kind": "mcp", "write": false, "name": "mcp-perm", "expiresInDays": null})),
        &alice,
        200,
        false,
        None,
    );
    assert_eq!(perm_mcp["neverExpires"], true);
    let perm_mcp_tok = perm_mcp["token"].as_str().unwrap().to_owned();
    let perm_mcp_id = perm_mcp["id"].as_str().unwrap().to_owned();
    client.call("GET", "/api/v1/tasks", None, &perm_tok, 200, false, None);
    client.call(
        "POST",
        "/mcp",
        Some(&json!({"id": 1, "method": "tools/list"})),
        &perm_mcp_tok,
        200,
        false,
        None,
    );
    let listed_grants = client.call("GET", "/api/v1/grants", None, &alice, 200, false, None);
    let listed_perm = listed_grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == perm_id)
        .unwrap();
    assert!(listed_perm["expires"].is_null());

    // Admin settings, trash purge, revocation, rate limits, reset-admin
    let report = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "list"})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(report["status"]["serverId"], server_id);
    assert!(
        report["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == perm_id && d["expires"].is_null())
    );
    assert_eq!(report["settings"]["trashRetentionDays"], 30);
    client.call(
        "DELETE",
        &format!("/api/v1/grants/{perm_id}"),
        None,
        &alice,
        200,
        false,
        None,
    );
    client.call("GET", "/api/v1/tasks", None, &perm_tok, 401, false, None);
    client.call(
        "DELETE",
        &format!("/api/v1/grants/{perm_mcp_id}"),
        None,
        &alice,
        200,
        false,
        None,
    );
    client.call(
        "POST",
        "/mcp",
        Some(&json!({"id": 1, "method": "tools/list"})),
        &perm_mcp_tok,
        401,
        false,
        None,
    );
    let updated = client.call(
        "POST",
        "/manage",
        Some(&json!({
            "action": "update_settings",
            "trashRetentionDays": 45,
            "defaultQuotaMb": 1024,
            "webhookAllowedOrigins": ["http://192.168.1.50:5678/"]
        })),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(updated["settings"]["trashRetentionDays"], 45);
    assert_eq!(
        updated["settings"]["webhookAllowedOrigins"],
        json!(["http://192.168.1.50:5678"])
    );
    assert_eq!(updated["pagination"]["usersLimit"], 50);
    assert!(updated["pagination"]["totalLog"].as_i64().unwrap() > 0);
    let paged = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "list", "usersOffset": 0, "usersLimit": 1, "logOffset": 0, "logLimit": 2})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(paged["users"].as_array().unwrap().len(), 1);
    assert_eq!(paged["log"].as_array().unwrap().len(), 2);
    // Reset user 2FA issues a single-use recovery code that logs in once and revokes old sessions
    let bob_id = bob_sess["id"].as_str().unwrap();
    let reset_2fa = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "reset_user_2fa", "id": bob_id})),
        &admin_tok,
        200,
        true,
        None,
    );
    let reset_rc = reset_2fa["recoveryCode"].as_str().unwrap();
    client.call("GET", "/api/v1/projects", None, &bob, 401, false, None);
    client.call(
        "POST",
        "/api/v1/login",
        Some(&json!({"login": "bob", "password": bob_pw, "recoveryCode": reset_rc, "device": "ResetPhone"})),
        "",
        200,
        false,
        None,
    );
    client.call(
        "POST",
        "/api/v1/login",
        Some(&json!({"login": "bob", "password": bob_pw, "recoveryCode": reset_rc})),
        "",
        401,
        false,
        None,
    );
    client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "purge_trash"})),
        &admin_tok,
        200,
        true,
        None,
    );

    // Custom invite TTL, list unused invitations, revoke invite
    let inv48 = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "invite", "expiresHours": 48})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(inv48["expiresHours"], 48);
    let list_with_inv = client.call(
        "POST",
        "/manage",
        Some(&json!({
            "action": "list",
            "usersQuery": "eve",
            "devicesKind": "api",
            "devicesLimit": 1,
            "logQuery": "invite"
        })),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(list_with_inv["users"].as_array().unwrap().len(), 1);
    assert_eq!(list_with_inv["users"][0]["login"], "eve");
    assert!(
        list_with_inv["pagination"]["totalDevices"]
            .as_i64()
            .unwrap()
            >= 1
    );
    assert!(list_with_inv["devices"].as_array().unwrap().len() <= 1);
    assert!(
        list_with_inv["log"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["action"].as_str().unwrap_or("").contains("invite"))
    );
    let inv_dig = list_with_inv["invitations"][0]["digest"].as_str().unwrap();
    client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "revoke_invite", "digest": inv_dig})),
        &admin_tok,
        200,
        true,
        None,
    );

    // Security log retention, push probe, queue clearing, user deletion, admin creds rotation
    let log_ret = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "update_settings", "securityLogRetentionDays": 30})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(log_ret["settings"]["securityLogRetentionDays"], 30);
    let push_test = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "test_push"})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert!(push_test["pushTest"]["ntfy"].is_string());
    let clr_wh = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "clear_webhook_queue"})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert!(clr_wh["cleared"].is_u64());
    let clr_push = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "clear_push_queue"})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert!(clr_push["cleared"].is_u64());
    let eve_id = eve_sess["id"].as_str().unwrap();
    let after_del_eve = client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "delete_user", "id": eve_id, "usersQuery": "eve"})),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(after_del_eve["users"].as_array().unwrap().len(), 0);
    let rotated = client.call(
        "POST",
        "/manage",
        Some(&json!({
            "action": "change_admin_password",
            "currentPassword": admin_pw,
            "currentCode": otp(&admin_secret, 0),
            "newPassword": rand_hex(18)
        })),
        &admin_tok,
        200,
        true,
        None,
    );
    assert_eq!(rotated["credentialsUpdated"], true);

    for i in 0..9 {
        client.call(
            "POST",
            "/api/v1/login",
            Some(&json!({"login": "locked", "password": "invalidpassword", "code": "000000", "invite": "invalid"})),
            "",
            if i < 8 { 401 } else { 429 },
            false,
            None,
        );
    }

    let reset_status = Command::new(binary)
        .arg("reset-admin")
        .env("DATABASE_URL", &db_url)
        .env("HINA_KEY", &hina_key)
        .env("HINA_DATA_DIR", &data_dir)
        .env("HINA_ADMIN", admin_login)
        .env("HINA_ADMIN_PASSWORD", rand_hex(18))
        .env("HINA_ADMIN_TOTP", seed())
        .status()
        .unwrap();
    assert!(reset_status.success());
    client.call(
        "POST",
        "/manage",
        Some(&json!({"action": "list"})),
        &admin_tok,
        401,
        true,
        None,
    );

    // Admin panel accepts LAN/domain Host headers while keeping CSRF, proxy-spoof, and lockout guards.
    let panel_url = format!("http://{}/", client.panel);
    let lan_resp = client
        .agent
        .get(&panel_url)
        .header("Host", "192.168.1.50:17841")
        .call()
        .unwrap();
    assert_eq!(lan_resp.status().as_u16(), 200);
    assert_eq!(
        lan_resp
            .headers()
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert!(
        lan_resp
            .headers()
            .get("strict-transport-security")
            .is_none()
    );

    let dom_resp = client
        .agent
        .get(&panel_url)
        .header("Host", "admin.example.com")
        .call()
        .unwrap();
    assert_eq!(dom_resp.status().as_u16(), 200);

    let panel_login = format!("http://{}/login", client.panel);
    assert_eq!(
        client
            .agent
            .get(&panel_url)
            .header("Host", "user@127.0.0.1")
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        client
            .agent
            .post(&panel_login)
            .header("Host", "admin.example.com")
            .header("Origin", "https://evil.example")
            .send_json(
                json!({"login": admin_login, "password": "wrongpassword123", "code": "000000"})
            )
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        client
            .agent
            .post(&panel_login)
            .header("Host", "admin.example.com")
            .header("Sec-Fetch-Site", "cross-site")
            .send_json(
                json!({"login": admin_login, "password": "wrongpassword123", "code": "000000"})
            )
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        client
            .agent
            .post(&panel_login)
            .header("X-Hina-Proxy", "spoofed")
            .send_json(
                json!({"login": admin_login, "password": "wrongpassword123", "code": "000000"})
            )
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    // The earlier TOTP replay check was failed admin login #1 from 127.0.0.1.
    for i in 0..5 {
        let code = client
            .agent
            .post(&panel_login)
            .header("Host", "192.168.1.50:17841")
            .header("Origin", "http://192.168.1.50:17841")
            .send_json(
                json!({"login": admin_login, "password": "wrongpassword123", "code": "000000"}),
            )
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(
            code,
            if i < 4 { 401 } else { 429 },
            "admin lockout step {i}"
        );
    }

    let _ = std::fs::remove_dir_all(&data_dir);
    println!("OK native Rust server contract suite passed");
}
