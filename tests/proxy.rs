//! Proxy header enforcement, configure-proxy subcommand, non-privileged DB role,
//! and optional live Nginx HTTPS integration test.
//! Run with: HINA_DISPOSABLE=yes PGHOST=... cargo test --test proxy -- --ignored --nocapture

use serde_json::{Value as V, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    process::{Child, Command},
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

fn otp(secret: &str) -> String {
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
        .as_secs();
    totp.generate(now).to_string()
}

#[test]
#[ignore = "requires disposable PostgreSQL via HINA_DISPOSABLE=yes and PGHOST"]
fn proxy_and_nginx_contracts() {
    assert_eq!(env::var("HINA_DISPOSABLE").as_deref(), Ok("yes"));
    let pghost = env::var("PGHOST").expect("PGHOST required");
    let user = env::var("USER").expect("USER required");
    let binary = env!("CARGO_BIN_EXE_hina-server");
    let host = "localhost.test";

    let root = env::temp_dir().join(format!("hina-proxy-{}", Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    let internal = root.join("internal");
    fs::create_dir(&internal).unwrap();
    let env_path = root.join(".env");
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&env_path)
            .unwrap();
        writeln!(f, "DB_PASSWORD={}", rand_hex(32)).unwrap();
    }

    // Exercise `hina-server configure-proxy` twice to verify clean rotation without duplicates.
    for name in ["previous.test", host] {
        let st = Command::new(binary)
            .args(["configure-proxy", name])
            .arg(&root)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let snippet = root.join("npm-private.conf");
    assert_eq!(fs::metadata(&snippet).unwrap().mode() & 0o077, 0);
    let env_text = fs::read_to_string(&env_path).unwrap();
    assert_eq!(env_text.matches("HINA_PROXY_KEY=").count(), 1);
    let proxy_key = env_text
        .lines()
        .find_map(|l| l.strip_prefix("HINA_PROXY_KEY="))
        .unwrap()
        .to_owned();

    // Exercise the same init-db command as the Compose hook.
    assert!(
        Command::new("psql")
            .args(["-X", "-d", "postgres", "-c", "CREATE DATABASE proxy_test"])
            .env("PGHOST", &pghost)
            .status()
            .unwrap()
            .success()
    );
    let app_url = format!("postgresql://hina_app@localhost/proxy_test?host={pghost}");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let mut setup = Command::new(binary);
    setup
        .arg("init-db")
        .env("DATABASE_URL", &app_url)
        .env("HINA_INTERNAL_DIR", &internal)
        .env("HINA_DATA_DIR", &data_dir)
        .env("HINA_DB_USER", &user)
        .env("HINA_DB_PASSWORD", rand_hex(32));
    assert!(setup.status().unwrap().success());
    let file = internal.join("app-password");
    let original = fs::read_to_string(&file).unwrap();
    assert_eq!(original.trim().len(), 64);
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o007, 0);
    // Simulate interruption between COMMIT and publishing the password.
    fs::rename(&file, internal.join(".app-password.pending")).unwrap();
    assert!(setup.status().unwrap().success());
    setup
        .env_remove("HINA_DB_PASSWORD")
        .env_remove("HINA_DB_USER");
    assert!(setup.status().unwrap().success());
    assert!(original == fs::read_to_string(&file).unwrap());
    // Lost credentials must not cause an existing role to be reset.
    fs::rename(&file, internal.join("backup")).unwrap();
    setup
        .env("HINA_DB_USER", &user)
        .env("HINA_DB_PASSWORD", rand_hex(32));
    let refused = setup.output().unwrap();
    assert!(
        !refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("HINA-DB04")
    );
    assert!(!file.exists());
    fs::rename(internal.join("backup"), &file).unwrap();

    let public = free_addr();
    let panel = free_addr();
    let hina_key = rand_hex(32);
    // Privileged DB role MUST be refused in proxy mode.
    let priv_url = format!("postgresql://{user}@localhost/proxy_test?host={pghost}");
    let refused = Command::new(binary)
        .env("DATABASE_URL", &priv_url)
        .env("HINA_KEY", &hina_key)
        .env("HINA_DATA_DIR", &data_dir)
        .env("HINA_PUBLIC", &public)
        .env("HINA_PANEL", &panel)
        .env("HINA_PUBLIC_HOST", host)
        .env("HINA_PROXY_KEY", &proxy_key)
        .status()
        .unwrap();
    assert!(!refused.success());

    let admin_pw = rand_hex(18);
    let admin_sec = seed();
    assert!(
        Command::new(binary)
            .arg("bootstrap")
            .env("DATABASE_URL", &app_url)
            .env("HINA_INTERNAL_DIR", &internal)
            .env("HINA_KEY", &hina_key)
            .env("HINA_DATA_DIR", &data_dir)
            .env("HINA_PUBLIC_HOST", host)
            .env("HINA_PROXY_KEY", &proxy_key)
            .env("HINA_ADMIN", "operator")
            .env("HINA_ADMIN_PASSWORD", &admin_pw)
            .env("HINA_ADMIN_TOTP", &admin_sec)
            .status()
            .unwrap()
            .success()
    );

    let _srv = ChildGuard(
        Command::new(binary)
            .env("DATABASE_URL", &app_url)
            .env("HINA_INTERNAL_DIR", &internal)
            .env("HINA_KEY", &hina_key)
            .env("HINA_DATA_DIR", &data_dir)
            .env("HINA_PUBLIC", &public)
            .env("HINA_PANEL", &panel)
            .env("HINA_PUBLIC_HOST", host)
            .env("HINA_PROXY_KEY", &proxy_key)
            .spawn()
            .unwrap(),
    );

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    for _ in 0..80 {
        if agent
            .get(format!("http://{public}/health"))
            .call()
            .is_ok_and(|r| r.status().as_u16() == 200)
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    // Missing or tampered proxy headers must return 403.
    let no_hdr = agent
        .post(format!("http://{public}/api/v1/sync"))
        .send_json(json!({"changes": []}))
        .unwrap();
    assert_eq!(no_hdr.status().as_u16(), 403);

    for (bad_k, bad_v) in [
        ("X-Hina-Proxy", "invalid"),
        ("Host", "other.test"),
        ("X-Forwarded-Proto", "http"),
        ("X-Real-IP", "invalid"),
        ("Origin", "https://other.test"),
    ] {
        let mut req = agent.post(format!("http://{public}/api/v1/sync"));
        for (k, default_v) in [
            ("Host", host),
            ("X-Real-IP", "127.0.0.1"),
            ("X-Forwarded-Proto", "https"),
            ("X-Hina-Proxy", proxy_key.as_str()),
        ] {
            req = req.header(k, if k == bad_k { bad_v } else { default_v });
        }
        if bad_k == "Origin" {
            req = req.header(bad_k, bad_v);
        }
        assert_eq!(
            req.send_json(json!({"changes": []}))
                .unwrap()
                .status()
                .as_u16(),
            403
        );
    }

    // Valid proxy headers without bearer return 401.
    let unauth = agent
        .post(format!("http://{public}/api/v1/sync"))
        .header("Host", host)
        .header("X-Real-IP", "127.0.0.1")
        .header("X-Forwarded-Proto", "https")
        .header("X-Hina-Proxy", &proxy_key)
        .send_json(json!({"changes": []}))
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // Bootstrap member through admin panel + login through proxy headers.
    let admin_tok: String = agent
        .post(format!("http://{panel}/login"))
        .send_json(json!({"login": "operator", "password": admin_pw, "code": otp(&admin_sec)}))
        .unwrap()
        .body_mut()
        .read_json::<V>()
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let invite: String = agent
        .post(format!("http://{panel}/manage"))
        .header("Authorization", format!("Bearer {admin_tok}"))
        .send_json(json!({"action": "invite"}))
        .unwrap()
        .body_mut()
        .read_json::<V>()
        .unwrap()["invite"]
        .as_str()
        .unwrap()
        .to_owned();
    let mem_sec = seed();
    let access: String = agent
        .post(format!("http://{public}/api/v1/login"))
        .header("Host", host)
        .header("X-Real-IP", "127.0.0.1")
        .header("X-Forwarded-Proto", "https")
        .header("X-Hina-Proxy", &proxy_key)
        .send_json(json!({"login": "member", "password": rand_hex(16), "secret": mem_sec, "invite": invite, "code": otp(&mem_sec)}))
        .unwrap()
        .body_mut()
        .read_json::<V>()
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut sync_resp = agent
        .post(format!("http://{public}/api/v1/sync"))
        .header("Host", host)
        .header("X-Real-IP", "127.0.0.1")
        .header("X-Forwarded-Proto", "https")
        .header("X-Hina-Proxy", &proxy_key)
        .header("Authorization", format!("Bearer {access}"))
        .send_json(json!({"changes": []}))
        .unwrap();
    assert_eq!(sync_resp.status().as_u16(), 200);
    assert!(
        sync_resp
            .headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("max-age="))
    );
    let snap: V = sync_resp.body_mut().read_json().unwrap();
    assert_eq!(snap["projects"].as_array().unwrap().len(), 2);

    // If nginx + openssl + curl exist (e.g. in CI), verify the generated npm-private.conf over real HTTPS.
    if Command::new("nginx").arg("-v").output().is_ok()
        && Command::new("openssl").arg("version").output().is_ok()
        && Command::new("curl").arg("--version").output().is_ok()
    {
        let cert = root.join("loopback.pem");
        let pem = root.join("key.pem");
        assert!(
            Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-keyout",
                ])
                .arg(&pem)
                .arg("-out")
                .arg(&cert)
                .status()
                .unwrap()
                .success()
        );
        let listen = free_addr();
        let pub_port = public.split(':').nth(1).unwrap();
        let nginx_conf = root.join("nginx.conf");
        fs::write(
            &nginx_conf,
            format!(
                "daemon off;\npid {0}/nginx.pid;\nerror_log {0}/error.log;\nevents {{}}\nhttp {{\n    access_log off;\n    client_body_temp_path {0}/client;\n    proxy_temp_path {0}/proxy;\n    fastcgi_temp_path {0}/fastcgi;\n    uwsgi_temp_path {0}/uwsgi;\n    scgi_temp_path {0}/scgi;\n    server {{\n        listen {listen} ssl;\n        ssl_certificate {1};\n        ssl_certificate_key {2};\n        set $forward_scheme http;\n        set $server 127.0.0.1;\n        set $port {pub_port};\n        include {3};\n        location / {{ return 404; }}\n    }}\n}}\n",
                root.display(),
                cert.display(),
                pem.display(),
                snippet.display()
            ),
        )
        .unwrap();
        let _nginx = ChildGuard(
            Command::new("nginx")
                .args([
                    "-p",
                    root.to_str().unwrap(),
                    "-c",
                    nginx_conf.to_str().unwrap(),
                ])
                .spawn()
                .unwrap(),
        );
        thread::sleep(Duration::from_secs(1));
        let out = Command::new("curl")
            .args([
                "-fsS",
                "--cacert",
                cert.to_str().unwrap(),
                "-H",
                &format!("Host: {host}"),
                "-H",
                "Content-Type: application/json",
                "-H",
                &format!("Authorization: Bearer {access}"),
                "-H",
                "X-Hina-Proxy: discard",
                "-H",
                "X-Real-IP: discard",
                "--data",
                r#"{"changes":[]}"#,
                &format!("https://{listen}/api/v1/sync"),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "nginx HTTPS request failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body: V = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["projects"].as_array().unwrap().len(), 2);
        println!("PASS generated Advanced configuration over nginx HTTPS");
    }

    let _ = fs::remove_dir_all(&root);
    println!("PASS native Rust proxy, limited database role, authenticated sync");
}
