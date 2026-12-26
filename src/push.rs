use super::*;
use gcp_auth::{CustomServiceAccount, TokenProvider};
use std::time::Duration;

const ALLOWED_GOOGLE_TOKEN_URIS: [&str; 2] = [
    "https://oauth2.googleapis.com/token",
    "https://www.googleapis.com/oauth2/v4/token",
];

#[derive(Default)]
pub struct Config {
    pub origin: Option<String>,
    pub fcm: Option<(CustomServiceAccount, V)>,
    pub fcm_email: Option<String>,
}

fn non_empty_trimmed(val: Option<&V>) -> Option<String> {
    val.and_then(V::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_firebase_config(raw: &str) -> Option<(CustomServiceAccount, String, V)> {
    let document: V = serde_json::from_str(raw).ok()?;
    let project = non_empty_trimmed(document.get("project_id"))?;
    let client_email = non_empty_trimmed(document.get("client_email"))?;
    let private_key = document.get("private_key").and_then(V::as_str)?;
    let app_id = non_empty_trimmed(document.get("app_id"))?;
    let dev_app_id = non_empty_trimmed(document.get("dev_app_id")).unwrap_or_default();
    let api_key = non_empty_trimmed(document.get("api_key"))?;
    let sender = non_empty_trimmed(
        document
            .get("sender_id")
            .or_else(|| document.get("messaging_sender_id")),
    )?;
    let token_uri = match document.get("token_uri") {
        None => "https://oauth2.googleapis.com/token".to_owned(),
        Some(v) => v.as_str()?.trim().to_owned(),
    };
    let prefix = format!("1:{sender}:android:");
    if !project
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !client_email.contains('@')
        || !private_key.contains("BEGIN")
        || !ALLOWED_GOOGLE_TOKEN_URIS.contains(&token_uri.as_str())
        || sender.is_empty()
        || !sender.bytes().all(|c| c.is_ascii_digit())
        || !app_id.starts_with(&prefix)
        || (!dev_app_id.is_empty() && !dev_app_id.starts_with(&prefix))
    {
        return None;
    }
    // Normalize into a standard service-account object so extra client fields are ignored by gcp_auth.
    let sa_json = json!({
        "type": "service_account",
        "project_id": project,
        "client_email": client_email,
        "private_key": private_key,
        "token_uri": token_uri,
    })
    .to_string();
    let provider = CustomServiceAccount::from_json(&sa_json).ok()?;
    let client_cfg = json!({
        "project": project,
        "appId": app_id,
        "devAppId": dev_app_id,
        "sender": sender,
        "apiKey": api_key,
    });
    Some((provider, client_email, client_cfg))
}

impl Config {
    pub fn load() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let mut config = Self::default();
        if let Some(origin) = env::var("HINA_NTFY_ORIGIN").ok().filter(|v| !v.is_empty()) {
            let url = url::Url::parse(&origin)?;
            if url.scheme() != "https"
                || url.origin().ascii_serialization() != origin
                || url.domain().is_none()
            {
                return Err("HINA_NTFY_ORIGIN must be the exact trusted HTTPS ntfy origin".into());
            }
            config.origin = Some(origin)
        }
        if let Some(path) = env::var("FCM_CONFIG_FILE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            match std::fs::read_to_string(&path)
                .ok()
                .and_then(|raw| parse_firebase_config(&raw))
            {
                Some((provider, email, client_cfg)) => {
                    config.fcm_email = Some(email);
                    config.fcm = Some((provider, client_cfg));
                }
                None => {
                    eprintln!("HINA-PUSH03 Invalid Firebase configuration in FCM_CONFIG_FILE.");
                }
            }
        }
        Ok(config)
    }
    fn valid(&self, provider: &str, endpoint: &str) -> bool {
        match provider {
            "ntfy" => self
                .origin
                .as_ref()
                .is_some_and(|origin| ntfy_topic(origin, endpoint).is_some()),
            "fcm" => {
                self.fcm.is_some()
                    && (32..=4096).contains(&endpoint.len())
                    && endpoint
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-:.".contains(&b))
            }
            _ => false,
        }
    }
}
fn ntfy_topic<'a>(origin: &str, endpoint: &'a str) -> Option<&'a str> {
    endpoint
        .strip_prefix(origin)?
        .strip_prefix("/up")?
        .strip_suffix("?up=1")
        .filter(|s| {
            (12..=60).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
}

pub async fn register(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let family = a.family.ok_or_else(denied)?;
    let provider = v["provider"].as_str().ok_or_else(invalid)?;
    if provider == "config" {
        return Ok(Json(json!({
            "ntfy": app.push.origin,
            "firebase": app.push.fcm.as_ref().map(|(_, data)| data),
            "direct": true
        })));
    }
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE")
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    query("SELECT family FROM refresh_tokens WHERE family=$1 AND actor=$2 AND NOT used AND expires>now()")
        .bind(family)
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    if provider == "off" {
        query("DELETE FROM push_devices WHERE family=$1")
            .bind(family)
            .execute(&mut *tx)
            .await?;
    } else {
        let endpoint = v["endpoint"].as_str().ok_or_else(invalid)?;
        if !app.push.valid(provider, endpoint) {
            return Err(invalid());
        }
        let blob = seal(&app, &format!("push:{family}:{endpoint}"))?;
        query("INSERT INTO push_devices(family,actor,provider,endpoint) VALUES($1,$2,$3,$4) ON CONFLICT(family) DO UPDATE SET endpoint=excluded.endpoint,provider=excluded.provider,changed=now()")
            .bind(family)
            .bind(a.uid)
            .bind(provider)
            .bind(blob)
            .execute(&mut *tx)
            .await?;
    }
    security::audit(&mut tx, a.uid, "push_change", Some(family)).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn enqueue(
    tx: &mut security::Tx<'_>,
    roots: &[Uuid],
    sender: Option<Uuid>,
    action: Option<&str>,
) -> Result<()> {
    if roots.is_empty() {
        return Ok(());
    }
    let member_filter = match action {
        Some("create") => "m.notify_create",
        Some("edit") => "m.notify_edit",
        Some("trash") => "m.notify_delete",
        Some("complete") => "m.notify_complete",
        Some("comment") => "m.notify_comment",
        Some("invite") => "m.notify_invite",
        _ => "true",
    };
    let sql = format!(
        "INSERT INTO push_wakes(family,root,ticket) \
         SELECT d.family,p.id,gen_random_uuid() FROM projects p JOIN push_devices d ON \
         (p.owner_id=d.actor OR EXISTS(SELECT 1 FROM members m WHERE m.actor=d.actor AND m.project=p.id AND {member_filter})) \
         WHERE p.id=ANY($1) AND d.family IS DISTINCT FROM $2 \
         ORDER BY d.family,p.id ON CONFLICT(family,root) DO UPDATE SET ticket=excluded.ticket,due=least(push_wakes.due,now()+interval '3 seconds'),attempts=0,last_error=NULL"
    );
    query(sqlx_core::sql_str::AssertSqlSafe(sql))
        .bind(roots)
        .bind(sender)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn deliver_one(
    app: &App,
    family: Uuid,
    kind: String,
    data: Vec<u8>,
) -> std::result::Result<String, String> {
    let raw = unseal(app, &data).map_err(|_| "decrypt_failed".to_owned())?;
    let value = raw
        .strip_prefix(&format!("push:{family}:"))
        .ok_or_else(|| "invalid_binding".to_owned())?;
    if !app.push.valid(&kind, value) {
        return Err("invalid_endpoint".to_owned());
    }
    let target = value.to_owned();
    let firebase = if kind == "fcm" {
        let Some((account, options)) = app.push.fcm.as_ref() else {
            return Err("fcm_not_configured".to_owned());
        };
        let access = account
            .token(&["https://www.googleapis.com/auth/firebase.messaging"])
            .await
            .map_err(|_| "fcm_auth_failed".to_owned())?;
        Some((options["project"].as_str().unwrap().to_owned(), access))
    } else {
        None
    };
    tokio::task::spawn_blocking(move || {
        let client: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(8)))
            .build()
            .into();
        let reply = if let Some((project, access)) = firebase {
            client
                .post(format!(
                    "https://fcm.googleapis.com/v1/projects/{project}/messages:send"
                ))
                .header("authorization", format!("Bearer {}", access.as_str()))
                .send_json(json!({
                    "message": {
                        "token": target,
                        "data": {"hina": "sync"},
                        "android": {"ttl": "300s", "collapse_key": "hina-sync"}
                    }
                }))
        } else {
            client
                .post(target)
                .header("TTL", "300")
                .header("Content-Type", "application/octet-stream")
                .send("sync")
        };
        match reply {
            Ok(r) if r.status().is_success() => Ok(format!("HTTP {}", r.status().as_u16())),
            Ok(r) => Err(format!("HTTP {}", r.status().as_u16())),
            Err(ureq::Error::StatusCode(c)) => Err(format!("HTTP {c}")),
            Err(_) => Err("network_error".to_owned()),
        }
    })
    .await
    .unwrap_or_else(|_| Err("worker_error".to_owned()))
}

async fn dispatch(app: &App) -> Result<usize> {
    let jobs = query(
        "WITH claimed AS (SELECT ticket FROM push_wakes WHERE due<=now() ORDER BY due LIMIT 16 FOR UPDATE SKIP LOCKED) \
         UPDATE push_wakes SET attempts=attempts+1,due=now()+interval '1 minute' WHERE ticket IN (SELECT ticket FROM claimed) \
         RETURNING family,root,ticket,attempts",
    )
    .fetch_all(&app.pool)
    .await?;
    let n = jobs.len();
    let mut batch = tokio::task::JoinSet::new();
    for row in jobs {
        let app = app.clone();
        batch.spawn(async move {
            let family: Uuid = row.get("family");
            let root: Uuid = row.get("root");
            let ticket: Uuid = row.get("ticket");
            let attempts: i32 = row.get("attempts");
            let device = query(
                "SELECT d.provider,d.endpoint FROM push_devices d JOIN accounts a ON a.id=d.actor \
                 JOIN projects p ON p.id=$2 WHERE family=$1 AND NOT a.disabled AND p.deleted_at IS NULL \
                 AND EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.actor=d.actor AND r.family=d.family AND NOT r.used AND r.expires>now()) \
                 AND (p.owner_id=d.actor OR EXISTS(SELECT 1 FROM members WHERE project=p.id AND actor=d.actor))",
            )
            .bind(family)
            .bind(root)
            .fetch_optional(&app.pool)
            .await?;
            let outcome = match device {
                Some(d) => tokio::time::timeout(
                    Duration::from_secs(20),
                    deliver_one(&app, family, d.get("provider"), d.get("endpoint")),
                )
                .await
                .unwrap_or_else(|_| Err("timeout".to_owned())),
                None => Ok("skipped".to_owned()),
            };
            match outcome {
                Ok(_) => {
                    query("DELETE FROM push_wakes WHERE family=$1 AND root=$2 AND ticket=$3")
                        .bind(family)
                        .bind(root)
                        .bind(ticket)
                        .execute(&app.pool)
                        .await?;
                }
                Err(err) if attempts >= 5 => {
                    eprintln!("HINA-PUSH02 dropping wake after {attempts} attempts: {err}");
                    query("DELETE FROM push_wakes WHERE family=$1 AND root=$2 AND ticket=$3")
                        .bind(family)
                        .bind(root)
                        .bind(ticket)
                        .execute(&app.pool)
                        .await?;
                }
                Err(err) => {
                    query("UPDATE push_wakes SET last_error=$4 WHERE family=$1 AND root=$2 AND ticket=$3")
                        .bind(family)
                        .bind(root)
                        .bind(ticket)
                        .bind(&err)
                        .execute(&app.pool)
                        .await?;
                }
            }
            Ok::<_, Error>(())
        });
    }
    while let Some(done) = batch.join_next().await {
        done.map_err(|_| invalid())??
    }
    Ok(n)
}

pub async fn worker(app: App) {
    if app.push.origin.is_none() && app.push.fcm.is_none() {
        return;
    }
    loop {
        let delay = match dispatch(&app).await {
            Ok(16) => 100,
            Ok(_) => 2000,
            Err(_) => {
                eprintln!("HINA-PUSH01 queue unavailable");
                10_000
            }
        };
        tokio::time::sleep(Duration::from_millis(delay)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_origin_and_topic_only() {
        let origin = "https://notify.example.org";
        assert!(ntfy_topic(origin, "https://notify.example.org/upabcdef123456?up=1").is_some());
        for path in [
            ".other.test/upabcdef123456?up=1",
            "@other.test/upabcdef123456?up=1",
            "/admin",
            "/upabc/defgh123456?up=1",
            "/upabcdef123456?up=1&x=2",
        ] {
            assert!(ntfy_topic(origin, &format!("{origin}{path}")).is_none());
        }
    }

    #[test]
    fn parses_combined_firebase_config_and_rejects_invalid() {
        let out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl required for firebase test");
        assert!(out.status.success());
        let pem = String::from_utf8(out.stdout).unwrap();
        let valid = json!({
            "project_id": "demo-proj",
            "client_email": "fcm@demo-proj.iam.gserviceaccount.com",
            "private_key": pem,
            "app_id": "1:123456:android:release",
            "dev_app_id": "1:123456:android:dev",
            "api_key": "AIzaTestKey",
            "messaging_sender_id": "123456",
        })
        .to_string();
        let (_, email, cfg) = parse_firebase_config(&valid).expect("valid firebase config");
        assert_eq!(email, "fcm@demo-proj.iam.gserviceaccount.com");
        assert_eq!(cfg["project"], "demo-proj");
        assert_eq!(cfg["appId"], "1:123456:android:release");
        assert_eq!(cfg["devAppId"], "1:123456:android:dev");
        assert_eq!(cfg["sender"], "123456");
        assert_eq!(cfg["apiKey"], "AIzaTestKey");
        assert!(cfg.get("private_key").is_none());
        assert!(cfg.get("client_email").is_none());

        let bad_uri = json!({
            "project_id": "demo-proj",
            "client_email": "fcm@demo-proj.iam.gserviceaccount.com",
            "private_key": pem,
            "token_uri": "https://evil.example/token",
            "app_id": "1:123456:android:release",
            "api_key": "AIzaTestKey",
            "sender_id": "123456",
        })
        .to_string();
        assert!(parse_firebase_config(&bad_uri).is_none());
        assert!(parse_firebase_config("{}").is_none());
    }
}
