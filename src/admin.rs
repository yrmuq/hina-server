use super::*;

pub async fn manage(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let operator = auth(&app, &h, "admin").await?.uid;
    let current_bearer = h["authorization"]
        .to_str()
        .unwrap_or("")
        .trim_start_matches("Bearer ")
        .to_owned();
    match v["action"].as_str() {
        Some("logout") => {
            query("DELETE FROM sessions WHERE digest=$1")
                .bind(digest(&current_bearer))
                .execute(&app.pool)
                .await?;
            return Ok(Json(json!({"ok": true})));
        }
        Some("invite") => {
            let hours = v["expiresHours"].as_i64().unwrap_or(24).clamp(1, 168);
            let t = token();
            let mut tx = app.pool.begin().await?;
            query("INSERT INTO invitations VALUES($1,now() + make_interval(hours => $2))")
                .bind(digest(&t))
                .bind(hours as i32)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "invite", None).await?;
            tx.commit().await?;
            return Ok(Json(json!({"invite": t, "expiresHours": hours})));
        }
        Some("revoke_invite") => {
            let dig = v["digest"].as_str().ok_or_else(invalid)?;
            if dig.len() != 64 || !dig.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let mut tx = app.pool.begin().await?;
            let removed = query("DELETE FROM invitations WHERE digest=$1")
                .bind(dig)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if removed == 0 {
                return Err(not_found());
            }
            security::audit(&mut tx, operator, "revoke_invite", None).await?;
            tx.commit().await?;
        }
        Some("disable" | "enable" | "revoke") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("SELECT id FROM accounts WHERE id=$1 AND NOT admin FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(denied)?;
            security::audit(&mut tx, operator, v["action"].as_str().unwrap(), Some(id)).await?;
            query("DELETE FROM refresh_tokens WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM device_proofs WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if v["action"] != "revoke" {
                query("UPDATE accounts SET disabled=$2 WHERE id=$1 AND NOT admin")
                    .bind(id)
                    .bind(v["action"] == "disable")
                    .execute(&mut *tx)
                    .await?;
            }
            if v["action"] == "disable" {
                query("UPDATE webhooks SET active=false WHERE actor=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                query(
                    "DELETE FROM webhook_deliveries WHERE webhook_id IN (SELECT id FROM webhooks WHERE actor=$1)",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
            query("DELETE FROM sessions WHERE actor=$1 AND kind!='admin'")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        Some("delete_user") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("SELECT id FROM accounts WHERE id=$1 AND NOT admin FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(denied)?;
            let owned_projects: Vec<Uuid> =
                query_scalar("SELECT id FROM projects WHERE owner_id=$1")
                    .bind(id)
                    .fetch_all(&mut *tx)
                    .await?;
            let blobs = if owned_projects.is_empty() {
                Vec::new()
            } else {
                query("DELETE FROM images WHERE project=ANY($1) RETURNING storage_key, thumb_key")
                    .bind(&owned_projects)
                    .fetch_all(&mut *tx)
                    .await?
            };
            query("UPDATE images SET actor=NULL WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM events WHERE actor=$1 OR project=ANY($2)")
                .bind(id)
                .bind(&owned_projects)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM members WHERE actor=$1 OR project=ANY($2)")
                .bind(id)
                .bind(&owned_projects)
                .execute(&mut *tx)
                .await?;
            if !owned_projects.is_empty() {
                query("DELETE FROM tasks WHERE project=ANY($1)")
                    .bind(&owned_projects)
                    .execute(&mut *tx)
                    .await?;
                query("DELETE FROM task_changes WHERE project=ANY($1)")
                    .bind(&owned_projects)
                    .execute(&mut *tx)
                    .await?;
                query("DELETE FROM project_clocks WHERE project=ANY($1)")
                    .bind(&owned_projects)
                    .execute(&mut *tx)
                    .await?;
                query("DELETE FROM push_wakes WHERE root=ANY($1)")
                    .bind(&owned_projects)
                    .execute(&mut *tx)
                    .await?;
                // Detach all parent links before deleting owned projects to handle 3+ level trees.
                query("UPDATE projects SET parent=NULL WHERE owner_id=$1 OR parent=ANY($2)")
                    .bind(id)
                    .bind(&owned_projects)
                    .execute(&mut *tx)
                    .await?;
                query("DELETE FROM projects WHERE owner_id=$1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            query("DELETE FROM receipts WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM push_devices WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM refresh_tokens WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM device_proofs WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM sessions WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM webhooks WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM recovery_codes WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM user_preferences WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM accounts WHERE id=$1 AND NOT admin")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "delete_user", Some(id)).await?;
            tx.commit().await?;
            for row in blobs {
                if let Some(sk) = row.get::<Option<String>, _>("storage_key") {
                    media::delete_unreferenced(&app, &sk).await;
                }
                if let Some(tk) = row.get::<Option<String>, _>("thumb_key") {
                    media::delete_unreferenced(&app, &tk).await;
                }
            }
        }
        Some("set_quota") => {
            let id = api::id(&v["id"])?;
            let mb = v["quotaMb"].as_i64();
            let bytes = match mb {
                Some(0) | None => None,
                Some(n) if (1..=1_048_576).contains(&n) => Some(n * 1024 * 1024),
                _ => return Err(invalid()),
            };
            let mut tx = app.pool.begin().await?;
            query("UPDATE accounts SET quota_bytes=$2 WHERE id=$1 AND NOT admin")
                .bind(id)
                .bind(bytes)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "set_quota", Some(id)).await?;
            tx.commit().await?;
        }
        Some("revoke_device") => {
            let family = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("SELECT id FROM accounts WHERE NOT admin AND id IN (SELECT actor FROM refresh_tokens WHERE family=$1 UNION SELECT actor FROM sessions WHERE family=$1) FOR UPDATE")
                .bind(family)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(denied)?;
            security::revoke(&mut tx, family).await?;
            security::audit(&mut tx, operator, "revoke_device", Some(family)).await?;
            tx.commit().await?;
        }
        Some("reset_user_2fa") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("SELECT id FROM accounts WHERE id=$1 AND NOT admin FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(denied)?;
            query("DELETE FROM refresh_tokens WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM device_proofs WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM sessions WHERE actor=$1 AND kind!='admin'")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM recovery_codes WHERE actor=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            query("UPDATE accounts SET last_step=0 WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            let code = security::issue_single_recovery_code(&mut tx, id).await?;
            security::audit(&mut tx, operator, "reset_user_2fa", Some(id)).await?;
            tx.commit().await?;
            return Ok(Json(json!({"recoveryCode": code})));
        }
        Some("change_admin_password") => {
            security::limit(&app.pool, &format!("admin_cred:{operator}"), 5).await?;
            let cur_pw = v["currentPassword"]
                .as_str()
                .ok_or_else(invalid)?
                .to_owned();
            let cur_code = v["currentCode"].as_str().ok_or_else(invalid)?;
            let new_pw = v["newPassword"].as_str().unwrap_or("").to_owned();
            let new_secret = v["newSecret"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let new_code = v["newCode"].as_str().map(str::trim).unwrap_or("");
            if cur_code.len() != 6 || !cur_code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            if new_pw.is_empty() && new_secret.is_none() {
                return Err(invalid());
            }
            let mut tx = app.pool.begin().await?;
            let row =
                query("SELECT password, secret FROM accounts WHERE id=$1 AND admin FOR UPDATE")
                    .bind(operator)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(unauthorized)?;
            let stored_pw: String = row.get("password");
            let pw_ok = tokio::task::spawn_blocking(move || {
                PasswordHash::new(&stored_pw).is_ok_and(|ph| {
                    Argon2::default()
                        .verify_password(cur_pw.as_bytes(), &ph)
                        .is_ok()
                })
            })
            .await
            .map_err(|_| invalid())?;
            if !pw_ok {
                let _ =
                    query("INSERT INTO security_events(actor,action) VALUES($1,'admin_denied')")
                        .bind(operator)
                        .execute(&app.pool)
                        .await;
                return Err(unauthorized());
            }
            let cur_secret = unseal(&app, &row.get::<Vec<u8>, _>("secret"))?;
            let step = match verify(cur_secret, cur_code) {
                Ok(s) => s,
                Err(e) => {
                    let _ = query(
                        "INSERT INTO security_events(actor,action) VALUES($1,'admin_denied')",
                    )
                    .bind(operator)
                    .execute(&app.pool)
                    .await;
                    return Err(e);
                }
            };
            let updated_step =
                query("UPDATE accounts SET last_step=$2 WHERE id=$1 AND last_step<$2 AND admin")
                    .bind(operator)
                    .bind(step)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            if updated_step != 1 {
                let _ =
                    query("INSERT INTO security_events(actor,action) VALUES($1,'admin_denied')")
                        .bind(operator)
                        .execute(&app.pool)
                        .await;
                return Err(unauthorized());
            }
            if !new_pw.is_empty() {
                let hashed = hash(new_pw).await?;
                query("UPDATE accounts SET password=$2 WHERE id=$1 AND admin")
                    .bind(operator)
                    .bind(hashed)
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(sec) = new_secret {
                if sec.len() != 32
                    || new_code.len() != 6
                    || !new_code.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(invalid());
                }
                let nstep = verify(sec.clone(), new_code)?;
                query("UPDATE accounts SET secret=$2, last_step=$3 WHERE id=$1 AND admin")
                    .bind(operator)
                    .bind(seal(&app, &sec)?)
                    .bind(nstep)
                    .execute(&mut *tx)
                    .await?;
            }
            // Invalidate all other admin sessions while keeping the current session alive.
            query("DELETE FROM sessions WHERE actor=$1 AND digest!=$2")
                .bind(operator)
                .bind(digest(&current_bearer))
                .execute(&mut *tx)
                .await?;
            security::audit(
                &mut tx,
                operator,
                "admin_credentials_changed",
                Some(operator),
            )
            .await?;
            tx.commit().await?;
            return Ok(Json(json!({"credentialsUpdated": true})));
        }
        Some("renew_session") => {
            let fresh = token();
            let mut tx = app.pool.begin().await?;
            let updated = query(
                "UPDATE sessions SET digest=$1, expires=now() + interval '15 minutes' \
                 WHERE digest=$2 AND actor=$3 AND kind='admin'",
            )
            .bind(digest(&fresh))
            .bind(digest(&current_bearer))
            .bind(operator)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated != 1 {
                return Err(unauthorized());
            }
            tx.commit().await?;
            return Ok(Json(json!({"token": fresh, "expiresIn": 900})));
        }
        Some("generate_2fa") => {
            let secret = Secret::generate().to_base32();
            let otpauth = format!("otpauth://totp/Hina:admin?secret={secret}&issuer=Hina");
            let qr = qr::encode_json(&otpauth);
            return Ok(Json(json!({
                "secret": secret,
                "otpauth": otpauth,
                "qr": qr
            })));
        }
        Some("retry_webhook_item") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("UPDATE webhook_deliveries SET next_due=now(), attempts=0 WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "retry_webhook_item", Some(id)).await?;
            tx.commit().await?;
        }
        Some("delete_webhook_item") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            query("DELETE FROM webhook_deliveries WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "delete_webhook_item", Some(id)).await?;
            tx.commit().await?;
        }
        Some("retry_push_item") => {
            let root = api::id(&v["root"])?;
            let family = api::id(&v["family"])?;
            let mut tx = app.pool.begin().await?;
            query("UPDATE push_wakes SET due=now(), attempts=0, last_error=NULL WHERE root=$1 AND family=$2")
                .bind(root)
                .bind(family)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "retry_push_item", Some(family)).await?;
            tx.commit().await?;
        }
        Some("delete_push_item") => {
            let root = api::id(&v["root"])?;
            let family = api::id(&v["family"])?;
            let mut tx = app.pool.begin().await?;
            query("DELETE FROM push_wakes WHERE root=$1 AND family=$2")
                .bind(root)
                .bind(family)
                .execute(&mut *tx)
                .await?;
            security::audit(&mut tx, operator, "delete_push_item", Some(family)).await?;
            tx.commit().await?;
        }
        Some("clear_webhook_queue") => {
            let mut tx = app.pool.begin().await?;
            let cleared = query("DELETE FROM webhook_deliveries")
                .execute(&mut *tx)
                .await?
                .rows_affected();
            security::audit(&mut tx, operator, "clear_webhook_queue", None).await?;
            tx.commit().await?;
            return Ok(Json(json!({"cleared": cleared, "queue": "webhooks"})));
        }
        Some("clear_push_queue") => {
            let mut tx = app.pool.begin().await?;
            let cleared = query("DELETE FROM push_wakes")
                .execute(&mut *tx)
                .await?
                .rows_affected();
            security::audit(&mut tx, operator, "clear_push_queue", None).await?;
            tx.commit().await?;
            return Ok(Json(json!({"cleared": cleared, "queue": "push"})));
        }
        Some("test_push") => {
            let ntfy_origin = app.push.origin.clone();
            let fcm_ready = app.push.fcm.is_some();
            let target_family = v
                .get("family")
                .and_then(V::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| Uuid::parse_str(s).map_err(|_| invalid()))
                .transpose()?;
            let mut sent_results: Vec<V> = Vec::new();
            let devices = if let Some(fam) = target_family {
                query(
                    "SELECT d.family,d.provider,d.endpoint,a.login FROM push_devices d \
                     JOIN accounts a ON a.id=d.actor WHERE d.family=$1 AND NOT a.disabled LIMIT 1",
                )
                .bind(fam)
                .fetch_all(&app.pool)
                .await?
            } else {
                query(
                    "SELECT DISTINCT ON (d.provider) d.family,d.provider,d.endpoint,a.login \
                     FROM push_devices d JOIN accounts a ON a.id=d.actor WHERE NOT a.disabled \
                     ORDER BY d.provider, d.changed DESC",
                )
                .fetch_all(&app.pool)
                .await?
            };
            let mut ntfy_sent = false;
            let mut fcm_sent = false;
            let mut ntfy_status = if ntfy_origin.is_some() {
                "no_registered_device".to_owned()
            } else {
                "not_configured".to_owned()
            };
            let mut fcm_status = if fcm_ready {
                "no_registered_device".to_owned()
            } else {
                "not_configured".to_owned()
            };
            for d in devices {
                let fam: Uuid = d.get("family");
                let prov: String = d.get("provider");
                let login: String = d.get("login");
                let res = push::deliver_one(&app, fam, prov.clone(), d.get("endpoint")).await;
                let summary = match &res {
                    Ok(s) => format!("sent ({s})"),
                    Err(e) => format!("failed ({e})"),
                };
                if prov == "ntfy" {
                    ntfy_sent = true;
                    ntfy_status = format!("{login}: {summary}");
                } else if prov == "fcm" {
                    fcm_sent = true;
                    fcm_status = format!("{login}: {summary}");
                }
                sent_results.push(
                    json!({"family": fam, "login": login, "provider": prov, "result": summary}),
                );
            }
            if !ntfy_sent {
                if let Some(origin) = ntfy_origin {
                    let probe = tokio::task::spawn_blocking(move || {
                        let agent: ureq::Agent = ureq::Agent::config_builder()
                            .max_redirects(0)
                            .timeout_global(Some(std::time::Duration::from_secs(5)))
                            .build()
                            .into();
                        match agent.get(&origin).call() {
                            Ok(resp) => {
                                format!("origin HTTP {} (no device)", resp.status().as_u16())
                            }
                            Err(ureq::Error::StatusCode(c)) => {
                                format!("origin HTTP {c} (no device)")
                            }
                            Err(_) => "origin unreachable".to_owned(),
                        }
                    })
                    .await
                    .unwrap_or_else(|_| "error".into());
                    ntfy_status = probe;
                }
            }
            let _ = fcm_sent;
            return Ok(Json(json!({
                "pushTest": {
                    "ntfy": ntfy_status,
                    "firebase": fcm_status,
                    "devices": sent_results
                }
            })));
        }
        Some("update_settings") => {
            let mut tx = app.pool.begin().await?;
            if let Some(days) = v["trashRetentionDays"].as_i64() {
                if !(1..=3650).contains(&days) {
                    return Err(invalid());
                }
                query("INSERT INTO server_settings(key,value,updated_at) VALUES('trash_retention_days',$1,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()")
                    .bind(json!(days))
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(days) = v["securityLogRetentionDays"].as_i64() {
                if !(1..=3650).contains(&days) {
                    return Err(invalid());
                }
                query("INSERT INTO server_settings(key,value,updated_at) VALUES('security_log_retention_days',$1,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()")
                    .bind(json!(days))
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(mb) = v["defaultQuotaMb"].as_i64() {
                if !(1..=1_048_576).contains(&mb) {
                    return Err(invalid());
                }
                query("INSERT INTO server_settings(key,value,updated_at) VALUES('default_quota_bytes',$1,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()")
                    .bind(json!(mb * 1024 * 1024))
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(max_p) = v["maxProjectsPerUser"].as_i64() {
                if !(10..=100_000).contains(&max_p) {
                    return Err(invalid());
                }
                query("INSERT INTO server_settings(key,value,updated_at) VALUES('max_projects_per_user',$1,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()")
                    .bind(json!(max_p))
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(arr) = v.get("webhookAllowedOrigins").and_then(V::as_array) {
                let mut clean = Vec::new();
                for item in arr {
                    let s = item.as_str().unwrap_or("").trim().trim_end_matches('/');
                    if s.is_empty() {
                        continue;
                    }
                    let u = url::Url::parse(s).map_err(|_| {
                        Error::new(
                            StatusCode::BAD_REQUEST,
                            "HINA-VAL01",
                            "invalid_webhook_origin",
                        )
                    })?;
                    if !matches!(u.scheme(), "http" | "https")
                        || u.host_str().is_none()
                        || !u.username().is_empty()
                        || u.password().is_some()
                    {
                        return Err(Error::new(
                            StatusCode::BAD_REQUEST,
                            "HINA-VAL01",
                            "invalid_webhook_origin",
                        ));
                    }
                    let orig = u.origin().ascii_serialization();
                    if !clean.contains(&orig) {
                        clean.push(orig);
                    }
                }
                query("INSERT INTO server_settings(key,value,updated_at) VALUES('webhook_allowed_origins',$1,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()")
                    .bind(json!(clean))
                    .execute(&mut *tx)
                    .await?;
            }
            security::audit(&mut tx, operator, "update_settings", None).await?;
            tx.commit().await?;
        }
        Some("purge_trash") => {
            let purged = security::purge_expired_trash(&app).await?;
            let mut tx = app.pool.begin().await?;
            security::audit(&mut tx, operator, "purge_trash", None).await?;
            tx.commit().await?;
            return Ok(Json(json!({"purged": purged})));
        }
        Some("list") => (),
        _ => return Err(invalid()),
    }

    let users_offset = v["usersOffset"].as_i64().unwrap_or(0).max(0);
    let users_limit = v["usersLimit"].as_i64().unwrap_or(50).clamp(1, 200);
    let users_q = v["usersQuery"].as_str().unwrap_or("").trim().to_owned();
    let users_like = format!("%{users_q}%");

    let devices_offset = v["devicesOffset"].as_i64().unwrap_or(0).max(0);
    let devices_limit = v["devicesLimit"].as_i64().unwrap_or(50).clamp(1, 200);
    let devices_kind = v["devicesKind"].as_str().unwrap_or("").trim().to_owned();
    let devices_q = v["devicesQuery"].as_str().unwrap_or("").trim().to_owned();
    let devices_like = format!("%{devices_q}%");

    let log_offset = v["logOffset"].as_i64().unwrap_or(0).max(0);
    let log_limit = v["logLimit"].as_i64().unwrap_or(50).clamp(1, 200);
    let log_q = v["logQuery"].as_str().unwrap_or("").trim().to_owned();
    let log_like = format!("%{log_q}%");
    let log_action = v["logAction"].as_str().unwrap_or("").trim().to_owned();
    let log_errors_only = v["logErrorsOnly"].as_bool().unwrap_or(false);

    let invites_offset = v["invitesOffset"].as_i64().unwrap_or(0).max(0);
    let invites_limit = v["invitesLimit"].as_i64().unwrap_or(25).clamp(1, 100);

    let global_total_users: i64 = query_scalar("SELECT count(*) FROM accounts WHERE NOT admin")
        .fetch_one(&app.pool)
        .await?;
    let global_total_devices: i64 = query_scalar(
        "SELECT count(*) FROM ( \
           SELECT actor,expires,'native' AS kind FROM refresh_tokens WHERE NOT used \
           UNION ALL \
           SELECT actor,expires,kind FROM sessions WHERE kind IN ('api','mcp') \
         ) d JOIN accounts a ON d.actor=a.id \
         WHERE (d.expires>now() OR (d.expires IS NULL AND d.kind IN ('api','mcp')))",
    )
    .fetch_one(&app.pool)
    .await?;

    let total_users: i64 =
        query_scalar("SELECT count(*) FROM accounts WHERE NOT admin AND ($1='' OR login ILIKE $2)")
            .bind(&users_q)
            .bind(&users_like)
            .fetch_one(&app.pool)
            .await?;

    let total_devices: i64 = query_scalar(
        "SELECT count(*) FROM ( \
           SELECT actor,label,'native' AS kind,expires FROM refresh_tokens WHERE NOT used \
           UNION ALL \
           SELECT actor,label,kind,expires FROM sessions WHERE kind IN ('api','mcp') \
         ) d JOIN accounts a ON d.actor=a.id \
         WHERE (d.expires>now() OR (d.expires IS NULL AND d.kind IN ('api','mcp'))) \
           AND ($1='' OR d.kind=$1) \
           AND ($2='' OR a.login ILIKE $3 OR d.label ILIKE $3)",
    )
    .bind(&devices_kind)
    .bind(&devices_q)
    .bind(&devices_like)
    .fetch_one(&app.pool)
    .await?;

    let total_log: i64 = query_scalar(
        "SELECT count(*) FROM security_events se LEFT JOIN accounts a ON se.actor=a.id \
         WHERE ($1='' OR se.action ILIKE $2 OR COALESCE(a.login,'system') ILIKE $2) \
           AND ($3='' OR se.action=$3) \
           AND (NOT $4 OR se.action ~* '(fail|err|den|revok|reset|delet|disabl|clear|purge)')",
    )
    .bind(&log_q)
    .bind(&log_like)
    .bind(&log_action)
    .bind(log_errors_only)
    .fetch_one(&app.pool)
    .await?;

    let users: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'id',a.id,'login',a.login,'disabled',a.disabled,'quotaBytes',a.quota_bytes, \
           'usedBytes',COALESCE((SELECT sum(size_bytes)::bigint FROM images WHERE actor=a.id),0), \
           'projects',COALESCE((SELECT count(*) FROM projects WHERE owner_id=a.id AND deleted_at IS NULL),0), \
           'tasks',COALESCE((SELECT count(*) FROM tasks t JOIN projects p ON p.id=t.project WHERE p.owner_id=a.id AND t.deleted_at IS NULL),0), \
           'sessions',(SELECT count(*) FROM sessions WHERE actor=a.id AND (expires>now() OR (expires IS NULL AND kind IN ('api','mcp')))) \
         ) FROM accounts a WHERE NOT a.admin AND ($3='' OR a.login ILIKE $4) \
         ORDER BY a.login LIMIT $1 OFFSET $2",
    )
    .bind(users_limit)
    .bind(users_offset)
    .bind(&users_q)
    .bind(&users_like)
    .fetch_all(&app.pool)
    .await?;

    let devices: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'id',d.family,'login',a.login,'label',d.label,'kind',d.kind,'expires',d.expires, \
           'scope',d.scope,'allProjects',d.all_projects,'permissions',d.permissions,'write',d.writable,'lastUsedAt',d.last_used_at, \
           'projectNames',COALESCE((SELECT jsonb_agg(p.name ORDER BY p.name) FROM projects p WHERE p.id=ANY(d.scopes)),'[]'::jsonb) \
         ) FROM ( \
           SELECT family,actor,label,'native' AS kind,expires,NULL AS scope,NULL::uuid[] AS scopes,true AS all_projects,NULL::text[] AS permissions,true AS writable,NULL::timestamptz AS last_used_at FROM refresh_tokens WHERE NOT used \
           UNION ALL \
           SELECT family,actor,label,kind,expires,scope,scopes,all_projects,permissions,writable,last_used_at FROM sessions WHERE kind IN ('api','mcp') \
         ) d JOIN accounts a ON d.actor=a.id \
         WHERE (d.expires>now() OR (d.expires IS NULL AND d.kind IN ('api','mcp'))) \
           AND ($3='' OR d.kind=$3) \
           AND ($4='' OR a.login ILIKE $5 OR d.label ILIKE $5) \
         ORDER BY a.login,d.expires ASC NULLS LAST LIMIT $1 OFFSET $2",
    )
    .bind(devices_limit)
    .bind(devices_offset)
    .bind(&devices_kind)
    .bind(&devices_q)
    .bind(&devices_like)
    .fetch_all(&app.pool)
    .await?;

    let log: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('date',se.created,'actor',a.login,'action',se.action,'subject',se.subject) \
         FROM security_events se LEFT JOIN accounts a ON se.actor=a.id \
         WHERE ($3='' OR se.action ILIKE $4 OR COALESCE(a.login,'system') ILIKE $4) \
           AND ($5='' OR se.action=$5) \
           AND (NOT $6 OR se.action ~* '(fail|err|den|revok|reset|delet|disabl|clear|purge)') \
         ORDER BY se.seq DESC LIMIT $1 OFFSET $2",
    )
    .bind(log_limit)
    .bind(log_offset)
    .bind(&log_q)
    .bind(&log_like)
    .bind(&log_action)
    .bind(log_errors_only)
    .fetch_all(&app.pool)
    .await?;

    let log_actions: Vec<String> =
        query_scalar("SELECT DISTINCT action FROM security_events ORDER BY action")
            .fetch_all(&app.pool)
            .await?;

    let invitations: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('digest',digest,'expires',expires) \
         FROM invitations WHERE expires>now() ORDER BY expires ASC LIMIT $1 OFFSET $2",
    )
    .bind(invites_limit)
    .bind(invites_offset)
    .fetch_all(&app.pool)
    .await?;

    let webhook_queue_items: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'id',wd.id,'webhookName',w.name,'eventName',wd.event_name, \
           'attempts',wd.attempts,'nextDue',wd.next_due,'lastError',COALESCE(wd.last_error,w.last_error) \
         ) FROM webhook_deliveries wd JOIN webhooks w ON wd.webhook_id=w.id \
         ORDER BY wd.next_due ASC LIMIT 50",
    )
    .fetch_all(&app.pool)
    .await?;

    let push_queue_items: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'root',pw.root,'family',pw.family,'projectName',COALESCE(p.name,''),'login',COALESCE(a.login,''), \
           'provider',pd.provider,'attempts',pw.attempts,'due',pw.due,'lastError',pw.last_error \
         ) FROM push_wakes pw \
         JOIN push_devices pd ON pw.family=pd.family \
         LEFT JOIN accounts a ON pd.actor=a.id \
         LEFT JOIN projects p ON pw.root=p.id \
         ORDER BY pw.due ASC LIMIT 50",
    )
    .fetch_all(&app.pool)
    .await?;

    let push_devices_list: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('family',d.family,'login',a.login,'provider',d.provider,'changed',d.changed) \
         FROM push_devices d JOIN accounts a ON a.id=d.actor WHERE NOT a.disabled \
         ORDER BY d.changed DESC LIMIT 50",
    )
    .fetch_all(&app.pool)
    .await?;

    let total_tasks: i64 = query_scalar("SELECT count(*) FROM tasks WHERE deleted_at IS NULL")
        .fetch_one(&app.pool)
        .await?;
    let trashed_tasks: i64 =
        query_scalar("SELECT count(*) FROM tasks WHERE deleted_at IS NOT NULL")
            .fetch_one(&app.pool)
            .await?;
    let total_projects: i64 =
        query_scalar("SELECT count(*) FROM projects WHERE deleted_at IS NULL")
            .fetch_one(&app.pool)
            .await?;
    let total_storage: i64 = query_scalar("SELECT coalesce(sum(size_bytes),0)::bigint FROM images")
        .fetch_one(&app.pool)
        .await?;
    let pending_invitations: i64 =
        query_scalar("SELECT count(*) FROM invitations WHERE expires>now()")
            .fetch_one(&app.pool)
            .await?;
    let push_queue: i64 = query_scalar("SELECT count(*) FROM push_wakes")
        .fetch_one(&app.pool)
        .await?;
    let webhook_queue: i64 = query_scalar("SELECT count(*) FROM webhook_deliveries")
        .fetch_one(&app.pool)
        .await?;

    let trash_days: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='trash_retention_days'")
            .fetch_optional(&app.pool)
            .await?
            .and_then(|v: V| v.as_i64())
            .unwrap_or(30);
    let security_log_days: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='security_log_retention_days'")
            .fetch_optional(&app.pool)
            .await?
            .and_then(|v: V| v.as_i64())
            .unwrap_or(90);
    let default_quota_bytes: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='default_quota_bytes'")
            .fetch_optional(&app.pool)
            .await?
            .and_then(|v: V| v.as_i64())
            .unwrap_or(512 * 1024 * 1024);
    let max_projects_per_user: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='max_projects_per_user'")
            .fetch_optional(&app.pool)
            .await?
            .and_then(|v: V| v.as_i64())
            .unwrap_or(2000);

    let webhook_allowed_origins: V =
        query_scalar("SELECT value FROM server_settings WHERE key='webhook_allowed_origins'")
            .fetch_optional(&app.pool)
            .await?
            .unwrap_or_else(|| json!([]));

    Ok(Json(json!({
        "status": {
            "serverId": app.server_id,
            "version": env!("CARGO_PKG_VERSION"),
            "uptimeSeconds": app.started_at.elapsed().as_secs(),
            "storageBackend": app.blobs.backend_name(),
            "totalUsers": global_total_users,
            "totalDevices": global_total_devices,
            "totalLog": total_log,
            "totalProjects": total_projects,
            "totalTasks": total_tasks,
            "trashedTasks": trashed_tasks,
            "totalStorageBytes": total_storage,
            "pendingInvitations": pending_invitations,
            "pushQueue": push_queue,
            "webhookQueue": webhook_queue
        },
        "notifications": {
            "ntfyOrigin": app.push.origin,
            "firebaseConfigured": app.push.fcm.is_some(),
            "firebaseEmail": app.push.fcm_email,
            "directSyncEnabled": true
        },
        "settings": {
            "trashRetentionDays": trash_days,
            "securityLogRetentionDays": security_log_days,
            "defaultQuotaMb": default_quota_bytes / (1024 * 1024),
            "maxProjectsPerUser": max_projects_per_user,
            "webhookAllowedOrigins": webhook_allowed_origins
        },
        "pagination": {
            "usersOffset": users_offset,
            "usersLimit": users_limit,
            "totalUsers": total_users,
            "devicesOffset": devices_offset,
            "devicesLimit": devices_limit,
            "totalDevices": total_devices,
            "logOffset": log_offset,
            "logLimit": log_limit,
            "totalLog": total_log,
            "invitesOffset": invites_offset,
            "invitesLimit": invites_limit,
            "totalInvites": pending_invitations
        },
        "users": users,
        "devices": devices,
        "invitations": invitations,
        "pushDevices": push_devices_list,
        "logActions": log_actions,
        "webhookQueueItems": webhook_queue_items,
        "pushQueueItems": push_queue_items,
        "log": log
    })))
}
