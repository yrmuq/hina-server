use super::*;

pub async fn manage(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let operator = auth(&app, &h, "admin").await?.uid;
    match v["action"].as_str() {
        Some("logout") => {
            query("DELETE FROM sessions WHERE digest=$1")
                .bind(digest(
                    h["authorization"]
                        .to_str()
                        .unwrap()
                        .trim_start_matches("Bearer "),
                ))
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
            query("DELETE FROM sessions WHERE actor=$1 AND kind!='admin'")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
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
                    let u = url::Url::parse(s).map_err(|_| invalid())?;
                    if !matches!(u.scheme(), "http" | "https")
                        || u.host_str().is_none()
                        || !u.username().is_empty()
                        || u.password().is_some()
                    {
                        return Err(invalid());
                    }
                    clean.push(u.origin().ascii_serialization());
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
    let log_offset = v["logOffset"].as_i64().unwrap_or(0).max(0);
    let log_limit = v["logLimit"].as_i64().unwrap_or(50).clamp(1, 200);

    let total_users: i64 = query_scalar("SELECT count(*) FROM accounts WHERE NOT admin")
        .fetch_one(&app.pool)
        .await?;
    let total_log: i64 = query_scalar("SELECT count(*) FROM security_events")
        .fetch_one(&app.pool)
        .await?;

    let users: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'id',a.id,'login',a.login,'disabled',a.disabled,'quotaBytes',a.quota_bytes, \
           'usedBytes',COALESCE((SELECT sum(size_bytes)::bigint FROM images WHERE actor=a.id),0), \
           'projects',COALESCE((SELECT count(*) FROM projects WHERE owner_id=a.id AND deleted_at IS NULL),0), \
           'tasks',COALESCE((SELECT count(*) FROM tasks t JOIN projects p ON p.id=t.project WHERE p.owner_id=a.id AND t.deleted_at IS NULL),0), \
           'sessions',(SELECT count(*) FROM sessions WHERE actor=a.id AND (expires>now() OR (expires IS NULL AND kind IN ('api','mcp')))) \
         ) FROM accounts a WHERE NOT a.admin ORDER BY a.login LIMIT $1 OFFSET $2",
    )
    .bind(users_limit)
    .bind(users_offset)
    .fetch_all(&app.pool)
    .await?;

    let devices: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('id',family,'login',login,'label',label,'kind',kind,'expires',expires,'scope',scope,'permissions',permissions,'write',writable,'lastUsedAt',last_used_at) \
         FROM ( \
           SELECT family,actor,label,'native' AS kind,expires,NULL AS scope,NULL::text[] AS permissions,true AS writable,NULL::timestamptz AS last_used_at FROM refresh_tokens WHERE NOT used \
           UNION ALL \
           SELECT family,actor,label,kind,expires,scope,permissions,writable,last_used_at FROM sessions WHERE kind IN ('api','mcp') \
         ) d JOIN accounts ON actor=id WHERE (expires>now() OR (expires IS NULL AND kind IN ('api','mcp'))) ORDER BY login,expires ASC NULLS LAST",
    )
    .fetch_all(&app.pool)
    .await?;

    let log: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('date',created,'actor',login,'action',action,'subject',subject) \
         FROM security_events LEFT JOIN accounts ON actor=id ORDER BY seq DESC LIMIT $1 OFFSET $2",
    )
    .bind(log_limit)
    .bind(log_offset)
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
            "totalUsers": total_users,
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
            "directSyncEnabled": true
        },
        "settings": {
            "trashRetentionDays": trash_days,
            "defaultQuotaMb": default_quota_bytes / (1024 * 1024),
            "maxProjectsPerUser": max_projects_per_user,
            "webhookAllowedOrigins": webhook_allowed_origins
        },
        "pagination": {
            "usersOffset": users_offset,
            "usersLimit": users_limit,
            "totalUsers": total_users,
            "logOffset": log_offset,
            "logLimit": log_limit,
            "totalLog": total_log
        },
        "users": users,
        "devices": devices,
        "log": log
    })))
}
