use super::*;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Default)]
pub struct Writes(BTreeMap<Uuid, BTreeSet<Uuid>>);

impl Writes {
    pub fn record(&mut self, project: Uuid, id: Uuid) {
        self.0.entry(project).or_default().insert(id);
    }
    pub async fn commit(self, tx: &mut security::Tx<'_>) -> Result<()> {
        // Acquire locks in stable project order, after the last task write.
        for (project, tasks) in self.0 {
            let version:i64=query_scalar("INSERT INTO project_clocks VALUES($1,1) ON CONFLICT(project) DO UPDATE SET version=project_clocks.version+1 RETURNING version")
                .bind(project).fetch_one(&mut **tx).await?;
            query("INSERT INTO task_changes(project,task,version) SELECT $1,id,$2 FROM unnest($3::uuid[]) AS u(id) ON CONFLICT(project,task) DO UPDATE SET version=EXCLUDED.version")
                .bind(project).bind(version).bind(tasks.into_iter().collect::<Vec<_>>()).execute(&mut **tx).await?;
        }
        Ok(())
    }
}

pub async fn snapshot(
    tx: &mut security::Tx<'_>,
    ids: &[Uuid],
    request: &V,
) -> Result<(Vec<V>, V, Vec<V>, bool, bool)> {
    let versions:V=query_scalar("SELECT coalesce(jsonb_object_agg(id::text,coalesce(version,0)),'{}') FROM unnest($1::uuid[]) p(id) LEFT JOIN project_clocks ON project=id")
        .bind(ids).fetch_one(&mut **tx).await?;
    if request["ackOnly"] == true {
        return Ok((vec![], versions, vec![], true, false));
    }
    if let Some(key) = request.get("only") {
        let tasks = query_scalar("SELECT body FROM tasks WHERE project=ANY($1) AND id=$2")
            .bind(ids)
            .bind(api::id(key)?)
            .fetch_all(&mut **tx)
            .await?;
        return Ok((tasks, versions, vec![], false, false));
    }
    let page = request["page"].as_i64().filter(|n| *n >= 0);
    let limit = page.map(|_| 81_i64);
    let offset = page.unwrap_or(0);
    let previous = request["versions"].as_object();
    let delta = previous.is_some_and(|p| {
        p.len() == ids.len()
            && ids.iter().all(|id| {
                let id = id.to_string();
                p.get(&id)
                    .and_then(V::as_i64)
                    .is_some_and(|n| n >= 0 && n <= versions[&id].as_i64().unwrap_or(-1))
            })
    });
    if !delta {
        let mut tasks: Vec<V> =
            query_scalar("SELECT body FROM tasks WHERE project=ANY($1) ORDER BY updated DESC,id LIMIT $2 OFFSET $3")
                .bind(ids).bind(limit).bind(offset)
                .fetch_all(&mut **tx)
                .await?;
        let more = page.is_some() && tasks.len() > 80;
        if more {
            tasks.truncate(80);
        }
        return Ok((tasks, versions, Vec::new(), false, more));
    }
    let mut tasks = Vec::new();
    let mut removed = Vec::new();
    // Include acknowledged task IDs even on a duplicate receipt to resolve optimistic edits.
    let mut changed = request["changes"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|c| api::id(&c["body"]["id"]))
        .collect::<Result<Vec<_>>>()?;
    if let Some(raw) = request.get("acknowledgedIds") {
        let keys = raw.as_array().ok_or_else(invalid)?;
        if keys.len() > 256 || !changed.is_empty() || offset == 0 {
            return Err(invalid());
        }
        // This is a read hint. Restrict it to projects authorized on this page.
        changed = keys.iter().map(api::id).collect::<Result<Vec<_>>>()?;
    }
    let mut rows=query("WITH diff AS (
        SELECT c.project,c.task FROM jsonb_each_text($2::jsonb) v
        JOIN task_changes c ON c.project=v.key::uuid AND c.version>v.value::bigint
        WHERE c.project=ANY($1)
        UNION SELECT project,id FROM tasks WHERE id=ANY($3) AND project=ANY($1)
        ) SELECT d.project,d.task,t.body FROM diff d LEFT JOIN tasks t ON t.id=d.task AND t.project=d.project ORDER BY t.updated DESC,d.task,d.project LIMIT $4 OFFSET $5")
        .bind(ids).bind(&request["versions"]).bind(changed).bind(limit).bind(offset).fetch_all(&mut **tx).await?;
    let more = page.is_some() && rows.len() > 80;
    if more {
        rows.truncate(80);
    }
    for row in rows {
        if let Some(task) = row.get::<Option<V>, _>("body") {
            tasks.push(task)
        } else {
            removed.push(
                json!({"id":row.get::<Uuid,_>("task"),"project":row.get::<Uuid,_>("project")}),
            )
        }
    }
    Ok((tasks, versions, removed, true, more))
}
