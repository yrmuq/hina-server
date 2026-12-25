use super::*;
use std::collections::{HashMap, HashSet};

fn items<'a>(task: &'a V, key: &str) -> Result<&'a [V]> {
    if task[key].is_null() {
        return Ok(&[]);
    }
    let values = task[key].as_array().ok_or_else(invalid)?;
    if values.len() > 100 {
        return Err(invalid());
    }
    let mut ids = HashSet::new();
    for row in values {
        let id = api::id(&row["id"])?;
        if row["id"] != id.to_string() || !ids.insert(id) {
            return Err(invalid());
        }
    }
    Ok(values)
}

#[allow(dead_code)]
fn tree(list: &[V]) -> Result<()> {
    let mut seen = HashSet::new();
    for row in list {
        if row.get("parent").is_some()
            && !row["parent"].is_null()
            && !seen.contains(&api::id(&row["parent"])?)
        {
            return Err(invalid());
        }
        let id = api::id(&row["id"])?;
        if row["id"] != id.to_string()
            || !seen.insert(id)
            || !row["done"].is_boolean()
            || !row["title"]
                .as_str()
                .is_some_and(|t| !t.trim().is_empty() && t.len() <= 1024)
            || !row.as_object().is_some_and(|o| {
                o.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "id" | "title"
                            | "parent"
                            | "done"
                            | "day"
                            | "time"
                            | "priority"
                            | "sortOrder"
                    )
                })
            })
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn children(old: &V, base: &V, edit: &V) -> Result<V> {
    let was = items(base, "subtasks")?;
    let submitted = items(edit, "subtasks")?;
    tree(submitted)?;
    let mut current = items(old, "subtasks")?.to_vec();
    let find = |list: &[V], row: &V| list.iter().position(|t| t["id"] == row["id"]);
    for prev in was {
        if find(submitted, prev).is_none() {
            if let Some(i) = find(&current, prev) {
                if current[i] != *prev {
                    return Err(conflict("subtask_conflict"));
                }
                current.remove(i);
            }
        }
    }
    for item in submitted {
        let prev = find(was, item).map(|i| &was[i]);
        if prev == Some(item) {
            continue;
        }
        match find(&current, item) {
            Some(i) if current[i] == *item => (),
            Some(i) if prev == Some(&current[i]) => current[i] = item.clone(),
            None if prev.is_none() => current.push(item.clone()),
            _ => return Err(conflict("subtask_conflict")),
        }
    }
    if current.len() > 100 || tree(&current).is_err() {
        return Err(conflict("subtask_conflict"));
    }
    Ok(V::Array(current))
}

// A client may append a comment, never rewrite an existing author or timestamp.
pub fn comments(old: &V, edit: &V, author: &str) -> Result<V> {
    let mut current = items(old, "comments")?.to_vec();
    let index: HashMap<_, _> = current
        .iter()
        .map(|t| (t["id"].as_str().unwrap().to_owned(), t["text"].clone()))
        .collect();
    for item in items(edit, "comments")? {
        let text = item["text"]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 4096)
            .ok_or_else(invalid)?;
        if let Some(previous) = index.get(item["id"].as_str().unwrap()) {
            if previous != text {
                return Err(conflict("comment_immutable"));
            }
            continue;
        }
        current.push(json!({
            "id": item["id"],
            "author": author,
            "text": text,
            "created": chrono::Utc::now().to_rfc3339()
        }))
    }
    if current.len() > 100 {
        return Err(invalid());
    }
    Ok(V::Array(current))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tree_and_concurrent_checks() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let base = json!({"subtasks":[{"id":a,"title":"A","done":false},{"id":b,"parent":a,"title":"B","done":false}]});
        let mut left = base.clone();
        left["subtasks"][0]["done"] = json!(true);
        let mut right = base.clone();
        right["subtasks"][1]["done"] = json!(true);
        let merged = children(&left, &base, &right).ok().unwrap();
        assert!(merged.as_array().unwrap().iter().all(|t| t["done"] == true));
        right["subtasks"][0]["parent"] = json!(b);
        assert!(children(&left, &base, &right).is_err());
    }
}
