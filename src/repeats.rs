use chrono::{Datelike, Days, Months, NaiveDate};
use serde_json::Value;

pub fn occurrence(task: &Value, n: u32) -> Option<NaiveDate> {
    let start = task["day"].as_str()?.parse::<NaiveDate>().ok()?;
    let anchor = task["anchorDay"]
        .as_u64()
        .unwrap_or(start.day() as u64)
        .clamp(1, 31) as u32;
    let months = match task["repeat"].as_str() {
        Some("monthly") => n,
        Some("yearly") => n.checked_mul(12)?,
        Some("weekly") => return start.checked_add_days(Days::new(n as u64 * 7)),
        _ => return start.checked_add_days(Days::new(n as u64)),
    };
    if n == 0 {
        return Some(start);
    }
    let month = start.with_day(1)?.checked_add_months(Months::new(months))?;
    (28..=anchor)
        .rev()
        .find_map(|d| month.with_day(d))
        .or_else(|| month.with_day(anchor))
}
pub fn missed(task: &Value, today: NaiveDate) -> Option<u32> {
    let start = occurrence(task, 0)?;
    if today <= start {
        return Some(0);
    }
    let n = match task["repeat"].as_str() {
        Some("monthly") => {
            (today.year() - start.year()) as u32 * 12 + today.month() - start.month()
        }
        Some("yearly") => (today.year() - start.year()) as u32,
        Some("weekly") => (today - start).num_weeks() as u32,
        _ => (today - start).num_days() as u32,
    };
    Some(n + u32::from(occurrence(task, n)? < today))
}
pub fn next(task: &Value, today: NaiveDate) -> Option<NaiveDate> {
    occurrence(task, missed(task, today.succ_opt()?)?.max(1))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn month_end_and_backlog() {
        let feb = json!({"day":"2026-02-28","repeat":"monthly","anchorDay":31});
        assert_eq!(
            next(&feb, "2026-03-20".parse().unwrap())
                .unwrap()
                .to_string(),
            "2026-03-31"
        );
        let weekly = json!({"day":"2026-12-01","repeat":"weekly"});
        assert_eq!(missed(&weekly, "2026-12-09".parse().unwrap()), Some(2));
        let daily = json!({"day":"2026-12-14","daily":true});
        assert_eq!(missed(&daily, "2026-12-21".parse().unwrap()), Some(7));
        assert_eq!(
            next(&daily, "2026-12-21".parse().unwrap())
                .unwrap()
                .to_string(),
            "2026-12-22"
        );
    }
}
