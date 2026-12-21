use chrono::{Datelike, Days, Months, NaiveDate, Weekday};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecurrenceRule {
    /// "scheduled" (default) or "after_completion"
    #[serde(default = "default_mode")]
    pub mode: String,
    /// "daily" | "weekly" | "monthly" | "yearly"
    pub freq: String,
    /// Repeat every N units (>= 1, <= 365)
    #[serde(default = "default_interval")]
    pub interval: u32,
    /// Optional weekdays for weekly rules: ["MO","TU","WE","TH","FR","SA","SU"]
    #[serde(default)]
    pub by_weekday: Vec<String>,
    /// Optional monthly mode: "day_of_month" (default) | "last_day" | "nth_weekday"
    #[serde(default)]
    pub monthly_mode: Option<String>,
    /// 1..=4 or -1 (last) when monthly_mode == "nth_weekday"
    #[serde(default)]
    pub nth: Option<i8>,
    /// "MO".."SU" when monthly_mode == "nth_weekday"
    #[serde(default)]
    pub weekday: Option<String>,
    /// Optional inclusive end date YYYY-MM-DD
    #[serde(default)]
    pub end_date: Option<String>,
    /// Optional maximum number of completions (>= 1)
    #[serde(default)]
    pub max_count: Option<u32>,
    /// Completed count so far
    #[serde(default)]
    pub completed_count: u32,
}

fn default_mode() -> String {
    "scheduled".into()
}
fn default_interval() -> u32 {
    1
}

pub fn parse_weekday(code: &str) -> Option<Weekday> {
    match code {
        "MO" => Some(Weekday::Mon),
        "TU" => Some(Weekday::Tue),
        "WE" => Some(Weekday::Wed),
        "TH" => Some(Weekday::Thu),
        "FR" => Some(Weekday::Fri),
        "SA" => Some(Weekday::Sat),
        "SU" => Some(Weekday::Sun),
        _ => None,
    }
}

pub fn validate_rule(rule: &RecurrenceRule) -> bool {
    if !matches!(rule.mode.as_str(), "scheduled" | "after_completion") {
        return false;
    }
    if !matches!(
        rule.freq.as_str(),
        "daily" | "weekly" | "monthly" | "yearly"
    ) {
        return false;
    }
    if !(1..=365).contains(&rule.interval) {
        return false;
    }
    if !rule.by_weekday.iter().all(|w| parse_weekday(w).is_some()) {
        return false;
    }
    if let Some(m) = rule.monthly_mode.as_deref() {
        match m {
            "day_of_month" | "last_day" => {}
            "nth_weekday" => {
                if !matches!(rule.nth, Some(1..=4 | -1)) {
                    return false;
                }
                if rule.weekday.as_deref().and_then(parse_weekday).is_none() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if let Some(end) = rule.end_date.as_deref() {
        if NaiveDate::parse_from_str(end, "%Y-%m-%d").is_err() {
            return false;
        }
    }
    if let Some(max) = rule.max_count {
        if max == 0 || max > 10_000 {
            return false;
        }
    }
    true
}

pub fn extract_rule(task: &Value) -> Option<RecurrenceRule> {
    if let Some(obj) = task.get("recurrence").filter(|v| v.is_object()) {
        let rule: RecurrenceRule = serde_json::from_value(obj.clone()).ok()?;
        if validate_rule(&rule) {
            return Some(rule);
        }
        return None;
    }
    if task["daily"] == true {
        let freq = match task["repeat"].as_str() {
            Some("weekly") => "weekly",
            Some("monthly") => "monthly",
            Some("yearly") => "yearly",
            _ => "daily",
        };
        return Some(RecurrenceRule {
            mode: "scheduled".into(),
            freq: freq.into(),
            interval: 1,
            by_weekday: vec![],
            monthly_mode: None,
            nth: None,
            weekday: None,
            end_date: None,
            max_count: None,
            completed_count: task["completedCount"].as_u64().unwrap_or(0) as u32,
        });
    }
    None
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let first = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
    let next = first.checked_add_months(Months::new(1)).unwrap();
    (next - first).num_days() as u32
}

fn nth_weekday_of_month(year: i32, month: u32, weekday: Weekday, nth: i8) -> Option<NaiveDate> {
    let total = days_in_month(year, month);
    if nth > 0 {
        let first = NaiveDate::from_ymd_opt(year, month, 1)?;
        let first_wd = first.weekday().num_days_from_monday() as i32;
        let target_wd = weekday.num_days_from_monday() as i32;
        let delta = (target_wd - first_wd).rem_euclid(7) as u32;
        let day = 1 + delta + ((nth as u32 - 1) * 7);
        if day <= total {
            NaiveDate::from_ymd_opt(year, month, day)
        } else {
            None
        }
    } else {
        let last = NaiveDate::from_ymd_opt(year, month, total)?;
        let last_wd = last.weekday().num_days_from_monday() as i32;
        let target_wd = weekday.num_days_from_monday() as i32;
        let back = (last_wd - target_wd).rem_euclid(7) as u32;
        NaiveDate::from_ymd_opt(year, month, total - back)
    }
}

fn add_month_rule(
    base: NaiveDate,
    months: u32,
    anchor: u32,
    rule: &RecurrenceRule,
) -> Option<NaiveDate> {
    let month = base.with_day(1)?.checked_add_months(Months::new(months))?;
    match rule.monthly_mode.as_deref() {
        Some("last_day") => {
            let last = days_in_month(month.year(), month.month());
            month.with_day(last)
        }
        Some("nth_weekday") => {
            let wd = parse_weekday(rule.weekday.as_deref()?)?;
            nth_weekday_of_month(month.year(), month.month(), wd, rule.nth?)
        }
        _ => {
            let last = days_in_month(month.year(), month.month());
            month.with_day(anchor.min(last))
        }
    }
}

/// Step one scheduled occurrence forward strictly after `current`.
pub fn step_scheduled(current: NaiveDate, anchor: u32, rule: &RecurrenceRule) -> Option<NaiveDate> {
    let interval = rule.interval.max(1);
    match rule.freq.as_str() {
        "daily" => current.checked_add_days(Days::new(interval as u64)),
        "weekly" => {
            if rule.by_weekday.is_empty() {
                return current.checked_add_days(Days::new(interval as u64 * 7));
            }
            let mut wanted: Vec<u32> = rule
                .by_weekday
                .iter()
                .filter_map(|w| parse_weekday(w).map(|d| d.num_days_from_monday()))
                .collect();
            wanted.sort_unstable();
            wanted.dedup();
            if wanted.is_empty() {
                return current.checked_add_days(Days::new(interval as u64 * 7));
            }
            let cur_wd = current.weekday().num_days_from_monday();
            // Look for another selected weekday later in the same ISO week.
            if let Some(&next_wd) = wanted.iter().find(|&&wd| wd > cur_wd) {
                return current.checked_add_days(Days::new((next_wd - cur_wd) as u64));
            }
            // Jump to the start of the next interval week and pick the first wanted weekday.
            let days_to_monday = cur_wd as u64;
            let monday = current.checked_sub_days(Days::new(days_to_monday))?;
            let next_monday = monday.checked_add_days(Days::new(interval as u64 * 7))?;
            next_monday.checked_add_days(Days::new(wanted[0] as u64))
        }
        "monthly" => add_month_rule(current, interval, anchor, rule),
        "yearly" => {
            let months = interval.checked_mul(12)?;
            let target = current
                .with_day(1)?
                .checked_add_months(Months::new(months))?;
            let last = days_in_month(target.year(), target.month());
            target.with_day(anchor.min(last))
        }
        _ => None,
    }
}

/// Count how many scheduled occurrences are strictly before `today`.
#[allow(dead_code)]
pub fn missed(task: &Value, today: NaiveDate) -> Option<u32> {
    let rule = extract_rule(task)?;
    let start = task["day"].as_str()?.parse::<NaiveDate>().ok()?;
    if today <= start {
        return Some(0);
    }
    if rule.mode == "after_completion" {
        // After-completion tasks only wait on the current single overdue occurrence.
        return Some(1);
    }
    let anchor = task["anchorDay"]
        .as_u64()
        .unwrap_or(start.day() as u64)
        .clamp(1, 31) as u32;
    let end_limit = rule
        .end_date
        .as_deref()
        .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
    let mut cur = start;
    let mut count = 0u32;
    // Fast-path for simple fixed-day intervals to avoid looping over decades.
    if rule.freq == "daily" {
        let step = rule.interval.max(1) as i64;
        let effective_end = end_limit
            .map(|e| e.min(today.pred_opt().unwrap_or(today)))
            .unwrap_or_else(|| today.pred_opt().unwrap_or(today));
        if effective_end < start {
            return Some(0);
        }
        return Some(((effective_end - start).num_days() / step + 1) as u32);
    }
    if rule.freq == "weekly" && rule.by_weekday.is_empty() {
        let step = rule.interval.max(1) as i64 * 7;
        let effective_end = end_limit
            .map(|e| e.min(today.pred_opt().unwrap_or(today)))
            .unwrap_or_else(|| today.pred_opt().unwrap_or(today));
        if effective_end < start {
            return Some(0);
        }
        return Some(((effective_end - start).num_days() / step + 1) as u32);
    }
    while cur < today {
        if let Some(end) = end_limit {
            if cur > end {
                break;
            }
        }
        count = count.saturating_add(1);
        if count >= 10_000 {
            break;
        }
        let Some(next_date) = step_scheduled(cur, anchor, &rule) else {
            break;
        };
        if next_date <= cur {
            break;
        }
        cur = next_date;
    }
    Some(count)
}

/// Compute the next occurrence date after completing `task` on `today`.
/// Returns `Ok(None)` when the series reached `endDate` or `maxCount`.
pub fn next_after_completion(task: &Value, today: NaiveDate) -> Result<Option<NaiveDate>, ()> {
    let rule = extract_rule(task).ok_or(())?;
    let start = task["day"]
        .as_str()
        .ok_or(())?
        .parse::<NaiveDate>()
        .map_err(|_| ())?;
    let anchor = task["anchorDay"]
        .as_u64()
        .unwrap_or(start.day() as u64)
        .clamp(1, 31) as u32;
    let new_completed = rule.completed_count.saturating_add(1);
    if let Some(max) = rule.max_count {
        if new_completed >= max {
            return Ok(None);
        }
    }
    let candidate = if rule.mode == "after_completion" {
        let base_anchor = today.day();
        step_scheduled(today, base_anchor, &rule).ok_or(())?
    } else {
        // User rule 3A: one completion closes all missed backlog; next is strictly after today
        // (or strictly after start if completed early).
        let cutoff = today.max(start);
        let mut cur = start;
        let mut guard = 0u32;
        if rule.freq == "daily" {
            let step = rule.interval.max(1) as i64;
            let k = ((cutoff - start).num_days() / step + 1).max(1);
            start
                .checked_add_days(Days::new((k * step) as u64))
                .ok_or(())?
        } else if rule.freq == "weekly" && rule.by_weekday.is_empty() {
            let step = rule.interval.max(1) as i64 * 7;
            let k = ((cutoff - start).num_days() / step + 1).max(1);
            start
                .checked_add_days(Days::new((k * step) as u64))
                .ok_or(())?
        } else {
            while cur <= cutoff {
                guard += 1;
                if guard > 20_000 {
                    return Err(());
                }
                cur = step_scheduled(cur, anchor, &rule).ok_or(())?;
            }
            cur
        }
    };
    if let Some(end) = rule
        .end_date
        .as_deref()
        .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
    {
        if candidate > end {
            return Ok(None);
        }
    }
    Ok(Some(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn month_end_and_backlog() {
        let feb = json!({"day":"2026-02-28","repeat":"monthly","daily":true,"anchorDay":31});
        assert_eq!(
            next_after_completion(&feb, "2026-03-20".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2026-03-31"
        );
        let weekly = json!({"day":"2026-12-01","repeat":"weekly","daily":true});
        assert_eq!(missed(&weekly, "2026-12-09".parse().unwrap()), Some(2));
        let daily = json!({"day":"2026-12-14","daily":true});
        assert_eq!(missed(&daily, "2026-12-21".parse().unwrap()), Some(7));
        assert_eq!(
            next_after_completion(&daily, "2026-12-21".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2026-12-22"
        );
    }

    #[test]
    fn custom_interval_weekdays_and_after_completion() {
        let mwf = json!({
            "day": "2026-12-14",
            "daily": true,
            "recurrence": {"mode": "scheduled", "freq": "weekly", "interval": 1, "byWeekday": ["MO","WE","FR"]}
        });
        // Mon Dec 14, Wed Dec 16, Fri Dec 18 are strictly before Mon Dec 21 => 3 missed
        assert_eq!(missed(&mwf, "2026-12-21".parse().unwrap()), Some(3));
        // Completing on Mon Dec 21 advances to Wed Dec 23
        assert_eq!(
            next_after_completion(&mwf, "2026-12-21".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2026-12-23"
        );

        let after = json!({
            "day": "2026-12-10",
            "daily": true,
            "recurrence": {"mode": "after_completion", "freq": "daily", "interval": 5}
        });
        assert_eq!(missed(&after, "2026-12-21".parse().unwrap()), Some(1));
        assert_eq!(
            next_after_completion(&after, "2026-12-21".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2026-12-26"
        );
    }

    #[test]
    fn monthly_last_day_nth_weekday_and_limits() {
        let last = json!({
            "day": "2026-01-31",
            "daily": true,
            "recurrence": {"mode": "scheduled", "freq": "monthly", "interval": 1, "monthlyMode": "last_day"}
        });
        assert_eq!(
            next_after_completion(&last, "2026-01-31".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2026-02-28"
        );

        let first_mon = json!({
            "day": "2026-12-07",
            "daily": true,
            "recurrence": {"mode": "scheduled", "freq": "monthly", "interval": 1, "monthlyMode": "nth_weekday", "nth": 1, "weekday": "MO"}
        });
        assert_eq!(
            next_after_completion(&first_mon, "2026-12-07".parse().unwrap())
                .unwrap()
                .unwrap()
                .to_string(),
            "2027-01-04"
        );

        let capped = json!({
            "day": "2026-12-20",
            "daily": true,
            "recurrence": {"mode": "scheduled", "freq": "daily", "interval": 1, "maxCount": 2, "completedCount": 1}
        });
        assert_eq!(
            next_after_completion(&capped, "2026-12-21".parse().unwrap()).unwrap(),
            None
        );

        let ended = json!({
            "day": "2026-12-20",
            "daily": true,
            "recurrence": {"mode": "scheduled", "freq": "daily", "interval": 1, "endDate": "2026-12-21"}
        });
        assert_eq!(
            next_after_completion(&ended, "2026-12-21".parse().unwrap()).unwrap(),
            None
        );
    }

    #[test]
    fn golden_examples_match() {
        let raw = include_str!("../docs/examples.json");
        let doc: Value = serde_json::from_str(raw).unwrap();
        for case in doc["recurrence"].as_array().unwrap() {
            let today: NaiveDate = case["today"].as_str().unwrap().parse().unwrap();
            let exp_missed = case["missed"].as_u64().unwrap() as u32;
            let exp_next = case["next"].as_str().map(str::to_owned);
            assert_eq!(
                missed(&case["task"], today),
                Some(exp_missed),
                "missed mismatch for {}",
                case["name"]
            );
            assert_eq!(
                next_after_completion(&case["task"], today)
                    .unwrap()
                    .map(|d| d.to_string()),
                exp_next,
                "next mismatch for {}",
                case["name"]
            );
        }
    }
}
