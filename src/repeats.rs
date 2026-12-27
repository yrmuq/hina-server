use chrono::{Datelike, Days, Months, NaiveDate, Weekday};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrdinalWeekday {
    /// -5..=-1 or 1..=5
    pub nth: i8,
    /// "MO".."SU"
    pub weekday: String,
}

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
    /// 1..=5 or -5..=-1 when monthly_mode == "nth_weekday"
    #[serde(default)]
    pub nth: Option<i8>,
    /// "MO".."SU" when monthly_mode == "nth_weekday"
    #[serde(default)]
    pub weekday: Option<String>,
    /// Optional multiple month days (1..=31 or -1 for last day) for monthly/yearly rules
    #[serde(default)]
    pub monthly_days: Vec<i8>,
    /// Optional multiple ordinal weekdays for monthly/yearly rules
    #[serde(default)]
    pub monthly_weekdays: Vec<OrdinalWeekday>,
    /// Optional months (1..=12) for yearly rules
    #[serde(default)]
    pub by_month: Vec<u8>,
    /// Optional inclusive end date YYYY-MM-DD
    #[serde(default)]
    pub end_date: Option<String>,
    /// Maximum scheduled slots, or completions in after-completion mode.
    #[serde(default)]
    pub max_count: Option<u32>,
    /// Completed count so far
    #[serde(default)]
    pub completed_count: u32,
    #[serde(default)]
    pub consumed_count: Option<u32>,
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
                if !matches!(rule.nth, Some(1..=5 | -5..=-1)) {
                    return false;
                }
                if rule.weekday.as_deref().and_then(parse_weekday).is_none() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if rule.monthly_days.len() > 32
        || !rule
            .monthly_days
            .iter()
            .all(|&d| d == -1 || (1..=31).contains(&d))
    {
        return false;
    }
    if rule.monthly_weekdays.len() > 35
        || !rule
            .monthly_weekdays
            .iter()
            .all(|ow| matches!(ow.nth, 1..=5 | -5..=-1) && parse_weekday(&ow.weekday).is_some())
    {
        return false;
    }
    if rule.by_month.len() > 12 || !rule.by_month.iter().all(|&m| (1..=12).contains(&m)) {
        return false;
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
            monthly_days: vec![],
            monthly_weekdays: vec![],
            by_month: vec![],
            end_date: None,
            max_count: None,
            consumed_count: None,
            completed_count: task["completedCount"].as_u64().unwrap_or(0) as u32,
        });
    }
    None
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let next = first.checked_add_months(Months::new(1))?;
    Some((next - first).num_days() as u32)
}

fn nth_weekday_of_month(year: i32, month: u32, weekday: Weekday, nth: i8) -> Option<NaiveDate> {
    let total = days_in_month(year, month)?;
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
    } else if nth < 0 {
        let last = NaiveDate::from_ymd_opt(year, month, total)?;
        let last_wd = last.weekday().num_days_from_monday() as i32;
        let target_wd = weekday.num_days_from_monday() as i32;
        let back = (last_wd - target_wd).rem_euclid(7) as u32;
        let shift = back + ((-nth - 1) as u32) * 7;
        if shift < total {
            NaiveDate::from_ymd_opt(year, month, total - shift)
        } else {
            None
        }
    } else {
        None
    }
}

fn dates_in_month(year: i32, month: u32, anchor: u32, rule: &RecurrenceRule) -> Vec<NaiveDate> {
    let Some(total) = days_in_month(year, month) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if !rule.monthly_days.is_empty() || !rule.monthly_weekdays.is_empty() {
        for &d in &rule.monthly_days {
            if d == -1 {
                if let Some(dt) = NaiveDate::from_ymd_opt(year, month, total) {
                    out.push(dt);
                }
            } else if d > 0 && (d as u32) <= total {
                if let Some(dt) = NaiveDate::from_ymd_opt(year, month, d as u32) {
                    out.push(dt);
                }
            }
        }
        for ow in &rule.monthly_weekdays {
            if let Some(wd) = parse_weekday(&ow.weekday) {
                if let Some(dt) = nth_weekday_of_month(year, month, wd, ow.nth) {
                    out.push(dt);
                }
            }
        }
    } else {
        match rule.monthly_mode.as_deref() {
            Some("last_day") => {
                if let Some(dt) = NaiveDate::from_ymd_opt(year, month, total) {
                    out.push(dt);
                }
            }
            Some("nth_weekday") => {
                if let (Some(wd), Some(n)) =
                    (rule.weekday.as_deref().and_then(parse_weekday), rule.nth)
                {
                    if let Some(dt) = nth_weekday_of_month(year, month, wd, n) {
                        out.push(dt);
                    }
                }
            }
            _ => {
                if let Some(dt) = NaiveDate::from_ymd_opt(year, month, anchor.min(total)) {
                    out.push(dt);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn add_month_rule(
    current: NaiveDate,
    months: u32,
    anchor: u32,
    rule: &RecurrenceRule,
) -> Option<NaiveDate> {
    if !rule.monthly_days.is_empty() || !rule.monthly_weekdays.is_empty() {
        if let Some(next_same) = dates_in_month(current.year(), current.month(), anchor, rule)
            .into_iter()
            .find(|&d| d > current)
        {
            return Some(next_same);
        }
    }
    let mut base = current.with_day(1)?;
    for _ in 0..24 {
        base = base.checked_add_months(Months::new(months))?;
        if let Some(first) = dates_in_month(base.year(), base.month(), anchor, rule)
            .into_iter()
            .next()
        {
            return Some(first);
        }
    }
    None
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
            if rule.by_month.is_empty()
                && rule.monthly_days.is_empty()
                && rule.monthly_weekdays.is_empty()
                && rule.monthly_mode.is_none()
            {
                let months = interval.checked_mul(12)?;
                let target = current
                    .with_day(1)?
                    .checked_add_months(Months::new(months))?;
                let last = days_in_month(target.year(), target.month())?;
                return target.with_day(anchor.min(last));
            }
            let mut months_list: Vec<u32> = if rule.by_month.is_empty() {
                vec![current.month()]
            } else {
                rule.by_month.iter().map(|&m| m as u32).collect()
            };
            months_list.sort_unstable();
            months_list.dedup();
            // First look later in the current year.
            for &m in &months_list {
                if m < current.month() {
                    continue;
                }
                if let Some(d) = dates_in_month(current.year(), m, anchor, rule)
                    .into_iter()
                    .find(|&dt| dt > current)
                {
                    return Some(d);
                }
            }
            let mut year = current.year();
            for _ in 0..8 {
                year = year.checked_add(interval as i32)?;
                for &m in &months_list {
                    if let Some(d) = dates_in_month(year, m, anchor, rule).into_iter().next() {
                        return Some(d);
                    }
                }
            }
            None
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

/// Return the next date and total slots consumed, including skipped dates.
pub fn advance(
    task: &Value,
    completed: chrono::NaiveDateTime,
) -> Result<Option<(NaiveDate, u32)>, ()> {
    let today = completed.date();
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
    let consumed = rule
        .consumed_count
        .unwrap_or(rule.completed_count)
        .max(rule.completed_count);
    let remaining = rule.max_count.map(|n| n.saturating_sub(consumed));
    if remaining.is_some_and(|n| n <= 1) {
        return Ok(None);
    }
    let (candidate, slots) = if rule.mode == "after_completion" {
        (step_scheduled(today, today.day(), &rule).ok_or(())?, 1)
    } else {
        // A future slot later today survives backlog completion. Always consume the selected slot.
        let later_today = task["time"]
            .as_str()
            .and_then(|t| chrono::NaiveTime::parse_from_str(t, "%H:%M").ok())
            .is_some_and(|t| t > completed.time());
        let cutoff = if later_today && today > start {
            today.pred_opt().ok_or(())?
        } else {
            today.max(start)
        };
        if rule.freq == "daily" || (rule.freq == "weekly" && rule.by_weekday.is_empty()) {
            let days = i64::from(rule.interval) * if rule.freq == "daily" { 1 } else { 7 };
            let n = (cutoff - start).num_days() / days + 1;
            (
                start
                    .checked_add_days(Days::new((n * days) as u64))
                    .ok_or(())?,
                n as u32,
            )
        } else {
            let mut cur = start;
            let mut n = 0u32;
            while cur <= cutoff {
                n += 1;
                if remaining.is_some_and(|limit| n >= limit) {
                    return Ok(None);
                }
                if n > 20_000 {
                    return Err(());
                }
                cur = step_scheduled(cur, anchor, &rule).ok_or(())?;
            }
            (cur, n)
        }
    };
    if remaining.is_some_and(|n| slots >= n) {
        return Ok(None);
    }
    if let Some(end) = rule
        .end_date
        .as_deref()
        .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
    {
        if candidate > end {
            return Ok(None);
        }
    }
    Ok(Some((candidate, consumed.saturating_add(slots))))
}

#[cfg(test)]
fn next_after_completion(task: &Value, today: NaiveDate) -> Result<Option<NaiveDate>, ()> {
    advance(task, today.and_hms_opt(23, 59, 59).unwrap()).map(|next| next.map(|(day, _)| day))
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
    fn scheduled_slots_and_completions_are_separate() {
        let when = "2026-12-21T09:00:00".parse().unwrap();
        let mut task =
            json!({"day":"2026-12-19","time":"10:00","recurrence":{"freq":"daily","maxCount":3}});
        assert_eq!(
            advance(&task, when),
            Ok(Some(("2026-12-21".parse().unwrap(), 2)))
        );
        assert_eq!(
            advance(&task, "2026-12-21T10:00:00".parse().unwrap()),
            Ok(None)
        );
        task["recurrence"]["mode"] = json!("after_completion");
        assert_eq!(
            advance(&task, when),
            Ok(Some(("2026-12-22".parse().unwrap(), 1)))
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
