use super::model::{ScheduleConfig, ScheduleFrequency, TimeOfDay};
use chrono::{DateTime, Datelike, Days, Local, LocalResult, NaiveDate, TimeDelta, TimeZone, Utc};

/// Early-fire tolerance (in minutes) when checking whether a multi-day scheduled slot is due.
pub const DUE_EARLY_TOLERANCE_MINUTES: i64 = 5;

/// Deduplication window (in minutes) preventing duplicate scheduled runs shortly after completion.
pub const SCHEDULED_DEDUP_WINDOW_MINUTES: i64 = 10;

/// Resolves `(date, time)` in timezone `tz` without panicking on DST transitions.
///
/// - On ambiguous fall-back times, chooses the earliest instant.
/// - On nonexistent spring-forward gap times, advances minute-by-minute up to 3 hours to pick
///   the first valid local time immediately following the transition.
pub fn local_datetime_on<Tz: TimeZone>(tz: &Tz, date: NaiveDate, time: TimeOfDay) -> DateTime<Tz> {
    let hour = u32::from(time.hour.min(23));
    let minute = u32::from(time.minute.min(59));
    let naive = date
        .and_hms_opt(hour, minute, 0)
        .unwrap_or_else(|| date.and_time(chrono::NaiveTime::MIN));

    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt,
        LocalResult::Ambiguous(earliest, _) => earliest,
        LocalResult::None => resolve_dst_gap(tz, naive),
    }
}

fn resolve_dst_gap<Tz: TimeZone>(tz: &Tz, naive: chrono::NaiveDateTime) -> DateTime<Tz> {
    for offset_mins in 1..=180 {
        let shifted = naive + TimeDelta::minutes(offset_mins);
        match tz.from_local_datetime(&shifted) {
            LocalResult::Single(dt) => return dt,
            LocalResult::Ambiguous(earliest, _) => return earliest,
            LocalResult::None => {}
        }
    }
    tz.from_utc_datetime(&naive)
}

/// Computes the next scheduled run timestamp in UTC relative to `now` in an arbitrary timezone `Tz`.
///
/// Returns `None` when `!config.enabled`. For `Every2Days` / `Every3Days`, if a scheduled slot
/// is already overdue (e.g., machine was asleep across the scheduled window), returns that
/// overdue slot timestamp so callers can display `"overdue"` / `"due now"` and trigger catch-up.
pub fn compute_next_run_in_tz<Tz: TimeZone>(
    config: &ScheduleConfig,
    now: DateTime<Tz>,
) -> Option<DateTime<Utc>> {
    if !config.enabled {
        return None;
    }

    let next_local = match config.frequency {
        ScheduleFrequency::Daily => next_daily(&now, config.time),
        ScheduleFrequency::Every2Days => next_interval_days(config, &now, 2),
        ScheduleFrequency::Every3Days => next_interval_days(config, &now, 3),
        ScheduleFrequency::Weekly => next_weekly(&now, config.weekday.to_chrono(), config.time),
        ScheduleFrequency::Monthly => next_monthly(&now, config.day_of_month, config.time),
    };
    Some(next_local.with_timezone(&Utc))
}

/// Computes the next scheduled run timestamp in UTC relative to local wall-clock `now`.
pub fn compute_next_run(config: &ScheduleConfig, now: DateTime<Local>) -> Option<DateTime<Utc>> {
    compute_next_run_in_tz(config, now)
}

/// Returns `true` when an OS-triggered scheduled run should execute at `now` in timezone `Tz`.
pub fn is_due_in_tz<Tz: TimeZone>(config: &ScheduleConfig, now: DateTime<Tz>) -> bool {
    if !config.enabled {
        return false;
    }
    let now_utc = now.with_timezone(&Utc);
    if in_dedup_window(config.last_scheduled_run_at, now_utc) {
        return false;
    }
    match config.frequency {
        ScheduleFrequency::Daily | ScheduleFrequency::Weekly | ScheduleFrequency::Monthly => true,
        ScheduleFrequency::Every2Days | ScheduleFrequency::Every3Days => {
            let Some(due_utc) = compute_next_run_in_tz(config, now) else {
                return false;
            };
            due_utc <= now_utc + TimeDelta::minutes(DUE_EARLY_TOLERANCE_MINUTES)
        }
    }
}

/// Returns `true` when an OS-triggered scheduled run should execute at local wall-clock `now`.
pub fn is_due(config: &ScheduleConfig, now: DateTime<Local>) -> bool {
    is_due_in_tz(config, now)
}

fn in_dedup_window(last_run: Option<DateTime<Utc>>, now_utc: DateTime<Utc>) -> bool {
    last_run.is_some_and(|last| {
        let elapsed = now_utc.signed_duration_since(last);
        elapsed >= TimeDelta::zero() && elapsed < TimeDelta::minutes(SCHEDULED_DEDUP_WINDOW_MINUTES)
    })
}

fn next_daily<Tz: TimeZone>(now: &DateTime<Tz>, time: TimeOfDay) -> DateTime<Tz> {
    let tz = now.timezone();
    let today = now.date_naive();
    let candidate = local_datetime_on(&tz, today, time);
    if candidate > *now {
        candidate
    } else {
        local_datetime_on(&tz, today + Days::new(1), time)
    }
}

fn next_interval_days<Tz: TimeZone>(
    config: &ScheduleConfig,
    now: &DateTime<Tz>,
    step_days: u64,
) -> DateTime<Tz> {
    let tz = now.timezone();
    let target_date = match config.last_scheduled_run_at {
        Some(last_utc) => last_utc.with_timezone(&tz).date_naive() + Days::new(step_days),
        None => config.anchor_date,
    };
    local_datetime_on(&tz, target_date, config.time)
}

fn next_weekly<Tz: TimeZone>(
    now: &DateTime<Tz>,
    target_weekday: chrono::Weekday,
    time: TimeOfDay,
) -> DateTime<Tz> {
    let tz = now.timezone();
    let today = now.date_naive();
    let delta_days = (i64::from(target_weekday.num_days_from_monday())
        - i64::from(today.weekday().num_days_from_monday()))
    .rem_euclid(7) as u64;
    let candidate = local_datetime_on(&tz, today + Days::new(delta_days), time);
    if candidate > *now {
        candidate
    } else {
        local_datetime_on(&tz, today + Days::new(delta_days + 7), time)
    }
}

fn next_monthly<Tz: TimeZone>(
    now: &DateTime<Tz>,
    day_of_month: u8,
    time: TimeOfDay,
) -> DateTime<Tz> {
    let tz = now.timezone();
    let today = now.date_naive();
    let day = u32::from(day_of_month.clamp(1, 28));
    let this_month = NaiveDate::from_ymd_opt(today.year(), today.month(), day).unwrap_or(today);
    let candidate = local_datetime_on(&tz, this_month, time);
    if candidate > *now {
        return candidate;
    }

    let (next_year, next_month) = if today.month() == 12 {
        (today.year() + 1, 1)
    } else {
        (today.year(), today.month() + 1)
    };
    let next_date =
        NaiveDate::from_ymd_opt(next_year, next_month, day).unwrap_or(today + Days::new(28));
    local_datetime_on(&tz, next_date, time)
}
