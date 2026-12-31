use crate::core::error::CleanerError;
use crate::core::schedule::*;
use crate::core::types::OptInKind;
use chrono::{
    FixedOffset, LocalResult, NaiveDate, NaiveDateTime, Offset, TimeDelta, TimeZone, Utc,
};

fn utc_offset(hours: i32) -> FixedOffset {
    FixedOffset::east_opt(hours * 3600).expect("valid offset")
}

fn dt(
    offset: FixedOffset,
    y: i32,
    m: u32,
    d: u32,
    hh: u32,
    mm: u32,
) -> chrono::DateTime<FixedOffset> {
    offset
        .with_ymd_and_hms(y, m, d, hh, mm, 0)
        .single()
        .expect("valid test datetime")
}

fn base_config(
    offset: FixedOffset,
    anchor: (i32, u32, u32),
    updated: (i32, u32, u32, u32, u32),
) -> ScheduleConfig {
    ScheduleConfig {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        time: TimeOfDay::new(3, 0).unwrap(),
        weekday: Weekday::Sun,
        day_of_month: 1,
        profile: ScheduleProfile::Safe,
        retention: Default::default(),
        excluded_modules: Vec::new(),
        opt_ins: Vec::new(),
        instance_id: String::new(),
        cadence_generation: 0,
        anchor_date: NaiveDate::from_ymd_opt(anchor.0, anchor.1, anchor.2).unwrap(),
        last_scheduled_run_at: None,
        updated_at: dt(
            offset, updated.0, updated.1, updated.2, updated.3, updated.4,
        )
        .with_timezone(&Utc),
    }
}

#[test]
fn frequency_weekday_time_and_profile_cli_roundtrips() {
    for freq in ScheduleFrequency::all() {
        assert_eq!(
            ScheduleFrequency::from_cli_name(freq.cli_name()),
            Some(*freq)
        );
        assert!(!freq.label().is_empty());
        assert!(!freq.short_label().is_empty());
    }
    assert_eq!(
        ScheduleFrequency::from_cli_name("every_2_days"),
        Some(ScheduleFrequency::Every2Days)
    );
    assert_eq!(
        ScheduleFrequency::from_cli_name("3d"),
        Some(ScheduleFrequency::Every3Days)
    );
    assert_eq!(ScheduleFrequency::from_cli_name("hourly"), None);
    assert_eq!(ScheduleFrequency::Daily.interval_days(), None);
    assert_eq!(ScheduleFrequency::Every2Days.interval_days(), Some(2));
    assert_eq!(ScheduleFrequency::Every3Days.interval_days(), Some(3));

    for wd in Weekday::all() {
        assert_eq!(Weekday::from_cli_name(wd.cli_name()), Some(*wd));
        assert_eq!(Weekday::from_cli_name(wd.full_label()), Some(*wd));
        assert_eq!(Weekday::from_chrono(wd.to_chrono()), *wd);
        assert_eq!(wd.cron_number(), wd.launchd_number());
    }
    assert_eq!(Weekday::Sun.cron_number(), 0);
    assert_eq!(Weekday::Mon.cron_number(), 1);
    assert_eq!(Weekday::Sat.cron_number(), 6);
    assert_eq!(Weekday::Sun.systemd_name(), "Sun");

    for profile in ScheduleProfile::all() {
        assert_eq!(
            ScheduleProfile::from_cli_name(profile.cli_name()),
            Some(*profile)
        );
        assert!(!profile.description().is_empty());
    }
    assert_eq!(ScheduleProfile::from_cli_name("unknown"), None);

    assert_eq!(
        TimeOfDay::parse_hh_mm("03:05").unwrap(),
        TimeOfDay { hour: 3, minute: 5 }
    );
    assert_eq!(
        TimeOfDay::parse_hh_mm("9:00").unwrap().format_hh_mm(),
        "09:00"
    );
    assert_eq!(
        TimeOfDay::parse_hh_mm("23:59").unwrap().to_string(),
        "23:59"
    );
    assert!(TimeOfDay::parse_hh_mm("24:00").is_err());
    assert!(TimeOfDay::parse_hh_mm("12:60").is_err());
    assert!(TimeOfDay::parse_hh_mm("12:5").is_err());
    assert!(TimeOfDay::parse_hh_mm("nope").is_err());
}

#[test]
fn config_validation_and_normalization_enforce_strict_invariants() {
    let mut cfg = base_config(utc_offset(0), (2026, 12, 29), (2026, 12, 29, 14, 0));
    cfg.excluded_modules = vec![
        " trash ".to_string(),
        "dev_caches".to_string(),
        "trash".to_string(),
    ];
    cfg.opt_ins = vec![
        OptInKind::NixStoreOptimise,
        OptInKind::ContainerVolumes,
        OptInKind::NixStoreOptimise,
    ];
    cfg.normalize();
    assert_eq!(cfg.excluded_modules, vec!["dev_caches", "trash"]);
    assert_eq!(
        cfg.opt_ins,
        vec![OptInKind::ContainerVolumes, OptInKind::NixStoreOptimise]
    );
    assert!(cfg.validate().is_ok());

    let mut bad_instance = cfg.clone();
    bad_instance.instance_id = "bad\nid".to_string();
    assert!(matches!(
        bad_instance.validate(),
        Err(CleanerError::InvalidConfig(_))
    ));

    let mut bad_schema = cfg.clone();
    bad_schema.schema_version = 99;
    assert!(matches!(
        bad_schema.validate(),
        Err(CleanerError::InvalidConfig(_))
    ));

    let mut bad_hour = cfg.clone();
    bad_hour.time.hour = 24;
    assert!(matches!(
        bad_hour.validate(),
        Err(CleanerError::InvalidConfig(_))
    ));

    let mut bad_min = cfg.clone();
    bad_min.time.minute = 60;
    assert!(matches!(
        bad_min.validate(),
        Err(CleanerError::InvalidConfig(_))
    ));

    for invalid_day in [0, 29, 31] {
        let mut bad_day = cfg.clone();
        bad_day.day_of_month = invalid_day;
        assert!(matches!(
            bad_day.validate(),
            Err(CleanerError::InvalidConfig(_))
        ));
    }

    let mut empty_excl = cfg.clone();
    empty_excl.excluded_modules.push("   ".to_string());
    assert!(matches!(
        empty_excl.validate(),
        Err(CleanerError::InvalidConfig(_))
    ));

    for root_opt in [
        OptInKind::DnfAutoremove,
        OptInKind::PacmanOrphans,
        OptInKind::ApfsSnapshots,
        OptInKind::OstreeRollback,
    ] {
        let mut bad_opt = cfg.clone();
        bad_opt.opt_ins = vec![root_opt];
        assert!(matches!(
            bad_opt.validate(),
            Err(CleanerError::InvalidConfig(_))
        ));
    }
}

#[test]
fn cadence_summary_formats_every_frequency() {
    let mut cfg = base_config(utc_offset(0), (2026, 12, 29), (2026, 12, 29, 14, 0));
    cfg.frequency = ScheduleFrequency::Daily;
    assert_eq!(cfg.cadence_summary(), "Daily at 03:00");
    cfg.frequency = ScheduleFrequency::Every2Days;
    assert_eq!(cfg.cadence_summary(), "Every 2 days at 03:00");
    cfg.frequency = ScheduleFrequency::Every3Days;
    assert_eq!(cfg.cadence_summary(), "Every 3 days at 03:00");
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Wed;
    assert_eq!(cfg.cadence_summary(), "Wednesdays at 03:00");
    cfg.frequency = ScheduleFrequency::Monthly;
    cfg.day_of_month = 15;
    assert_eq!(cfg.cadence_summary(), "Day 15 of each month at 03:00");
}

#[test]
fn compute_next_run_handles_disabled_daily_weekly_and_monthly() {
    let tz = utc_offset(-3);
    let mut cfg = base_config(tz, (2026, 12, 29), (2026, 12, 29, 14, 0));

    // Disabled -> None
    cfg.enabled = false;
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 1, 0)),
        None
    );
    assert!(!is_due_in_tz(&cfg, dt(tz, 2026, 12, 29, 3, 0)));

    // Daily before & after target time
    cfg.enabled = true;
    cfg.frequency = ScheduleFrequency::Daily;
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 1, 30)),
        Some(dt(tz, 2026, 12, 29, 3, 0).with_timezone(&Utc))
    );
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 3, 0)),
        Some(dt(tz, 2026, 12, 30, 3, 0).with_timezone(&Utc))
    );

    // Weekly: 2026-12-29 is Tuesday
    cfg.frequency = ScheduleFrequency::Weekly;
    cfg.weekday = Weekday::Tue;
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 2, 0)),
        Some(dt(tz, 2026, 12, 29, 3, 0).with_timezone(&Utc))
    );
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 4, 0)),
        Some(dt(tz, 2027, 1, 5, 3, 0).with_timezone(&Utc))
    );
    cfg.weekday = Weekday::Sun;
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 14, 0)),
        Some(dt(tz, 2027, 1, 3, 3, 0).with_timezone(&Utc))
    );

    // Monthly: same month future, same month past, and Dec -> Jan year wrap
    cfg.frequency = ScheduleFrequency::Monthly;
    cfg.day_of_month = 15;
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 11, 10, 12, 0)),
        Some(dt(tz, 2026, 11, 15, 3, 0).with_timezone(&Utc))
    );
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 11, 15, 3, 1)),
        Some(dt(tz, 2026, 12, 15, 3, 0).with_timezone(&Utc))
    );
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 20, 12, 0)),
        Some(dt(tz, 2027, 1, 15, 3, 0).with_timezone(&Utc))
    );
}

#[test]
fn every_2_and_3_days_are_drift_free_and_handle_sleep_catchup() {
    let tz = utc_offset(-3);
    // Saved Dec 29 14:00 (after 03:00) -> anchor_date is first due date Dec 31
    let mut cfg = base_config(tz, (2026, 12, 31), (2026, 12, 29, 14, 0));
    cfg.frequency = ScheduleFrequency::Every2Days;

    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 29, 14, 0)),
        Some(dt(tz, 2026, 12, 31, 3, 0).with_timezone(&Utc))
    );
    assert!(!is_due_in_tz(&cfg, dt(tz, 2026, 12, 30, 3, 2)));
    assert!(is_due_in_tz(&cfg, dt(tz, 2026, 12, 31, 2, 56))); // within 5m early tolerance
    assert!(is_due_in_tz(&cfg, dt(tz, 2026, 12, 31, 3, 4))); // after RandomizedDelaySec=5m

    // After Dec 31 run completes, next due is Jan 2 03:00
    cfg.last_scheduled_run_at = Some(dt(tz, 2026, 12, 31, 3, 4).with_timezone(&Utc));
    cfg.anchor_date = NaiveDate::from_ymd_opt(2026, 12, 31).unwrap();
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2026, 12, 31, 3, 5)),
        Some(dt(tz, 2027, 1, 2, 3, 0).with_timezone(&Utc))
    );
    assert!(!is_due_in_tz(&cfg, dt(tz, 2027, 1, 1, 3, 0)));
    assert!(is_due_in_tz(&cfg, dt(tz, 2027, 1, 2, 3, 0)));

    // Laptop asleep across Jan 2 -> overdue on Jan 3 10:00 -> still due!
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2027, 1, 3, 10, 0)),
        Some(dt(tz, 2027, 1, 2, 3, 0).with_timezone(&Utc))
    );
    assert!(is_due_in_tz(&cfg, dt(tz, 2027, 1, 3, 10, 0)));

    // Re-anchoring to Every3Days on Jan 4 12:00 clears last_scheduled_run_at and sets first due Jan 7
    cfg.frequency = ScheduleFrequency::Every3Days;
    cfg.last_scheduled_run_at = None;
    cfg.anchor_date = NaiveDate::from_ymd_opt(2027, 1, 7).unwrap();
    cfg.updated_at = dt(tz, 2027, 1, 4, 12, 0).with_timezone(&Utc);
    assert_eq!(
        compute_next_run_in_tz(&cfg, dt(tz, 2027, 1, 4, 12, 0)),
        Some(dt(tz, 2027, 1, 7, 3, 0).with_timezone(&Utc))
    );
    assert!(!is_due_in_tz(&cfg, dt(tz, 2027, 1, 6, 3, 0)));
    assert!(is_due_in_tz(&cfg, dt(tz, 2027, 1, 7, 3, 2)));

    // Saved BEFORE 03:00 on Feb 10 -> anchor_date is Feb 10 -> due that very morning at 03:00
    let mut early_cfg = ScheduleConfig {
        frequency: ScheduleFrequency::Every2Days,
        ..base_config(tz, (2027, 2, 10), (2027, 2, 10, 1, 0))
    };
    assert_eq!(
        compute_next_run_in_tz(&early_cfg, dt(tz, 2027, 2, 10, 1, 0)),
        Some(dt(tz, 2027, 2, 10, 3, 0).with_timezone(&Utc))
    );
    assert!(!is_due_in_tz(&early_cfg, dt(tz, 2027, 2, 10, 2, 50)));
    assert!(is_due_in_tz(&early_cfg, dt(tz, 2027, 2, 10, 3, 3)));

    // Non-cadence edit at 09:00 updates `updated_at` past 03:00, but overdue first slot remains due!
    early_cfg.updated_at = dt(tz, 2027, 2, 10, 9, 0).with_timezone(&Utc);
    assert_eq!(
        compute_next_run_in_tz(&early_cfg, dt(tz, 2027, 2, 10, 9, 0)),
        Some(dt(tz, 2027, 2, 10, 3, 0).with_timezone(&Utc))
    );
    assert!(is_due_in_tz(&early_cfg, dt(tz, 2027, 2, 10, 9, 0)));
}

#[test]
fn dedup_window_prevents_rapid_duplicate_scheduled_runs() {
    let tz = utc_offset(0);
    let mut cfg = base_config(tz, (2026, 12, 29), (2026, 12, 29, 0, 0));
    cfg.frequency = ScheduleFrequency::Daily;
    let ran_at = dt(tz, 2026, 12, 29, 3, 0);
    cfg.last_scheduled_run_at = Some(ran_at.with_timezone(&Utc));

    assert!(!is_due_in_tz(&cfg, ran_at + TimeDelta::minutes(5)));
    assert!(!is_due_in_tz(&cfg, ran_at + TimeDelta::minutes(9)));
    assert!(is_due_in_tz(&cfg, ran_at + TimeDelta::minutes(10)));
}

/// Synthetic timezone modeling both a spring-forward gap (02:00..03:00 nonexistent)
/// and a fall-back ambiguity (01:00..02:00 repeated) to test DST handling deterministically.
#[derive(Clone, Copy)]
struct SyntheticDstTz;

impl TimeZone for SyntheticDstTz {
    type Offset = FixedOffset;

    fn from_offset(offset: &Self::Offset) -> Self {
        let _ = offset;
        Self
    }

    fn offset_from_local_date(&self, _local: &NaiveDate) -> LocalResult<Self::Offset> {
        LocalResult::Single(utc_offset(0))
    }

    fn offset_from_local_datetime(&self, local: &NaiveDateTime) -> LocalResult<Self::Offset> {
        let spring = NaiveDate::from_ymd_opt(2026, 3, 8).unwrap();
        let fall = NaiveDate::from_ymd_opt(2026, 11, 1).unwrap();
        let mins = local
            .time()
            .signed_duration_since(chrono::NaiveTime::MIN)
            .num_minutes();
        if local.date() == spring && (120..180).contains(&mins) {
            return LocalResult::None;
        }
        if local.date() == fall && (60..120).contains(&mins) {
            return LocalResult::Ambiguous(utc_offset(-4), utc_offset(-5));
        }
        if local.date() >= spring && local.date() < fall {
            LocalResult::Single(utc_offset(-4))
        } else {
            LocalResult::Single(utc_offset(-5))
        }
    }

    fn offset_from_utc_date(&self, _utc: &NaiveDate) -> Self::Offset {
        utc_offset(-5)
    }

    fn offset_from_utc_datetime(&self, _utc: &NaiveDateTime) -> Self::Offset {
        utc_offset(-5)
    }
}

#[test]
fn local_datetime_on_handles_dst_gap_and_fall_back_without_panicking() {
    let spring_day = NaiveDate::from_ymd_opt(2026, 3, 8).unwrap();
    let resolved_gap =
        local_datetime_on(&SyntheticDstTz, spring_day, TimeOfDay::new(2, 30).unwrap());
    assert_eq!(resolved_gap.date_naive(), spring_day);
    assert_eq!(
        resolved_gap.time(),
        chrono::NaiveTime::from_hms_opt(3, 0, 0).unwrap()
    );
    assert_eq!(resolved_gap.offset().fix(), utc_offset(-4));

    let fall_day = NaiveDate::from_ymd_opt(2026, 11, 1).unwrap();
    let resolved_ambig =
        local_datetime_on(&SyntheticDstTz, fall_day, TimeOfDay::new(1, 30).unwrap());
    assert_eq!(resolved_ambig.offset().fix(), utc_offset(-4));
}

#[test]
fn local_datetime_on_clamps_unvalidated_time_without_panicking() {
    let tz = utc_offset(0);
    let day = NaiveDate::from_ymd_opt(2026, 12, 29).unwrap();
    let clamped = local_datetime_on(
        &tz,
        day,
        TimeOfDay {
            hour: 99,
            minute: 99,
        },
    );
    assert_eq!(clamped.date_naive(), day);
    assert_eq!(
        clamped.time(),
        chrono::NaiveTime::from_hms_opt(23, 59, 0).unwrap()
    );
}

#[test]
fn schedule_config_deserializes_legacy_json_without_instance_id() {
    let raw = r#"{
        "schema_version": 1,
        "enabled": true,
        "frequency": "daily",
        "time": { "hour": 4, "minute": 0 },
        "weekday": "sun",
        "day_of_month": 1,
        "profile": "safe",
        "retention": {},
        "excluded_modules": [],
        "opt_ins": [],
        "cadence_generation": 1,
        "anchor_date": "2026-12-29",
        "updated_at": "2026-12-29T00:00:00Z"
    }"#;
    let parsed: ScheduleConfig = serde_json::from_str(raw).expect("legacy config parses");
    assert_eq!(parsed.instance_id, "");
    assert!(parsed.validate().is_ok());

    let serialized = serde_json::to_string(&parsed).unwrap();
    assert!(!serialized.contains("instance_id"));
}
