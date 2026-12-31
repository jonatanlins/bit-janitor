use chrono::{DateTime, TimeDelta, Utc};
use std::fs::{self, File};
use std::path::Path;

pub fn write_sized_file(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, vec![b'x'; size]).expect("write file");
}

/// Scan time that makes files created by a test look `days` old. The clock moves instead of the
/// files because their ctime, which `system_temp` honors, cannot be backdated.
pub fn days_from_now(days: i64) -> DateTime<Utc> {
    Utc::now() + TimeDelta::days(days)
}

pub fn set_modified(path: &Path, when: DateTime<Utc>) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(when.into())
        .unwrap();
}
