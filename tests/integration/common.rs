use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

pub fn write_sized_file(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, vec![b'x'; size]).expect("write file");
}

pub fn set_file_age_days(path: &Path, days: u64) {
    let old_time = SystemTime::now() - Duration::from_secs(days * 24 * 3600);
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
}
