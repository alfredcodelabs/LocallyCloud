use std::collections::BTreeMap;
use std::io::{Cursor, Read};

pub(crate) const MAX_UPLOAD: usize = 16 * 1024 * 1024;
pub(crate) const MAX_RELEASE: usize = 32 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 1024;
const MAX_PATH: usize = 1024;

pub(crate) fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && !path.contains(['\\', '%', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

pub(crate) struct Archive;

impl Archive {
    pub(crate) fn read(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
        let files = Self::extract(bytes)?;
        if !files.contains_key("index.html") {
            return Err("ZIP must contain index.html at its root");
        }
        Ok(files)
    }

    pub(crate) fn extract(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
        let mut zip =
            zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "Invalid ZIP archive")?;
        if zip.is_empty() || zip.len() > MAX_FILES {
            return Err("ZIP entry count is outside the local limit");
        }
        let mut total = 0;
        let mut files = BTreeMap::new();
        for index in 0..zip.len() {
            let entry = zip.by_index(index).map_err(|_| "Invalid ZIP entry")?;
            let name = std::str::from_utf8(entry.name_raw()).map_err(|_| "Invalid ZIP path")?;
            if entry.enclosed_name().is_none() || !valid_path(name.trim_end_matches('/')) {
                return Err("Invalid ZIP path");
            }
            if entry.is_symlink() {
                return Err("ZIP links are unsupported");
            }
            if entry.is_dir() {
                continue;
            }
            let name = name.to_owned();
            let remaining = MAX_RELEASE - total;
            if entry.size() > remaining as u64 {
                return Err("ZIP expansion exceeds the local limit");
            }
            let mut data = Vec::new();
            entry
                .take(remaining as u64 + 1)
                .read_to_end(&mut data)
                .map_err(|_| "Invalid ZIP entry content")?;
            if data.len() > remaining {
                return Err("ZIP expansion exceeds the local limit");
            }
            total += data.len();
            if files.insert(name, data).is_some() {
                return Err("ZIP contains duplicate paths");
            }
        }
        Ok(files)
    }
}
