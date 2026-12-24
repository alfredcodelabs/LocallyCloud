//! A rootless Linux user namespace with the host caller at guest ID zero.
use std::fs;
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct IdRange {
    #[serde(rename = "containerID")]
    container_id: u32,
    #[serde(rename = "hostID")]
    host_id: u32,
    size: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct GuestIdMappings {
    pub(crate) uid: [IdRange; 2],
    pub(crate) gid: [IdRange; 2],
}

impl GuestIdMappings {
    /// Read the maps installed by the kernel in the private image worker.
    pub fn current() -> io::Result<Self> {
        // SAFETY: querying the effective IDs has no preconditions.
        if unsafe { libc::geteuid() != 0 || libc::getegid() != 0 } {
            return Err(invalid_map());
        }
        Ok(Self {
            uid: parse(&fs::read_to_string("/proc/self/uid_map")?)?,
            gid: parse(&fs::read_to_string("/proc/self/gid_map")?)?,
        })
    }

    pub(crate) fn validate_for_host(self) -> io::Result<()> {
        // SAFETY: querying the effective IDs has no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        validate_ranges(&self.uid, uid)?;
        validate_ranges(&self.gid, gid)
    }
}

fn invalid_map() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid delegated OCI ID map")
}

fn parse(raw: &str) -> io::Result<[IdRange; 2]> {
    let row = |line: &str| -> io::Result<IdRange> {
        let mut fields = line.split_whitespace();
        let mut field = || {
            fields
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or_else(invalid_map)
        };
        let range = IdRange {
            container_id: field()?,
            host_id: field()?,
            size: field()?,
        };
        if fields.next().is_some() {
            return Err(invalid_map());
        }
        Ok(range)
    };
    let mut rows = raw.lines();
    let root = row(rows.next().ok_or_else(invalid_map)?)?;
    let subordinate = row(rows.next().ok_or_else(invalid_map)?)?;
    if rows.next().is_some() {
        return Err(invalid_map());
    }
    let ranges = [root, subordinate];
    validate_ranges(&ranges, root.host_id)?;
    Ok(ranges)
}

fn validate_ranges([root, subordinate]: &[IdRange; 2], host_id: u32) -> io::Result<()> {
    let end = subordinate
        .host_id
        .checked_add(subordinate.size)
        .ok_or_else(invalid_map)?;
    if host_id == 0
        || root.host_id != host_id
        || root.container_id != 0
        || root.size != 1
        || subordinate.container_id != 1
        || subordinate.host_id == 0
        || subordinate.size == 0
        || subordinate.size == u32::MAX
        || (subordinate.host_id..end).contains(&host_id)
    {
        return Err(invalid_map());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_maps_exclude_other_host_credentials_and_invalid_id_ranges() {
        let valid = parse("0 1000 1\n1 100000 65536\n").unwrap();
        assert_eq!(
            serde_json::to_value(valid).unwrap(),
            serde_json::json!([
                {"containerID": 0, "hostID": 1000, "size": 1},
                {"containerID": 1, "hostID": 100000, "size": 65536},
            ])
        );
        assert!(validate_ranges(&valid, 1000).is_ok());
        assert!(validate_ranges(&valid, 1001).is_err());
        for invalid in [
            "0 0 1\n1 100000 65536\n",
            "0 1000 1\n1 0 65536\n",
            "0 1000 1\n1 999 5\n",
            "0 1000 1\n1 4294967294 3\n",
            "0 1000 1\n1 100000 0\n",
            "0 1000 1\n2 100000 65536\n",
            "0 1000 1\n",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }
}
