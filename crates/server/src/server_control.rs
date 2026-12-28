//! Per-user shutdown channel, scoped to the canonical state database path.

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_REQUEST: u8 = 1;
const STOP_COMPLETE: u8 = 2;

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

async fn socket_address(state_path: &Path) -> io::Result<OsString> {
    let state_path = tokio::fs::canonicalize(state_path).await?;
    let hash = Sha256::digest(state_path.as_os_str().as_bytes());
    // Tokio treats a leading NUL as a Linux abstract socket address.
    Ok(OsString::from_vec(
        format!("\0locallycloud-control-{}-{hash:x}", uid()).into_bytes(),
    ))
}

pub(crate) async fn listen(state_path: &Path) -> io::Result<UnixListener> {
    UnixListener::bind(socket_address(state_path).await?)
}

pub(crate) async fn wait_for_stop(listener: UnixListener) -> io::Result<UnixStream> {
    loop {
        let (mut peer, _) = listener.accept().await?;
        if !peer
            .peer_cred()
            .is_ok_and(|credentials| credentials.uid() == uid())
        {
            continue;
        }
        if matches!(
            timeout(REQUEST_TIMEOUT, peer.read_u8()).await,
            Ok(Ok(STOP_REQUEST))
        ) {
            return Ok(peer);
        }
    }
}

pub(crate) fn acknowledge(mut peer: std::os::unix::net::UnixStream) -> io::Result<()> {
    // The control socket has sent no data yet, so the one-byte reply fits in its buffer.
    peer.write_all(&[STOP_COMPLETE])
}

/// Return false when the selected instance is already stopped.
pub(crate) async fn stop(state_path: &Path) -> io::Result<bool> {
    let address = match socket_address(state_path).await {
        Ok(address) => address,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    timeout(SHUTDOWN_TIMEOUT, async {
        let mut peer = match UnixStream::connect(address).await {
            Ok(peer) => peer,
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return Ok(false),
            Err(error) => return Err(error),
        };
        if peer.peer_cred()?.uid() != uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control socket belongs to another user",
            ));
        }
        peer.write_u8(STOP_REQUEST).await?;
        match peer.read_u8().await? {
            STOP_COMPLETE => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected shutdown response",
            )),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server did not confirm shutdown"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_uses_canonical_state_path_and_requires_confirmation() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-control-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir(&root).await.unwrap();
        let state = root.join("running.sqlite3");
        let other_state = root.join("other.sqlite3");
        for path in [&state, &other_state] {
            tokio::fs::write(path, []).await.unwrap();
        }
        let listener = listen(&state).await.unwrap();
        assert!(!stop(&other_state).await.unwrap());

        let alias = root.join(".").join("running.sqlite3");
        let caller = tokio::spawn(async move { stop(&alias).await });
        let peer = timeout(REQUEST_TIMEOUT, wait_for_stop(listener))
            .await
            .unwrap()
            .unwrap();
        assert!(!caller.is_finished());
        acknowledge(peer.into_std().unwrap()).unwrap();
        assert!(caller.await.unwrap().unwrap());
        assert!(!stop(&state).await.unwrap());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
