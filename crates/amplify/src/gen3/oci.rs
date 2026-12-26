use std::io;

use locallycloud_compute::youki::YoukiRuntime;
use tokio::sync::OnceCell;

/// Resolve a host runtime on demand. An unsuccessful probe leaves the cell empty
/// so installing the host tool can make the next operation succeed.
pub(super) async fn discover(
    runtime: &OnceCell<YoukiRuntime>,
    probe: impl FnOnce() -> Option<YoukiRuntime> + Send + 'static,
) -> io::Result<&YoukiRuntime> {
    runtime
        .get_or_try_init(|| async {
            tokio::task::spawn_blocking(probe)
                .await?
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "crun or youki is required"))
        })
        .await
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use super::*;

    #[tokio::test]
    async fn missing_oci_can_be_retried_and_concurrent_callers_share_the_runtime() {
        let runtime = OnceCell::new();
        assert!(runtime.get().is_none());
        let failure = discover(&runtime, || None).await.err().unwrap();
        assert_eq!(failure.kind(), io::ErrorKind::NotFound);
        assert!(runtime.get().is_none());

        let attempts = Arc::new(AtomicUsize::new(0));
        let probe = || {
            let attempts = attempts.clone();
            move || {
                attempts.fetch_add(1, Ordering::Relaxed);
                Some(YoukiRuntime::new("/fixture/crun"))
            }
        };
        let (first, second) =
            tokio::join!(discover(&runtime, probe()), discover(&runtime, probe()));

        assert!(std::ptr::eq(first.unwrap(), second.unwrap()));
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }
}
