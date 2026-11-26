//! `ComputeRuntime` trait and shared task types.
//!
//! Async start/stop/output operations over a [`TaskSpec`], surfacing failures as a typed
//! [`RuntimeError`] rather than terminating the process. See Requirement 13.

use async_trait::async_trait;
use std::collections::HashMap;

/// Non-root guest identity mapped to the current host user, without subordinate IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskUser {
    pub uid: u32,
    pub gid: u32,
}

/// Service-owned bind mount. Sources must be absolute, real paths owned by this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskMount {
    pub source: std::path::PathBuf,
    pub destination: std::path::PathBuf,
    pub read_only: bool,
}

/// Specification for a task to be executed by a [`ComputeRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSpec {
    /// Explicit service-owned data mounts; images cannot request host paths.
    pub mounts: Vec<TaskMount>,
    /// Optional non-root guest identity. None preserves the runtime default.
    pub user: Option<TaskUser>,
    /// Human-readable task name.
    pub name: String,
    /// Container image reference or rootfs path.
    pub image: String,
    /// Command to execute.
    pub command: Vec<String>,
    /// Absolute guest working directory. None keeps the runtime default.
    pub working_dir: Option<String>,
    /// Environment variables injected into the task.
    pub env: HashMap<String, String>,
    /// Memory limit in MB.
    pub memory_mb: u32,
    /// vCPU count, applied as the guest CPU quota.
    pub vcpu_count: u32,
}

/// Lifecycle state of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Running,
    Completed,
    Failed,
    Stopped,
}

/// Handle to a running or finished task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHandle {
    pub task_id: String,
    pub state: TaskState,
}

/// A typed compute failure. Operations return this instead of panicking (Req 13.7).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeError {
    #[error("task not found: {task_id}")]
    TaskNotFound { task_id: String },
    #[error("task already completed: {task_id}")]
    TaskAlreadyCompleted { task_id: String },
    #[error("OCI runtime not found: {binary}")]
    OciRuntimeNotFound { binary: String },
    #[error("task execution failed: {reason}")]
    ExecutionFailed { reason: String },
}

/// Incremental captured output. Cursors count original bytes, including evicted bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOutput {
    pub text: String,
    pub next_cursor: u64,
    pub dropped_bytes: u64,
}

/// Abstraction over a workload-execution backend.
#[async_trait]
pub trait ComputeRuntime: Send + Sync {
    /// Start a task. On success the returned handle is in [`TaskState::Running`].
    async fn start_task(&self, task_id: &str, spec: &TaskSpec) -> Result<TaskHandle, RuntimeError>;

    /// Start an isolated task that needs no guest-to-host listeners (for example initdb).
    async fn start_task_isolated(
        &self,
        _task_id: &str,
        _spec: &TaskSpec,
    ) -> Result<TaskHandle, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated tasks are unavailable for this backend".into(),
        })
    }

    /// Start a network-isolated task after binding guest-loopback listeners.
    /// Unsupported backends fail closed; callers operate the returned listeners
    /// as the only explicitly allowed paths back to host services.
    async fn start_task_isolated_with_loopback(
        &self,
        _task_id: &str,
        _spec: &TaskSpec,
        _ports: &[u16],
    ) -> Result<(TaskHandle, Vec<tokio::net::TcpListener>), RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated task loopback is unavailable for this backend".into(),
        })
    }

    /// Add a private IPv4 listener inside an already-running isolated task.
    async fn bind_isolated_private_tcp(
        &self,
        _task_id: &str,
        _address: std::net::Ipv4Addr,
        _port: u16,
    ) -> Result<tokio::net::TcpListener, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "private TCP is unavailable for this backend".into(),
        })
    }

    /// Capture outbound IPv4 TCP in a rootless network namespace.
    /// Includes private targets, resolved dynamically by the owning service.
    async fn bind_isolated_vpc_egress(
        &self,
        _task_id: &str,
    ) -> Result<tokio::net::TcpListener, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated VPC egress is unavailable for this backend".into(),
        })
    }

    /// Capture outbound IPv4 TCP in a rootless network namespace.
    /// The caller must check each original destination before forwarding.
    async fn bind_isolated_public_egress(
        &self,
        _task_id: &str,
        _private_addresses: &[std::net::Ipv4Addr],
    ) -> Result<tokio::net::TcpListener, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated public egress is unavailable for this backend".into(),
        })
    }

    /// Bind AmazonProvidedDNS in the isolated guest; host code answers only DNS packets.
    async fn bind_isolated_dns(
        &self,
        _task_id: &str,
    ) -> Result<(tokio::net::UdpSocket, tokio::net::TcpListener), RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated DNS is unavailable for this backend".into(),
        })
    }

    /// Bind a UDP socket on a guest-loopback address of the isolated guest, serviced by host
    /// code (for example the X-Ray daemon endpoint of a VPC Lambda environment).
    async fn bind_isolated_udp(
        &self,
        _task_id: &str,
        _address: std::net::Ipv4Addr,
        _port: u16,
    ) -> Result<tokio::net::UdpSocket, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "isolated UDP endpoints are unavailable for this backend".into(),
        })
    }

    /// Stop a running task. Returns [`RuntimeError::TaskNotFound`] for an identifier that
    /// was never started and [`RuntimeError::TaskAlreadyCompleted`] for one that already
    /// finished naturally (Req 13.4, 13.5).
    async fn stop_task(&self, task_id: &str) -> Result<TaskHandle, RuntimeError>;

    /// Ask a service to stop through its shutdown handler, retaining ownership on failure.
    async fn interrupt_task(&self, _task_id: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "graceful task shutdown unavailable for this backend".into(),
        })
    }

    /// Observe a task after launch. A service can use this with its own readiness
    /// probe to avoid advertising a workload that has already exited.
    async fn task_state(&self, _task_id: &str) -> Result<TaskState, RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "task state is unavailable for this backend".into(),
        })
    }

    /// Reconcile a task after its owning server process died. Return `true` only after
    /// the backend has verified that the guest can no longer use its root filesystem.
    /// Backends without durable task state retain the rootfs for manual recovery.
    async fn reconcile_orphaned_task(&self, _task_id: &str) -> Result<bool, RuntimeError> {
        Ok(false)
    }

    /// Consume output after an absolute byte cursor. Native backends bound retained output.
    async fn read_output(&self, task_id: &str, cursor: u64) -> Result<TaskOutput, RuntimeError> {
        let text = self.get_output(task_id).await?;
        let next_cursor = text.len() as u64;
        let start = (cursor as usize).min(text.len());
        let start = (start..=text.len())
            .find(|&i| text.is_char_boundary(i))
            .unwrap_or(text.len());
        Ok(TaskOutput {
            text: text[start..].into(),
            next_cursor,
            dropped_bytes: 0,
        })
    }

    /// Finalize resources only after the backend has confirmed termination.
    async fn release_task(&self, _task_id: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::ExecutionFailed {
            reason: "task finalization unavailable for this backend".into(),
        })
    }

    /// Retrieve the captured stdout of a completed or stopped task.
    async fn get_output(&self, task_id: &str) -> Result<String, RuntimeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_errors_distinguish_not_found_from_completed() {
        let nf = RuntimeError::TaskNotFound {
            task_id: "a".into(),
        };
        let done = RuntimeError::TaskAlreadyCompleted {
            task_id: "a".into(),
        };
        assert_ne!(nf, done);
        assert!(nf.to_string().contains("not found"));
        assert!(done.to_string().contains("already completed"));
    }
}
