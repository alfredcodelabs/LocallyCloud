//! locallycloud compute layer.
//!
//! Defines the [`runtime`] `ComputeRuntime` trait abstracting workload execution and its
//! backend, [`youki`]: rootless, daemonless OCI (`crun`, then `youki`, from `PATH`).
//!
//! Docker, the Docker daemon and `bollard` are explicitly excluded.
//! Each module is currently a skeleton; behavior is filled in by the core
//! implementation tasks.

pub mod guest_ids;
mod netns_socket;
pub mod oci_image;
mod output;
pub mod private_dir;
pub mod runtime;
pub mod runtime_pack;
pub mod youki;

mod youki_setup;
