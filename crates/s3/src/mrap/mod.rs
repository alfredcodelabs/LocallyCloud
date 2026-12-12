//! S3 Control Multi-Region Access Points and their native data-plane routing.
pub(crate) mod control;
pub(crate) mod data;
mod model;
mod store;
mod xml;

pub(crate) use control::{handle, operation};
pub(crate) use store::Store;
