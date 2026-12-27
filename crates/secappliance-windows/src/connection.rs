//! SSH connection management for Windows hosts: strict known_hosts
//! verification (enforced by secappliance-auth), bounded concurrency
//! via the runner semaphore, configurable port/timeouts.
use secappliance_auth::{SshConfig, SystemSshRunner, SshErrorKind};
use std::sync::Arc;
use crate::models::CollectionStatus;

pub type WindowsSshRunner = SystemSshRunner;

pub fn make_runner(cfg: SshConfig, max_connections: usize) -> Arc<SystemSshRunner> {
    Arc::new(SystemSshRunner::new(cfg, max_connections))
}

/// Map a transport error onto a collection status.
pub fn status_for_error(kind: &SshErrorKind) -> CollectionStatus {
    match kind {
        SshErrorKind::AuthFailure => CollectionStatus::AuthFailure,
        SshErrorKind::HostKeyFailure => CollectionStatus::HostKeyFailure,
        SshErrorKind::Timeout => CollectionStatus::Timeout,
        SshErrorKind::OversizedOutput => CollectionStatus::OversizedOutput,
        SshErrorKind::ConnectionFailure => CollectionStatus::Failed,
    }
}
