//! Windows SSH authentication config -> secappliance-auth SshConfig.
use crate::models::WindowsError;
use secappliance_auth::{SshAuth, SshConfig};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsAuthMethod {
    Key,
    Password,
}

#[derive(Clone)]
pub struct WindowsAuth {
    pub username: String,
    pub method: WindowsAuthMethod,
    pub key_file: Option<PathBuf>,
    pub password: Option<String>,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for WindowsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsAuth")
            .field("username", &self.username)
            .field("method", &self.method)
            .field("key_file", &self.key_file)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl WindowsAuth {
    pub fn to_ssh(
        &self,
        port: u16,
        known_hosts: Option<PathBuf>,
    ) -> Result<SshConfig, WindowsError> {
        if self.username.trim().is_empty() {
            return Err(WindowsError::InvalidAuth("username is required".into()));
        }
        if !(1..=65535).contains(&port) {
            return Err(WindowsError::InvalidAuth(
                "ssh port must be 1..65535".into(),
            ));
        }
        let auth = match self.method {
            WindowsAuthMethod::Key => {
                let Some(kf) = &self.key_file else {
                    return Err(WindowsError::InvalidAuth(
                        "--windows-auth key requires --ssh-key".into(),
                    ));
                };
                if self.password.is_some() {
                    // SEC-03 invariant: key auth never carries a login password.
                    return Err(WindowsError::InvalidAuth(
                        "key auth must not carry a login password".into(),
                    ));
                }
                SshAuth::Key {
                    key_file: kf.clone(),
                    passphrase: self.passphrase.clone(),
                }
            }
            WindowsAuthMethod::Password => {
                let Some(pw) = &self.password else {
                    return Err(WindowsError::InvalidAuth(
                        "password auth requires a password (prompt or SECAPPLIANCE_PASSWORD)"
                            .into(),
                    ));
                };
                SshAuth::Password(pw.clone())
            }
        };
        Ok(SshConfig {
            username: self.username.clone(),
            port,
            auth,
            known_hosts,
            connect_timeout: Duration::from_secs(10),
            command_timeout: Duration::from_secs(60),
            max_output_bytes: secappliance_auth::MAX_OUTPUT_BYTES,
            ssh_executable: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation() {
        let secret_auth = WindowsAuth {
            username: "admin".into(),
            method: WindowsAuthMethod::Password,
            key_file: None,
            password: Some("do-not-log-password".into()),
            passphrase: Some("do-not-log-passphrase".into()),
        };
        let debug = format!("{secret_auth:?}");
        assert!(!debug.contains("do-not-log-password"));
        assert!(!debug.contains("do-not-log-passphrase"));
        assert!(debug.contains("REDACTED"));
        let key = WindowsAuth {
            username: "admin".into(),
            method: WindowsAuthMethod::Key,
            key_file: Some("k".into()),
            password: None,
            passphrase: None,
        };
        assert!(key.to_ssh(22, None).is_ok());
        assert!(key.to_ssh(0, None).is_err());
        let bad = WindowsAuth {
            username: "a".into(),
            method: WindowsAuthMethod::Key,
            key_file: None,
            password: None,
            passphrase: None,
        };
        assert!(bad.to_ssh(22, None).is_err());
    }
}
