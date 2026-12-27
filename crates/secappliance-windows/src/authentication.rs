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

#[derive(Debug, Clone)]
pub struct WindowsAuth {
    pub username: String,
    pub method: WindowsAuthMethod,
    pub key_file: Option<PathBuf>,
    pub password: Option<String>,
    pub passphrase: Option<String>,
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
