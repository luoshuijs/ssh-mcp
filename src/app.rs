use std::sync::Arc;

use crate::sessions::SessionRegistry;
use crate::settings::Settings;
use crate::ssh_config::SshConfig;

#[derive(Clone, Debug)]
pub struct AppState {
    pub settings: Settings,
    pub sessions: SessionRegistry,
    pub ssh_config: Arc<SshConfig>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            settings: Settings::default(),
            sessions: SessionRegistry::default(),
            ssh_config: Arc::new(SshConfig::default()),
        }
    }

    pub fn with_parts(settings: Settings, ssh_config: SshConfig) -> Self {
        Self {
            settings,
            sessions: SessionRegistry::default(),
            ssh_config: Arc::new(ssh_config),
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
