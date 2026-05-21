use rmcp::{ServiceExt, transport::io::stdio};
use ssh_mcp::{
    app::AppState, error::AppError, settings::Settings, ssh_config::SshConfig, tools::SshMcpServer,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let settings = Settings::from_env()?;
    let ssh_config = load_default_ssh_config_or_empty()?;
    let state = AppState::with_parts(settings, ssh_config);
    let service = SshMcpServer::new(state).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

fn load_default_ssh_config_or_empty() -> Result<SshConfig, AppError> {
    ssh_config_or_empty(SshConfig::load_default())
}

fn ssh_config_or_empty(result: Result<SshConfig, AppError>) -> Result<SshConfig, AppError> {
    match result {
        Ok(config) => Ok(config),
        Err(AppError::ConfigNotFound { .. }) => Ok(SshConfig::default()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_default_ssh_config_uses_empty_config() {
        let config = ssh_config_or_empty(Err(AppError::ConfigNotFound {
            path: "missing".to_string(),
        }))
        .unwrap();

        assert!(config.hosts().is_empty());
    }

    #[test]
    fn default_ssh_config_read_errors_still_fail_startup() {
        let result = ssh_config_or_empty(Err(AppError::ConfigReadFailed {
            path: "config".to_string(),
            message: "permission denied".to_string(),
        }));

        assert!(matches!(result, Err(AppError::ConfigReadFailed { .. })));
    }
}
