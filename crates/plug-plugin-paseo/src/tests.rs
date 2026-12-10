use super::*;
#[tokio::test]
async fn unavailable_cli_and_reserved_operations_return_codes() {
    let provider = PaseoProvider::new(Some("/missing/plug-test-paseo".into()));
    assert_eq!(
        provider.agents().await.unwrap_err(),
        AgentError::Unavailable
    );
    assert_eq!(
        provider.list_workspaces().await.unwrap_err(),
        AgentError::Unsupported
    );
    assert!(AgentMessaging::capabilities(&provider).queue);
    assert!(!AgentManagement::capabilities(&provider).spawn);
}
