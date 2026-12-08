use std::sync::Arc;

use anyhow::Result;
use quinn::Connection;
use tracing::debug;

use crate::{
    processor::tuic::context::RuntimeContext, protocol::tuic::command::heartbeat::Heartbeat,
};

pub struct HeartbeatProcessor {}

impl HeartbeatProcessor {
    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        heartbeat: Heartbeat,
    ) -> Result<()> {
        let auth_result = context.wait_for_auth().await;
        if !auth_result.is_authenticated() {
            anyhow::bail!("Authentication failed or timed out");
        }

        debug!(
            "Processing heartbeat : {:?} from {}",
            &heartbeat,
            &connection.remote_address()
        );
        Ok(())
    }
}
