use quinn::Connection;
use std::sync::Arc;
use tracing::debug;

use anyhow::Result;

use crate::{
    processor::tuic::context::RuntimeContext, protocol::tuic::command::dissociate::Dissociate,
};

pub struct DissociateProcess {}

impl DissociateProcess {
    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        dissociate: Dissociate,
    ) -> Result<()> {
        let auth_result = context.wait_for_auth().await;
        if !auth_result.is_authenticated() {
            anyhow::bail!("Authentication failed or timed out");
        }

        debug!(
            "Processing dissociate : {:?} from {}",
            &dissociate,
            &connection.remote_address()
        );

        context.remove_session(dissociate.assoc_id());
        Ok(())
    }
}
