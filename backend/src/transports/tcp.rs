//! Plain TCP transport. No headers, no path, no host — just raw TCP.
//! xray's own defaults are exactly what we want; there's nothing
//! operator-configurable here. The struct is empty for forward-compatibility
//! (if xray adds TCP-level knobs later we'll add fields without breaking
//! the public JSON shape).

use super::{Transport, TransportKind};
use crate::xray::proto::xray::common::serial::TypedMessage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/transport.ts")]
pub struct TcpTransport {
    // intentionally empty — xray's TCP transport has nothing operator-tunable
}

impl Transport for TcpTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::Tcp
    }
    fn xray_protocol_name(&self) -> &'static str {
        "tcp"
    }
    /// Nothing to say, so nothing is sent and the core fills in its default.
    ///
    /// Not merely tidier: xray v26.12.22 renamed the message from
    /// `…internet.tcp.Config` to `…internet.raw.Config`, and a core that does
    /// not know the type it is handed refuses the whole handler with
    /// "proto: not found". Naming neither works on both sides of the rename.
    fn build_settings(&self) -> anyhow::Result<Option<TypedMessage>> {
        Ok(None)
    }
}
