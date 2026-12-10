use anyhow::bail;

use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: String) -> Self {
        Self { tag }
    }
}

impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Reject"
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, anyhow::Result<ProxyStream>> {
        Box::pin(async move { bail!("connection to {target} blocked by '{}'", self.tag) })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, anyhow::Result<Box<dyn PacketStream>>> {
        Box::pin(async move { bail!("UDP to {target} blocked by '{}'", self.tag) })
    }
}
