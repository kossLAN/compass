use std::sync::Arc;

use futures_util::StreamExt as _;
use rtnetlink::MulticastGroup;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::NetError;

const GROUPS: [MulticastGroup; 3] = [
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv6Ifaddr,
];

pub struct NetworkEvents {
    changed: Arc<Notify>,
    task: JoinHandle<()>,
}

impl NetworkEvents {
    pub fn subscribe() -> Result<Self, NetError> {
        let (connection, _, mut messages) =
            rtnetlink::new_multicast_connection(&GROUPS).map_err(NetError::Socket)?;
        let changed = Arc::new(Notify::new());
        let notify = Arc::clone(&changed);
        let task = tokio::spawn(async move {
            tokio::pin!(connection);

            loop {
                tokio::select! {
                    () = &mut connection => break,
                    message = messages.next() => match message {
                        Some(_) => notify.notify_one(),
                        None => break,
                    },
                }
            }

            tracing::warn!("stopped watching for network changes");
        });

        Ok(Self { changed, task })
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

impl Drop for NetworkEvents {
    fn drop(&mut self) {
        self.task.abort();
    }
}
