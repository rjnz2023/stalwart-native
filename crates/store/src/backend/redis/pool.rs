/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    RedisClusterConnectionManager, RedisConnectionManager, RedisSentinelConnectionManager,
    into_error,
};
use deadpool::managed;
use redis::{
    // CUSTOM SENDMUX CHANGES START - Connect options for connectTimeout.
    AsyncConnectionConfig,
    // CUSTOM SENDMUX CHANGES END
    aio::{ConnectionLike, MultiplexedConnection},
    cluster_async::ClusterConnection,
};
use std::time::Duration;

const PING_IF_IDLE_FOR: Duration = Duration::from_secs(5);
// CUSTOM SENDMUX CHANGES START - Pause between timed-out Sentinel connect attempts.
const SENTINEL_RETRY_DELAY: Duration = Duration::from_millis(100);
// CUSTOM SENDMUX CHANGES END

impl managed::Manager for RedisConnectionManager {
    type Type = MultiplexedConnection;
    type Error = trc::Error;

    async fn create(&self) -> Result<MultiplexedConnection, trc::Error> {
        // CUSTOM SENDMUX CHANGES START - Honour connectTimeout, not redis' 1 s default connect cap.
        let config = AsyncConnectionConfig::new().set_connection_timeout(Some(self.timeout));
        match tokio::time::timeout(
            self.timeout,
            Box::pin(self.client.get_multiplexed_async_connection_with_config(&config)),
        )
        .await
        // CUSTOM SENDMUX CHANGES END
        {
            Ok(conn) => conn.map_err(into_error),
            Err(_) => Err(trc::StoreEvent::RedisError.ctx(trc::Key::Details, "Connection Timeout")),
        }
    }

    async fn recycle(
        &self,
        conn: &mut MultiplexedConnection,
        metrics: &managed::Metrics,
    ) -> managed::RecycleResult<trc::Error> {
        ping_if_idle(conn, metrics).await
    }
}

impl managed::Manager for RedisClusterConnectionManager {
    type Type = ClusterConnection;
    type Error = trc::Error;

    async fn create(&self) -> Result<ClusterConnection, trc::Error> {
        match tokio::time::timeout(self.timeout, self.client.get_async_connection()).await {
            Ok(conn) => conn.map_err(into_error),
            Err(_) => Err(trc::StoreEvent::RedisError.ctx(trc::Key::Details, "Connection Timeout")),
        }
    }

    async fn recycle(
        &self,
        conn: &mut ClusterConnection,
        metrics: &managed::Metrics,
    ) -> managed::RecycleResult<trc::Error> {
        ping_if_idle(conn, metrics).await
    }
}

impl managed::Manager for RedisSentinelConnectionManager {
    type Type = MultiplexedConnection;
    type Error = trc::Error;

    async fn create(&self) -> Result<MultiplexedConnection, trc::Error> {
        let mut client = self.client.lock().await;
        // CUSTOM SENDMUX CHANGES START - Honour connectTimeout. redis 1.8 connects to each Sentinel
        // with a fixed 1 s cap, shorter than a first-SYN retransmit (1 s on Linux); on Fly's private
        // network the first packet to a new peer is held about 1 s. Retry timed-out attempts until
        // connectTimeout runs out.
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let config = AsyncConnectionConfig::new().set_connection_timeout(Some(
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            ));
            match tokio::time::timeout_at(
                deadline,
                Box::pin(client.get_async_connection_with_config(&config)),
            )
            .await
            {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(err)) if err.is_timeout() && tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(SENTINEL_RETRY_DELAY).await;
                }
                Ok(Err(err)) => return Err(into_error(err)),
                Err(_) => {
                    return Err(
                        trc::StoreEvent::RedisError.ctx(trc::Key::Details, "Connection Timeout")
                    );
                }
            }
        }
        // CUSTOM SENDMUX CHANGES END
    }

    async fn recycle(
        &self,
        conn: &mut MultiplexedConnection,
        metrics: &managed::Metrics,
    ) -> managed::RecycleResult<trc::Error> {
        ping_if_idle(conn, metrics).await
    }
}

async fn ping_if_idle(
    conn: &mut impl ConnectionLike,
    metrics: &managed::Metrics,
) -> managed::RecycleResult<trc::Error> {
    if metrics.last_used() < PING_IF_IDLE_FOR {
        return Ok(());
    }
    conn.req_packed_command(&redis::cmd("PING"))
        .await
        .map(|_| ())
        .map_err(|err| managed::RecycleError::Backend(into_error(err)))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/redis/pool/tests.rs"]
mod tests;
