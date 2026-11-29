// CUSTOM SENDMUX CHANGES START - Expose bounded community queue metrics.
use smtp::queue::{FROM_UNAUTHENTICATED, FROM_UNAUTHENTICATED_DMARC, Message};
use std::time::Duration;
use store::{
    Deserialize, IterateParams, Store, ValueKey,
    write::{Archive, ArchiveBytes, QueueClass, ValueClass},
};
use tokio::sync::Semaphore;

const SAMPLE_LIMIT: usize = 128;
const EOF: &[u8] = b"# EOF\n";
static QUEUE_SCRAPE: Semaphore = Semaphore::const_new(1);

pub(crate) async fn append_queue_metrics(out: &mut Vec<u8>, store: &Store, now: u64) {
    let Ok(permit) = QUEUE_SCRAPE.try_acquire() else {
        return;
    };
    let store = store.clone();
    let sample = tokio::spawn(async move {
        // Hold the permit through database completion if the HTTP scrape times out.
        let _permit = permit;
        sample_queue(&store, now).await
    });
    let Ok(Ok(Some(sample))) = tokio::time::timeout(Duration::from_secs(1), sample).await else {
        return;
    };

    let openmetrics = out.ends_with(EOF);
    if openmetrics {
        out.truncate(out.len() - EOF.len());
    }
    for (name, values) in [
        ("stalwart_queue_messages", sample.counts),
        ("stalwart_queue_oldest_age_seconds", sample.ages),
    ] {
        out.extend_from_slice(format!("# TYPE {name} gauge\n").as_bytes());
        for (index, direction) in ["inbound", "outbound"].into_iter().enumerate() {
            if !sample.truncated || sample.counts[index] != 0 {
                out.extend_from_slice(
                    format!("{name}{{direction=\"{direction}\"}} {}\n", values[index]).as_bytes(),
                );
            }
        }
    }
    out.extend_from_slice(
        format!(
            "# TYPE stalwart_queue_depth_truncated gauge\nstalwart_queue_depth_truncated {}\n",
            u8::from(sample.truncated)
        )
        .as_bytes(),
    );
    if openmetrics {
        out.extend_from_slice(EOF);
    }
}

#[derive(Default)]
struct QueueSample {
    counts: [u64; 2],
    ages: [u64; 2],
    truncated: bool,
}

async fn sample_queue(store: &Store, now: u64) -> Option<QueueSample> {
    let key = |id| ValueKey::from(ValueClass::Queue(QueueClass::Message(id)));
    let mut sample = QueueSample::default();
    let mut sampled = 0;
    let result = store
        .iterate(
            IterateParams::new(key(0), key(u64::MAX))
                .ascending()
                .limit(SAMPLE_LIMIT + 1),
            |_, raw| {
                if sampled == SAMPLE_LIMIT {
                    sample.truncated = true;
                    return Ok(false);
                }
                let archive = <Archive<ArchiveBytes> as Deserialize>::deserialize(raw);
                let message = archive
                    .as_ref()
                    .ok()
                    .and_then(|archive| archive.unarchive::<Message>().ok())
                    .ok_or_else(|| {
                        trc::StoreEvent::DataCorruption
                            .into_err()
                            .details("Invalid queue metadata in metrics sample")
                    })?;
                let inbound = message.flags.to_native()
                    & (FROM_UNAUTHENTICATED | FROM_UNAUTHENTICATED_DMARC)
                    != 0;
                let direction = usize::from(!inbound);
                sample.counts[direction] += 1;
                sample.ages[direction] =
                    sample.ages[direction].max(now.saturating_sub(message.created.to_native()));
                sampled += 1;
                Ok(true)
            },
        )
        .await;
    if let Err(err) = result {
        trc::error!(trc::Error::new(err.event_type()).details("Queue metrics sample unavailable"));
        return None;
    }
    Some(sample)
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry::schema::structs::SqliteStore;
    use smtp::queue::MessageSource;
    use store::{
        Serialize,
        write::{Archiver, BatchBuilder},
    };
    use telemetry::prometheus::{PromFormat, text::write_prometheus};

    #[test]
    fn queue_metrics_report_depth_age_and_saturation() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                let store = store::backend::sqlite::SqliteStore::open(SqliteStore {
                    path: ":memory:".into(),
                    pool_max_connections: Some(1),
                    pool_workers: Some(1),
                })
                .unwrap();
                store.create_tables().await.unwrap();
                let inbound = MessageSource::Unauthenticated { dmarc_pass: false };
                let outbound = MessageSource::Authenticated;

                assert!(
                    scrape(&store, PromFormat::Text004)
                        .await
                        .contains("stalwart_queue_messages{direction=\"inbound\"} 0\n")
                );
                let mut batch = BatchBuilder::new();
                batch
                    .set(queue_key(1), message(91, inbound))
                    .set(queue_key(2), message(95, outbound))
                    .set(
                        queue_key(3),
                        message(96, MessageSource::Unauthenticated { dmarc_pass: true }),
                    );
                store.write_batch(&mut batch).await.unwrap();

                let body = scrape(&store, PromFormat::OpenMetrics100).await;
                for sample in [
                    "stalwart_queue_messages{direction=\"inbound\"} 2\n",
                    "stalwart_queue_messages{direction=\"outbound\"} 1\n",
                    "stalwart_queue_oldest_age_seconds{direction=\"inbound\"} 9\n",
                    "stalwart_queue_oldest_age_seconds{direction=\"outbound\"} 5\n",
                    "stalwart_queue_depth_truncated 0\n",
                ] {
                    assert!(body.contains(sample), "Missing {sample:?}");
                }
                assert!(body.ends_with("# EOF\n"));

                batch.clear(queue_key(1));
                store.write_batch(&mut batch).await.unwrap();
                let body = scrape(&store, PromFormat::Text004).await;
                assert!(body.contains("stalwart_queue_messages{direction=\"inbound\"} 1\n"));
                assert!(
                    body.contains("stalwart_queue_oldest_age_seconds{direction=\"inbound\"} 4\n")
                );
                assert!(!body.contains("# EOF"));

                batch.clear(queue_key(3));
                for id in 4..131 {
                    batch.set(queue_key(id), message(98, outbound));
                }
                // The extra row detects saturation without decoding its metadata.
                batch.set(queue_key(131), vec![0]);
                store.write_batch(&mut batch).await.unwrap();
                let body = scrape(&store, PromFormat::Text004).await;
                assert!(body.contains("stalwart_queue_messages{direction=\"outbound\"} 128\n"));
                assert!(!body.contains("stalwart_queue_messages{direction=\"inbound\"}"));
                assert!(!body.contains("stalwart_queue_oldest_age_seconds{direction=\"inbound\"}"));
                assert!(body.contains("stalwart_queue_depth_truncated 1\n"));
            });
    }

    async fn scrape(store: &Store, format: PromFormat) -> String {
        let mut out = Vec::new();
        write_prometheus(&mut out, format, false);
        append_queue_metrics(&mut out, store, 100).await;
        String::from_utf8(out).unwrap()
    }

    fn queue_key(id: u64) -> ValueClass {
        ValueClass::Queue(QueueClass::Message(id))
    }

    fn message(created: u64, source: MessageSource) -> Vec<u8> {
        Archiver::new(Message {
            created,
            flags: source.flags(),
            return_path: Box::from(""),
            recipients: Vec::new(),
            blob_hash: Default::default(),
            received_from_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            received_via_port: 0,
            env_id: None,
            priority: 0,
            size: 0,
            metadata: Default::default(),
        })
        .serialize()
        .unwrap()
    }
}
// CUSTOM SENDMUX CHANGES END
