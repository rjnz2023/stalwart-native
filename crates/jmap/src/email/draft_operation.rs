// CUSTOM SENDMUX CHANGES START - Persist a draft and its account-scoped receipt together.
use common::{Server, auth::AccessToken};
use email::message::{
    delete::EmailDeletion,
    ingest::{EmailIngest, IngestEmail, IngestedEmail, PendingIngest},
    messagedata::MessageData,
};
use jmap_proto::{
    method::set::SetRequest,
    object::email::{Email, SendmuxDraftAction, SendmuxDraftOperation, SendmuxDraftResult},
};
use registry::{
    schema::{enums::Permission, prelude::ObjectType},
    types::EnumImpl,
};
use store::{
    Deserialize, Subspace, ValueKey,
    roaring::RoaringBitmap,
    write::{
        AnyClass, BatchBuilder, Patch, PatchSource, PendingId, RegistryClass, ValueClass,
        assert::AssertValue, serialize::RawValue,
    },
    xxhash_rust::xxh3::xxh3_64,
};
use types::{collection::Collection, field::EmailField, id::Id, keyword::Keyword};

pub(super) fn validate(
    request: &SetRequest<'_, Email>,
    access_token: &AccessToken,
    operation: &SendmuxDraftOperation,
) -> trc::Result<()> {
    let permission = match operation.action {
        SendmuxDraftAction::Create | SendmuxDraftAction::CancelIfAbsent => {
            Permission::JmapEmailCreate
        }
        SendmuxDraftAction::Get => Permission::JmapEmailGet,
        SendmuxDraftAction::Delete => Permission::JmapEmailDestroy,
    };
    if request.account_id.document_id() != access_token.account_id()
        || !access_token.has_permission(permission)
    {
        return Err(trc::JmapEvent::Forbidden.into_err());
    }
    if request.create.as_ref().map_or(0, |items| items.len())
        != usize::from(operation.action == SendmuxDraftAction::Create)
        || request.has_updates()
        || request.destroy.is_some()
        || !(1..=128).contains(&operation.request_key.len())
        || !operation
            .request_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || operation.fingerprint.len() != 64
        || !operation
            .fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(trc::JmapEvent::InvalidArguments.into_err());
    }
    Ok(())
}

fn receipt_class(account_id: u32, request_key: &str) -> ValueClass {
    // Account purge clears this Property range. The colon separates these binary
    // values from the legacy fork's JSON receipts in field 92.
    let mut key = account_id.to_be_bytes().to_vec();
    key.extend([u8::from(Collection::Email), 92]);
    key.extend(u32::MAX.to_be_bytes());
    key.extend(b"v1:");
    key.extend(request_key.as_bytes());
    ValueClass::Any(AnyClass {
        subspace: Subspace::Property,
        key,
    })
}

fn account_class(account_id: u32) -> ValueClass {
    ValueClass::Registry(RegistryClass::Item {
        object_id: ObjectType::Account.to_id(),
        item_id: u64::from(account_id),
    })
}

struct DraftReceipt {
    version: AssertValue,
    email_id: Option<Id>,
}

async fn read_receipt(
    server: &Server,
    class: &ValueClass,
    operation: &SendmuxDraftOperation,
) -> trc::Result<Option<DraftReceipt>> {
    let Some(RawValue(value)) = server
        .store()
        .get_value_fresh::<RawValue>(ValueKey::from(class.clone()))
        .await?
    else {
        return Ok(None);
    };
    let (fingerprint, email_id) = value
        .split_at_checked(64)
        .ok_or_else(|| trc::StoreEvent::DataCorruption.into_err())?;
    if fingerprint != operation.fingerprint.as_bytes() {
        return Err(trc::JmapEvent::StateMismatch.into_err());
    }
    let email_id = if email_id.is_empty() {
        None
    } else {
        Some(Id::from(u64::from_be_bytes(
            email_id
                .try_into()
                .map_err(|_| trc::StoreEvent::DataCorruption.into_err())?,
        )))
    };
    Ok(Some(DraftReceipt {
        version: AssertValue::Hash(xxh3_64(&value)),
        email_id,
    }))
}

async fn read_email(
    server: &Server,
    account_id: u32,
    email_id: Id,
) -> trc::Result<Option<RawValue>> {
    server
        .store()
        .get_value_fresh::<RawValue>(ValueKey::archive(
            account_id,
            Collection::Email,
            email_id.document_id(),
        ))
        .await
}

pub(super) async fn lookup(
    server: &Server,
    account_id: u32,
    operation: &SendmuxDraftOperation,
) -> trc::Result<SendmuxDraftResult> {
    let class = receipt_class(account_id, &operation.request_key);
    let Some(receipt) = read_receipt(server, &class, operation).await? else {
        return Ok(SendmuxDraftResult::Absent);
    };
    if let Some(email_id) = receipt.email_id
        && let Some(RawValue(raw)) = read_email(server, account_id, email_id).await?
    {
        let email = MessageData::deserialize(&raw)?;
        return Ok(SendmuxDraftResult::Created {
            email_id,
            current_email_id: Id::from_parts(email.thread_id, email_id.document_id()),
        });
    }
    Ok(SendmuxDraftResult::Deleted)
}

pub(super) async fn create(
    server: &Server,
    mut input: IngestEmail<'_>,
    operation: &SendmuxDraftOperation,
) -> trc::Result<IngestedEmail> {
    let account_id = input.access_token.account_id();
    let mut batch = BatchBuilder::new();
    let PendingIngest::Queued(pending) = server
        .email_ingest_into(&mut input, &mut batch, None)
        .await?
    else {
        return Err(trc::JmapEvent::InvalidArguments.into_err());
    };
    let class = receipt_class(account_id, &operation.request_key);
    let mut payload = operation.fingerprint.as_bytes().to_vec();
    let mut patches = Vec::new();
    for id in [pending.thread_id(), pending.document_id()] {
        match id {
            PendingId::Assigned(id) => payload.extend(id.to_be_bytes()),
            PendingId::Slot(slot) => {
                patches.push(Patch {
                    offset: payload.len() as u32,
                    source: PatchSource::SlotBeU32(slot),
                });
                payload.extend([0; 4]);
            }
        }
    }
    batch
        .assert_value(account_class(account_id), AssertValue::Some)
        .assert_value(class.clone(), AssertValue::None)
        .set(class, (payload, patches));
    let queues = batch.queue_notify();
    let assigned_ids = server.store().write_batch(&mut batch).await?;
    server.inner.mark_caches_stale_from(&assigned_ids);
    let email = server.email_ingest_finish(pending, &assigned_ids).await;
    server.notify_queues(queues).await;
    Ok(email)
}

// Keeps a receipt that already exists, so a draft that won stays; otherwise the
// deleted tombstone fences any later create with the same request key.
pub(super) async fn cancel_if_absent(
    server: &Server,
    account_id: u32,
    operation: &SendmuxDraftOperation,
) -> trc::Result<SendmuxDraftResult> {
    let class = receipt_class(account_id, &operation.request_key);
    for _ in 0..4 {
        let receipt = lookup(server, account_id, operation).await?;
        if !matches!(receipt, SendmuxDraftResult::Absent) {
            return Ok(receipt);
        }
        let mut batch = BatchBuilder::new();
        batch
            .assert_value(account_class(account_id), AssertValue::Some)
            .assert_value(class.clone(), AssertValue::None)
            .set(class.clone(), operation.fingerprint.as_bytes());
        match server.commit_batch(batch).await {
            Ok(_) => return Ok(SendmuxDraftResult::Deleted),
            Err(err) if err.is_assertion_failure() => continue,
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
    Err(trc::JmapEvent::StateMismatch.into_err())
}

pub(super) async fn delete(
    server: &Server,
    access_token: &AccessToken,
    operation: &SendmuxDraftOperation,
) -> trc::Result<SendmuxDraftResult> {
    let account_id = access_token.account_id();
    let class = receipt_class(account_id, &operation.request_key);
    for _ in 0..4 {
        let receipt = read_receipt(server, &class, operation).await?;
        if receipt
            .as_ref()
            .is_some_and(|receipt| receipt.email_id.is_none())
        {
            return Ok(SendmuxDraftResult::Deleted);
        }
        let mut batch = BatchBuilder::new();
        batch
            .assert_value(account_class(account_id), AssertValue::Some)
            .assert_value(
                class.clone(),
                receipt
                    .as_ref()
                    .map_or(AssertValue::None, |receipt| receipt.version.clone()),
            )
            .set(class.clone(), operation.fingerprint.as_bytes());

        if let Some(email_id) = receipt.and_then(|receipt| receipt.email_id)
            && let Some(RawValue(raw)) = read_email(server, account_id, email_id).await?
        {
            if !MessageData::deserialize(&raw)?.has_keyword(&Keyword::Draft) {
                return Err(trc::JmapEvent::Forbidden.into_err());
            }
            let document_id = email_id.document_id();
            batch
                .with_account_id(account_id)
                .with_collection(Collection::Email)
                .with_document(document_id)
                .assert_value(
                    ValueClass::Property(EmailField::Archive.into()),
                    AssertValue::Hash(xxh3_64(&raw)),
                );
            server
                .emails_delete(
                    account_id,
                    access_token.changed_by(),
                    &mut batch,
                    RoaringBitmap::from_iter([document_id]),
                )
                .await?;
        }
        match server.commit_batch(batch).await {
            Ok(_) => return Ok(SendmuxDraftResult::Deleted),
            Err(err) if err.is_assertion_failure() => continue,
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
    Err(trc::JmapEvent::StateMismatch.into_err())
}
// CUSTOM SENDMUX CHANGES END
