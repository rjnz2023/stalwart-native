/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use encodify::{base32::STALWART, base64::URL_SAFE_NO_PAD};
// CUSTOM SENDMUX CHANGES START - Select one mailbox key before password verification.
use registry::schema::structs::SecondaryCredential;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
// CUSTOM SENDMUX CHANGES END
use store::{
    U32_LEN,
    rand::{self},
};

pub struct ApiKey {
    pub account_id: u32,
    pub credential_id: u32,
    pub secret: [u8; 20],
}

const API_KEY_LEN: usize = U32_LEN * 2 + 20;

pub struct AppPassword {
    pub credential_id: u32,
    pub secret: [u8; 18],
}

// CUSTOM SENDMUX CHANGES START - Match the application's mailbox key format.
const MAILBOX_KEY_LOOKUP_PREFIX: &str = "sendmux-smx-mbx-sha256:";

pub struct MailboxKeyLookup {
    prefix: String,
    legacy_marker: OnceLock<String>,
}

impl MailboxKeyLookup {
    pub fn matching_hash<'a>(
        &self,
        credential: &'a SecondaryCredential,
        secret: &[u8],
    ) -> Option<&'a str> {
        credential.secret.strip_prefix(&self.prefix).or_else(|| {
            // 0.16 stored the full-key lookup marker in the description.
            if !credential.secret.starts_with(MAILBOX_KEY_LOOKUP_PREFIX)
                && credential.description.contains(MAILBOX_KEY_LOOKUP_PREFIX)
                && credential.description.contains(
                    self.legacy_marker
                        .get_or_init(|| {
                            format!(
                                "{MAILBOX_KEY_LOOKUP_PREFIX}{}",
                                URL_SAFE_NO_PAD.encode(Sha256::digest(secret))
                            )
                        })
                        .as_str(),
                )
            {
                Some(credential.secret.as_str())
            } else {
                None
            }
        })
    }

    pub fn into_prefix(self) -> String {
        self.prefix
    }
}

pub fn mailbox_key_lookup(secret: &str) -> Option<MailboxKeyLookup> {
    let suffix = secret.strip_prefix("smx_mbx_")?;
    (suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())).then(|| {
        MailboxKeyLookup {
            prefix: format!(
                "{MAILBOX_KEY_LOOKUP_PREFIX}{}:",
                URL_SAFE_NO_PAD.encode(Sha256::digest(&suffix.as_bytes()[..16]))
            ),
            legacy_marker: OnceLock::new(),
        }
    })
}

// A migrated 0.16 key is found only through the marker in its description,
// so a description edit must not drop it.
pub fn keep_legacy_mailbox_marker(old: &SecondaryCredential, new: &mut SecondaryCredential) {
    // An empty description is left for validation to reject.
    if old.secret.starts_with(MAILBOX_KEY_LOOKUP_PREFIX) || new.description.is_empty() {
        return;
    }
    // URL-safe base64 of a SHA-256 digest is 43 characters.
    for (start, _) in old.description.match_indices(MAILBOX_KEY_LOOKUP_PREFIX) {
        if let Some(marker) = old
            .description
            .get(start..start + MAILBOX_KEY_LOOKUP_PREFIX.len() + 43)
            .filter(|marker| {
                marker[MAILBOX_KEY_LOOKUP_PREFIX.len()..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            && !new.description.contains(marker)
        {
            new.description.push(' ');
            new.description.push_str(marker);
        }
    }
}

#[cfg(test)]
mod mailbox_key_tests {
    use super::*;

    // Built at runtime: selector (first 16 suffix characters) plus 16 more.
    fn key(selector: char, last: char) -> String {
        format!(
            "smx_mbx_{}{}{last}",
            selector.to_string().repeat(16),
            "Q".repeat(15)
        )
    }

    fn credential(description: String, secret: &str) -> SecondaryCredential {
        SecondaryCredential {
            description,
            secret: secret.to_string(),
            ..Default::default()
        }
    }

    fn marker(key: &str) -> String {
        format!(
            "{MAILBOX_KEY_LOOKUP_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(key.as_bytes()))
        )
    }

    fn matches(key: &str, credential: &SecondaryCredential) -> Option<String> {
        mailbox_key_lookup(key)
            .unwrap()
            .matching_hash(credential, key.as_bytes())
            .map(str::to_string)
    }

    #[test]
    fn matching_hash_selects_migrated_0_16_credential() {
        let (key, other) = (key('a', 'A'), key('a', 'B'));
        let migrated = credential(format!("App key {}", marker(&key)), "$argon2id$stored");
        assert_eq!(matches(&key, &migrated).as_deref(), Some("$argon2id$stored"));
        // Same selector, different key: the full-key marker must not match.
        assert_eq!(matches(&other, &migrated), None);
    }

    #[test]
    fn description_edit_keeps_legacy_marker() {
        let key = key('a', 'A');
        let old = credential(format!("Team t — {}", marker(&key)), "$argon2id$stored");

        let mut renamed = credential("Laptop".into(), "$argon2id$stored");
        keep_legacy_mailbox_marker(&old, &mut renamed);
        assert_eq!(renamed.description, format!("Laptop {}", marker(&key)));
        assert_eq!(matches(&key, &renamed).as_deref(), Some("$argon2id$stored"));

        // Clearing is left empty, so validation still rejects it.
        let mut cleared = credential(String::new(), "$argon2id$stored");
        keep_legacy_mailbox_marker(&old, &mut cleared);
        assert_eq!(cleared.description, "");

        // Every complete marker is kept, not only the first occurrence.
        let other = marker(&self::key('z', 'A'));
        let two = credential(
            format!("{MAILBOX_KEY_LOOKUP_PREFIX}x {other} {}", marker(&key)),
            "$argon2id$stored",
        );
        let mut renamed_two = credential("Laptop".into(), "$argon2id$stored");
        keep_legacy_mailbox_marker(&two, &mut renamed_two);
        assert_eq!(renamed_two.description, format!("Laptop {other} {}", marker(&key)));
        assert_eq!(matches(&key, &renamed_two).as_deref(), Some("$argon2id$stored"));

        // An edit that already keeps the marker is left as written.
        let mut kept = credential(format!("{} Laptop", marker(&key)), "$argon2id$stored");
        keep_legacy_mailbox_marker(&old, &mut kept);
        assert_eq!(kept.description, format!("{} Laptop", marker(&key)));

        // 1.x credentials do not depend on their description.
        let prefix = mailbox_key_lookup(&key).unwrap().into_prefix();
        let native_old = credential(marker(&key), &format!("{prefix}$argon2id$stored"));
        let mut native = credential("Laptop".into(), &format!("{prefix}$argon2id$stored"));
        keep_legacy_mailbox_marker(&native_old, &mut native);
        assert_eq!(native.description, "Laptop");
    }

    #[test]
    fn matching_hash_keeps_1x_prefix_and_ignores_marker_on_1x_secret() {
        let key = key('a', 'A');
        let prefix = mailbox_key_lookup(&key).unwrap().into_prefix();
        let native = credential(String::new(), &format!("{prefix}$argon2id$stored"));
        assert_eq!(matches(&key, &native).as_deref(), Some("$argon2id$stored"));

        // A 1.x secret for another selector is never chosen through a description marker.
        let other_prefix = mailbox_key_lookup(&self::key('z', 'A')).unwrap().into_prefix();
        let spoofed = credential(marker(&key), &format!("{other_prefix}$argon2id$stored"));
        assert_eq!(matches(&key, &spoofed), None);
    }
}
// CUSTOM SENDMUX CHANGES END

impl ApiKey {
    pub fn new(account_id: u32, credential_id: u32) -> Self {
        ApiKey {
            account_id,
            credential_id,
            secret: rand::random::<[u8; 20]>(),
        }
    }

    pub fn parse(token: &str) -> Option<Self> {
        let mut decoded = [0u8; API_KEY_LEN];
        URL_SAFE_NO_PAD
            .decode_slice(token.strip_prefix("API_")?, &mut decoded)
            .ok()
            .filter(|&len| len == API_KEY_LEN)?;

        Some(ApiKey {
            account_id: u32::from_be_bytes(decoded.get(0..U32_LEN)?.try_into().ok()?),
            credential_id: u32::from_be_bytes(decoded.get(U32_LEN..U32_LEN * 2)?.try_into().ok()?),
            secret: decoded.get(U32_LEN * 2..)?.try_into().ok()?,
        })
    }

    pub fn build(&self) -> String {
        let mut bytes = Vec::with_capacity(API_KEY_LEN);
        bytes.extend_from_slice(&self.account_id.to_be_bytes());
        bytes.extend_from_slice(&self.credential_id.to_be_bytes());
        bytes.extend_from_slice(&self.secret);
        let mut token = String::from("API_");
        URL_SAFE_NO_PAD.encode_append(bytes, &mut token);
        token
    }
}

impl AppPassword {
    pub fn new(credential_id: u32) -> Self {
        AppPassword {
            credential_id,
            secret: rand::random::<[u8; 18]>(),
        }
    }

    pub fn parse(token: &str) -> Option<Self> {
        let token = token.strip_prefix("app")?;
        let mut reader = STALWART.decoder(token.as_bytes().get(1..)?);
        let mut credential_id = [0u8; 4];
        let mut secret = [0u8; 18];

        for byte in credential_id.iter_mut() {
            *byte = reader.next()?;
        }

        for byte in secret.iter_mut() {
            *byte = reader.next()?;
        }

        if reader.next().is_none() {
            Some(AppPassword {
                credential_id: u32::from_be_bytes(credential_id),
                secret,
            })
        } else {
            None
        }
    }

    pub fn build(&self) -> String {
        let mut token = String::from("app_");
        let mut encoder = STALWART.encoder(&mut token);
        encoder.push(&self.credential_id.to_be_bytes());
        encoder.push(&self.secret);
        encoder.finish();
        token
    }
}
