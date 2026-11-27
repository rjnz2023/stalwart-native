/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

pub mod core;
pub mod op;

// CUSTOM SENDMUX CHANGES START - Brand the ManageSieve greeting.
static SERVER_GREETING: &str = "Qubrics ManageSieve at your service.";
// CUSTOM SENDMUX CHANGES END

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/managesieve/src/tests.rs"]
mod tests;
