//! Building blocks for the custom (payload / proxy / SSH / relay) tunnel
//! transports.
//!
//! These modules are intentionally std-only: they are compiled and tested on
//! their own with
//!
//! ```text
//! rustc --edition 2021 --test core/src/custom/mod.rs -o /tmp/custom_tests
//! ```
//!
//! and linked into the Android core by `lib.rs`. Nothing here touches a socket
//! that the caller did not open, so the VPN service keeps owning `protect()`
//! and the underlying-network binding.

#![allow(dead_code)]

pub mod base64;
pub mod payload;
pub mod proxy;
pub mod ssh;
pub mod tun2socks;
