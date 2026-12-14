//! Bottlerocket's authenticated slot and Linux boot contract.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod auth;
pub mod boot;
pub mod disk;
pub mod kernel;
