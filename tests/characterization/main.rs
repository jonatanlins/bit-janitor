//! Frozen black-box characterization tests locking current observable behavior
//! across CLI, Core Engine, Safety Guards, Privilege Escalation, Platform Detection,
//! Cleaner Modules, Session/Selection, and GUI state transitions.
//!
//! Per the Safe Codebase Refactor protocol, do NOT modify test assertions in this
//! suite during Phases 2–6. Any failure here indicates unintended behavior drift.

mod cli;
mod common;
#[cfg(feature = "gui")]
mod gui;
mod parsers;
mod platform_and_session;
mod privilege;
mod safety;
