//! Runtime-independent reality-ktls session semantics.
//!
//! This crate owns data-only protocol/session decisions. Runtime adapters may
//! translate async or OS results into these values, but the values themselves
//! do not depend on a runtime, socket type, descriptor, or scheduler.

#![no_std]

mod rendezvous;
mod vision;

pub use rendezvous::{PairRendezvous, RendezvousStep};
pub use vision::{
    Direction, DirectionState, InvalidTransition, RawDecision, RawRelayGrant, RawRelayTransition,
};
