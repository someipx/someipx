#![no_main]
//! Stage 5 integrated stateful `cargo-fuzz` target.
//!
//! Reuses the exact same bounded scenario interpreter (`SimScenario::from_fuzz_bytes`)
//! and step-by-step independent oracle (`IntegratedWorld::run_to_completion`) as
//! `crates/sim/tests/integrated_simulation/main.rs`. Every fuzzer input bootstraps an
//! active multi-ECU world (cooperative providers, overlapping subscriptions,
//! UDP/TCP/TP/local-direct channels) and asserts all protocol and post-quiescence
//! resource invariants. Any failing input can be converted directly into a
//! standalone `SOMEIPX_SIM_REPLAY_FILE` via `SimScenario::to_replay_text()`.

use libfuzzer_sys::fuzz_target;
use someipx_sim::scenario::SimScenario;
use someipx_sim::world::{IntegratedWorld, WorldFailure};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let scenario = SimScenario::from_fuzz_bytes(data);
    let world = IntegratedWorld::new(scenario.clone())
        .expect("from_fuzz_bytes must always produce causally valid scenario");
    match world.run_to_completion() {
        Ok(_) => {}
        Err(WorldFailure::BoundExceeded { .. }) => {
            // Bounded fuzz inputs hitting execution limits are rejected cleanly.
        }
        Err(fail) => {
            panic!(
                "integrated_stateful invariant violation: {fail:?}\n--- REPLAY SCENARIO ---\n{}",
                scenario.to_replay_text()
            );
        }
    }
});
