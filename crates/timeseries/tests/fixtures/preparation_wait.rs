use super::{CapacitySample, PreparationWait};
use std::time::Duration;

/// Attribute a recorded wait to slots, bytes, queue order, and wakeup, respectively.
/// Pass the chronological capacity samples from the same report, including the
/// capacity state at or immediately before the wait entered the queue.
pub(super) fn wait_parts(samples: &[CapacitySample], wait: &PreparationWait) -> [Duration; 4] {
    let mut parts = [Duration::ZERO; 4];
    let first = samples
        .partition_point(|s| s.at <= wait.queued)
        .saturating_sub(1);
    let mut from = wait.queued;
    for (i, s) in samples[first..].iter().enumerate() {
        if from >= wait.granted {
            break;
        }
        let until = samples
            .get(first + i + 1)
            .map_or(wait.granted, |s| s.at.min(wait.granted));
        let reason = if s.slots == 0 {
            0
        } else if s.bytes < wait.weight {
            1
        } else {
            2
        };
        parts[reason] += until - from;
        from = until;
    }
    parts[3] = wait.resumed - wait.granted;
    parts
}
