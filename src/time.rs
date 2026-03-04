use std::sync::LazyLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static TIME_BASE: LazyLock<(SystemTime, Instant)> =
    LazyLock::new(|| (SystemTime::now(), Instant::now()));

pub fn now_ms() -> u64 {
    let (base_time, base_instant) = *TIME_BASE;
    let elapsed = base_instant.elapsed();
    base_time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(elapsed)
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_ms_returns_reasonable_value() {
        let t1 = now_ms();
        let t2 = now_ms();
        assert!(t2 >= t1);
    }

    #[test]
    fn now_ms_is_monotonic() {
        let mut last = now_ms();
        for _ in 0..1000 {
            let current = now_ms();
            assert!(current >= last);
            last = current;
        }
    }
}
