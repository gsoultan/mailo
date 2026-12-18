//! Random bytes for Message-IDs and boundaries, fetched from the system
//! generator in batches so a message costs no system call.

const POOL: usize = 512;

pub(crate) struct Pool {
    buf: [u8; POOL],
    pos: usize,
}

impl Pool {
    pub(crate) fn new() -> Pool {
        Pool { buf: [0; POOL], pos: POOL }
    }

    /// Fill `out` with random bytes.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        if out.len() > POOL {
            // Not used by this crate; fall back to filling directly.
            if aws_lc_rs::rand::fill(out).is_err() {
                self.fallback(out);
            }
            return;
        }
        if self.pos + out.len() > POOL {
            if aws_lc_rs::rand::fill(&mut self.buf).is_err() {
                let mut tmp = [0u8; POOL];
                self.fallback(&mut tmp);
                self.buf = tmp;
            }
            self.pos = 0;
        }
        let src = self.buf.get(self.pos..).unwrap_or_default();
        for (d, s) in out.iter_mut().zip(src) {
            *d = *s;
        }
        self.pos += out.len();
    }

    /// Uniqueness without the system generator: time, address and a counter
    /// through SHA-256. Message-IDs and boundaries need to be unique, not
    /// secret, so this is safe if the generator ever fails.
    fn fallback(&mut self, out: &mut [u8]) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static CTR: AtomicU64 = AtomicU64::new(0);
        let mut seed = [0u8; 32];
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if let Some(s) = seed.get_mut(..16) {
            s.copy_from_slice(&t.to_le_bytes());
        }
        if let Some(s) = seed.get_mut(16..24) {
            s.copy_from_slice(&CTR.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        }
        if let Some(s) = seed.get_mut(24..32) {
            s.copy_from_slice(&(self as *const Pool as usize as u64).to_le_bytes());
        }
        for (i, chunk) in out.chunks_mut(32).enumerate() {
            if let Some(s) = seed.get_mut(0) {
                *s ^= i as u8;
            }
            let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &seed);
            for (o, b) in chunk.iter_mut().zip(d.as_ref()) {
                *o = *b;
            }
        }
    }
}
