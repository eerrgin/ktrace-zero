use io_uring::{opcode, types, IoUring};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

/// One counter per cache line so a writer thread and the poll thread
/// do not false-share when they touch different buckets.
#[repr(align(64))]
struct AlignedBucket(AtomicU64);

pub struct RttHistogram {
    buckets: [AlignedBucket; 4],
}

impl RttHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
                AlignedBucket(AtomicU64::new(0)),
            ],
        }
    }

    pub fn record(&self, srtt_us: u32) {
        let idx = if srtt_us < 100 {
            0
        } else if srtt_us < 1_000 {
            1
        } else if srtt_us < 10_000 {
            2
        } else {
            3
        };
        self.buckets[idx].0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> [u64; 4] {
        [
            self.buckets[0].0.load(Ordering::Relaxed),
            self.buckets[1].0.load(Ordering::Relaxed),
            self.buckets[2].0.load(Ordering::Relaxed),
            self.buckets[3].0.load(Ordering::Relaxed),
        ]
    }
}

pub struct AsyncSink {
    ring: IoUring,
    file: File,
}

impl AsyncSink {
    pub fn new(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .open(path)?;
        let ring = IoUring::new(64)?;
        Ok(Self { ring, file })
    }

    /// Offset is explicit. The file is not opened O_APPEND, which would ignore it.
    /// The completion is reaped before return so `buf` can live on the stack.
    pub fn submit_write(&mut self, buf: &[u8], offset: u64) -> std::io::Result<()> {
        let fd = types::Fd(self.file.as_raw_fd());
        let entry = opcode::Write::new(fd, buf.as_ptr(), buf.len() as u32)
            .offset(offset)
            .build()
            .user_data(1);

        unsafe {
            self.ring.submission().push(&entry).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::WouldBlock, "submission queue full")
            })?;
        }
        self.ring.submit_and_wait(1)?;
        let cqe = self
            .ring
            .completion()
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "missing completion"))?;
        let wrote = cqe.result();
        if wrote < 0 {
            return Err(std::io::Error::from_raw_os_error(-wrote));
        }
        if wrote as usize != buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("short write {wrote}"),
            ));
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::RttHistogram;

    #[test]
    fn records_each_latency_bucket() {
        let histogram = RttHistogram::new();
        for sample in [0, 99, 100, 999, 1_000, 9_999, 10_000] {
            histogram.record(sample);
        }
        assert_eq!(histogram.snapshot(), [2, 2, 2, 1]);
    }

    #[test]
    fn snapshots_are_cumulative() {
        let histogram = RttHistogram::new();
        histogram.record(42);
        let first = histogram.snapshot();
        histogram.record(43);
        let second = histogram.snapshot();
        assert_eq!(first, [1, 0, 0, 0]);
        assert_eq!(second, [2, 0, 0, 0]);
    }
}
