use io_uring::{opcode, types, IoUring};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(align(64))]
struct AlignedBucket {
    total: AtomicU64,
    interval: AtomicU64,
}

pub struct RttHistogram {
    buckets: [AlignedBucket; 4],
}

impl RttHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [
                AlignedBucket { total: AtomicU64::new(0), interval: AtomicU64::new(0) },
                AlignedBucket { total: AtomicU64::new(0), interval: AtomicU64::new(0) },
                AlignedBucket { total: AtomicU64::new(0), interval: AtomicU64::new(0) },
                AlignedBucket { total: AtomicU64::new(0), interval: AtomicU64::new(0) },
            ],
        }
    }

    pub fn record(&self, srtt_us: u32) {
        let idx = if srtt_us < 100 { 0 } else if srtt_us < 1_000 { 1 } else if srtt_us < 10_000 { 2 } else { 3 };
        self.buckets[idx].total.fetch_add(1, Ordering::Relaxed);
        self.buckets[idx].interval.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.buckets[i].total.load(Ordering::Relaxed))
    }

    pub fn take_interval(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.buckets[i].interval.swap(0, Ordering::Relaxed))
    }
}

pub struct AsyncSink {
    ring: IoUring,
    file: File,
}

impl AsyncSink {
    pub fn new(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).write(true).read(true).open(path)?;
        let ring = IoUring::new(64)?;
        Ok(Self { ring, file })
    }

    pub fn submit_write(&mut self, buf: &[u8], offset: u64) -> std::io::Result<()> {
        let fd = types::Fd(self.file.as_raw_fd());
        let entry = opcode::Write::new(fd, buf.as_ptr(), buf.len() as u32).offset(offset).build().user_data(1);
        unsafe {
            self.ring.submission().push(&entry).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::WouldBlock, "submission queue full")
            })?;
        }
        self.ring.submit_and_wait(1)?;
        let cqe = self.ring.completion().next().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "missing io_uring completion")
        })?;
        let wrote = cqe.result();
        if wrote < 0 {
            return Err(std::io::Error::from_raw_os_error(-wrote));
        }
        if wrote as usize != buf.len() {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero,
                format!("short write: {wrote} of {} bytes", buf.len())));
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
        for sample in [0, 99, 100, 999, 1_000, 9_999, 10_000] { histogram.record(sample); }
        assert_eq!(histogram.snapshot(), [2, 2, 2, 1]);
    }

    #[test]
    fn interval_counts_reset_without_resetting_totals() {
        let histogram = RttHistogram::new();
        histogram.record(42);
        histogram.record(120);
        assert_eq!(histogram.take_interval(), [1, 1, 0, 0]);
        assert_eq!(histogram.take_interval(), [0, 0, 0, 0]);
        assert_eq!(histogram.snapshot(), [1, 1, 0, 0]);
        histogram.record(43);
        assert_eq!(histogram.take_interval(), [1, 0, 0, 0]);
        assert_eq!(histogram.snapshot(), [2, 1, 0, 0]);
    }
}
