use std::time::Instant;

use crate::capture::RawPacket;
use crate::config::{BatchingConfig, BatchingMode};

pub struct BatchAccumulator {
    mode: BatchingMode,
    packet_count_threshold: usize,
    time_window_secs: u64,
    buffer: Vec<RawPacket>,
    window_start: Instant,
}

impl BatchAccumulator {
    pub fn new(config: &BatchingConfig) -> Self {
        Self {
            mode: config.mode,
            packet_count_threshold: config.packet_count,
            time_window_secs: config.time_window_secs,
            buffer: Vec::new(),
            window_start: Instant::now(),
        }
    }

    /// Add a packet and return `Some(batch)` when the batch is ready to flush.
    pub fn add_packet(&mut self, pkt: RawPacket) -> Option<Vec<RawPacket>> {
        self.buffer.push(pkt);

        match self.mode {
            BatchingMode::PacketCount => {
                if self.buffer.len() >= self.packet_count_threshold {
                    Some(self.take_buffer())
                } else {
                    None
                }
            }
            BatchingMode::TimeWindow => {
                if self.window_start.elapsed().as_secs() >= self.time_window_secs {
                    Some(self.take_buffer())
                } else {
                    None
                }
            }
        }
    }

    /// Flush any remaining packets (for graceful shutdown).
    pub fn flush(&mut self) -> Option<Vec<RawPacket>> {
        if self.buffer.is_empty() {
            None
        } else {
            Some(self.take_buffer())
        }
    }

    fn take_buffer(&mut self) -> Vec<RawPacket> {
        self.window_start = Instant::now();
        std::mem::take(&mut self.buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_packet(src_ip: &str) -> RawPacket {
        RawPacket {
            src_ip: src_ip.to_string(),
            dst_ip: "10.0.0.1".to_string(),
            protocol: "TCP".to_string(),
            src_port: Some(12345),
            dst_port: Some(80),
            packet_size: 100,
            timestamp_ms: 1000,
        }
    }

    #[test]
    fn packet_count_mode() {
        let config = BatchingConfig {
            mode: BatchingMode::PacketCount,
            packet_count: 3,
            time_window_secs: 10,
        };
        let mut batcher = BatchAccumulator::new(&config);

        assert!(batcher.add_packet(make_packet("1.1.1.1")).is_none());
        assert!(batcher.add_packet(make_packet("2.2.2.2")).is_none());
        let batch = batcher.add_packet(make_packet("3.3.3.3"));
        assert!(batch.is_some());
        assert_eq!(batch.unwrap().len(), 3);
    }

    #[test]
    fn flush_partial() {
        let config = BatchingConfig {
            mode: BatchingMode::PacketCount,
            packet_count: 100,
            time_window_secs: 10,
        };
        let mut batcher = BatchAccumulator::new(&config);
        batcher.add_packet(make_packet("1.1.1.1"));
        batcher.add_packet(make_packet("2.2.2.2"));

        let batch = batcher.flush();
        assert!(batch.is_some());
        assert_eq!(batch.unwrap().len(), 2);
        assert!(batcher.flush().is_none());
    }
}
