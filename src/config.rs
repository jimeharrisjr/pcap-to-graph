use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub batching: BatchingConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub output: OutputConfig,
}

#[derive(Debug, Deserialize)]
pub struct CaptureConfig {
    #[serde(default = "default_interface")]
    pub interface: String,
    #[serde(default = "default_bpf_filter")]
    pub bpf_filter: String,
    #[serde(default = "default_true")]
    pub promiscuous: bool,
}

#[derive(Debug, Deserialize)]
pub struct BatchingConfig {
    #[serde(default = "default_batching_mode")]
    pub mode: BatchingMode,
    #[serde(default = "default_packet_count")]
    pub packet_count: usize,
    #[serde(default = "default_time_window")]
    pub time_window_secs: u64,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BatchingMode {
    PacketCount,
    TimeWindow,
}

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_grpc_port")]
    pub grpc_port: u16,
}

#[derive(Debug, Deserialize)]
pub struct OutputConfig {
    #[serde(default)]
    pub watched_ports: Vec<u16>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

// --- Defaults ---

fn default_interface() -> String {
    "en0".to_string()
}
fn default_bpf_filter() -> String {
    "ip".to_string()
}
fn default_true() -> bool {
    true
}
fn default_batching_mode() -> BatchingMode {
    BatchingMode::PacketCount
}
fn default_packet_count() -> usize {
    50
}
fn default_time_window() -> u64 {
    10
}
fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_grpc_port() -> u16 {
    50051
}
fn default_log_level() -> String {
    "info".to_string()
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: default_interface(),
            bpf_filter: default_bpf_filter(),
            promiscuous: default_true(),
        }
    }
}

impl Default for BatchingConfig {
    fn default() -> Self {
        Self {
            mode: default_batching_mode(),
            packet_count: default_packet_count(),
            time_window_secs: default_time_window(),
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            grpc_port: default_grpc_port(),
        }
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            watched_ports: Vec::new(),
            log_level: default_log_level(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&contents)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        if self.batching.mode == BatchingMode::PacketCount && self.batching.packet_count == 0 {
            return Err("batching.packet_count must be > 0 when mode = packet_count".into());
        }
        if self.batching.mode == BatchingMode::TimeWindow && self.batching.time_window_secs == 0 {
            return Err("batching.time_window_secs must be > 0 when mode = time_window".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_config() {
        let toml_str = r#"
[capture]
interface = "eth0"
bpf_filter = "tcp"
promiscuous = false

[batching]
mode = "time_window"
packet_count = 100
time_window_secs = 30

[database]
host = "10.0.0.1"
grpc_port = 9090

[output]
watched_ports = [22, 80, 443]
log_level = "debug"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.capture.interface, "eth0");
        assert!(!config.capture.promiscuous);
        assert_eq!(config.batching.mode, BatchingMode::TimeWindow);
        assert_eq!(config.batching.time_window_secs, 30);
        assert_eq!(config.database.grpc_port, 9090);
        assert_eq!(config.output.watched_ports, vec![22, 80, 443]);
    }

    #[test]
    fn parse_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.capture.interface, "en0");
        assert_eq!(config.batching.mode, BatchingMode::PacketCount);
        assert_eq!(config.batching.packet_count, 50);
        assert_eq!(config.database.host, "127.0.0.1");
    }

    #[test]
    fn validate_zero_packet_count() {
        let toml_str = r#"
[batching]
mode = "packet_count"
packet_count = 0
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.validate().is_err());
    }
}
