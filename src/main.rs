mod aggregation;
mod batch;
mod capture;
mod config;
mod db;
mod ports;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;
use tracing::{error, info, warn};

use crate::batch::BatchAccumulator;
use crate::config::{BatchingMode, Config};

#[derive(Parser)]
#[command(name = "pcap-to-graph", about = "Capture network traffic and write to AstraeaDB as a graph")]
struct Cli {
    /// Path to the TOML configuration file
    #[arg(short, long)]
    config: PathBuf,

    /// Override the capture interface
    #[arg(long)]
    interface: Option<String>,

    /// Override the batching mode ("packet_count" or "time_window")
    #[arg(long)]
    mode: Option<String>,

    /// Override the packet count per batch
    #[arg(long)]
    count: Option<usize>,

    /// Override the time window in seconds
    #[arg(long)]
    window: Option<u64>,
}

fn main() {
    let cli = Cli::parse();

    // Load config
    let mut config = Config::load(&cli.config).unwrap_or_else(|e| {
        eprintln!("Failed to load config from {:?}: {}", cli.config, e);
        std::process::exit(1);
    });

    // Apply CLI overrides
    if let Some(iface) = cli.interface {
        config.capture.interface = iface;
    }
    if let Some(mode) = cli.mode {
        config.batching.mode = match mode.as_str() {
            "packet_count" => BatchingMode::PacketCount,
            "time_window" => BatchingMode::TimeWindow,
            _ => {
                eprintln!("Invalid batching mode: {mode}. Use 'packet_count' or 'time_window'.");
                std::process::exit(1);
            }
        };
    }
    if let Some(count) = cli.count {
        config.batching.packet_count = count;
    }
    if let Some(window) = cli.window {
        config.batching.time_window_secs = window;
    }

    // Initialize tracing
    let env_filter = tracing_subscriber::EnvFilter::try_new(&config.output.log_level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    info!(
        interface = %config.capture.interface,
        mode = ?config.batching.mode,
        "Starting pcap-to-graph"
    );

    // Set up shutdown flag
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::SeqCst);
    })
    .expect("Failed to set Ctrl-C handler");

    // Run the async main loop
    let rt = tokio::runtime::Runtime::new().expect("Failed to create Tokio runtime");
    rt.block_on(async_main(config, shutdown));
}

async fn async_main(config: Config, shutdown: Arc<AtomicBool>) {
    // Connect to AstraeaDB
    let mut client = match db::AstraeaClient::connect(&config.database.host, config.database.grpc_port).await {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to connect to AstraeaDB: {}", e);
            return;
        }
    };
    info!("Connected to AstraeaDB at {}:{}", config.database.host, config.database.grpc_port);

    // Open capture channel
    let mut cap = match capture::PacketCapture::open(
        &config.capture.interface,
        config.capture.promiscuous,
    ) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to open capture on {}: {}", config.capture.interface, e);
            return;
        }
    };

    // Set up batching
    let mut batcher = BatchAccumulator::new(&config.batching);

    let mut total_packets: u64 = 0;
    let mut total_flows: u64 = 0;

    info!(
        "Capturing on '{}' with BPF filter '{}'. Press Ctrl-C to stop.",
        config.capture.interface, config.capture.bpf_filter
    );

    // Main loop
    while !shutdown.load(Ordering::SeqCst) {
        let raw = match cap.next_packet() {
            Some(pkt) => pkt,
            None => continue,
        };

        total_packets += 1;

        if let Some(batch) = batcher.add_packet(raw) {
            let flows = aggregation::aggregate_flows(&batch);
            let n_flows = flows.len() as u64;

            if let Err(e) = client.write_batch(&flows).await {
                warn!("Failed to write batch: {}", e);
            }

            total_flows += n_flows;
            let unique_ips = client.cached_node_count();
            info!(
                packets = total_packets,
                flows = total_flows,
                unique_ips = unique_ips,
                batch_flows = n_flows,
                "Batch written"
            );
        }
    }

    // Flush partial batch
    if let Some(batch) = batcher.flush() {
        info!("Flushing {} remaining packets", batch.len());
        let flows = aggregation::aggregate_flows(&batch);
        let n_flows = flows.len() as u64;
        if let Err(e) = client.write_batch(&flows).await {
            warn!("Failed to write final batch: {}", e);
        }
        total_flows += n_flows;
    }

    info!(
        total_packets = total_packets,
        total_flows = total_flows,
        unique_ips = client.cached_node_count(),
        "Capture stopped. Final totals."
    );
}
