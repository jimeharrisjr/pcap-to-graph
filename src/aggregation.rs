use polars::prelude::*;

use crate::capture::RawPacket;
use crate::ports;

/// An aggregated flow ready to write to AstraeaDB.
#[derive(Debug, Clone)]
pub struct Flow {
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub service_port: Option<u16>,
    pub service_name: Option<String>,
    pub flow_count: u32,
    pub total_bytes: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

/// Aggregate a batch of raw packets into flows grouped by
/// (src_ip, dst_ip, protocol, service_port).
pub fn aggregate_flows(packets: &[RawPacket]) -> Vec<Flow> {
    if packets.is_empty() {
        return Vec::new();
    }

    let src_ips: Vec<&str> = packets.iter().map(|p| p.src_ip.as_str()).collect();
    let dst_ips: Vec<&str> = packets.iter().map(|p| p.dst_ip.as_str()).collect();
    let protocols: Vec<&str> = packets.iter().map(|p| p.protocol.as_str()).collect();
    let packet_sizes: Vec<u32> = packets.iter().map(|p| p.packet_size).collect();
    let timestamps: Vec<u64> = packets.iter().map(|p| p.timestamp_ms).collect();

    let service_ports: Vec<Option<u16>> = packets
        .iter()
        .map(|p| ports::classify_service_port(p.src_port, p.dst_port))
        .collect();

    let df = DataFrame::new(vec![
        Column::new("src_ip".into(), &src_ips),
        Column::new("dst_ip".into(), &dst_ips),
        Column::new("protocol".into(), &protocols),
        Column::new(
            "service_port".into(),
            service_ports
                .iter()
                .map(|p| p.map(|v| v as i32))
                .collect::<Vec<Option<i32>>>(),
        ),
        Column::new("packet_size".into(), &packet_sizes),
        Column::new("timestamp_ms".into(), &timestamps),
    ])
    .expect("Failed to create DataFrame");

    let grouped = df
        .lazy()
        .group_by([
            col("src_ip"),
            col("dst_ip"),
            col("protocol"),
            col("service_port"),
        ])
        .agg([
            col("packet_size").count().alias("flow_count"),
            col("packet_size")
                .cast(DataType::UInt64)
                .sum()
                .alias("total_bytes"),
            col("timestamp_ms").min().alias("first_seen"),
            col("timestamp_ms").max().alias("last_seen"),
        ])
        .collect()
        .expect("Failed to aggregate flows");

    let mut flows = Vec::with_capacity(grouped.height());

    let src_col = grouped.column("src_ip").unwrap().str().unwrap();
    let dst_col = grouped.column("dst_ip").unwrap().str().unwrap();
    let proto_col = grouped.column("protocol").unwrap().str().unwrap();
    let sp_col = grouped.column("service_port").unwrap().i32().unwrap();
    let fc_col = grouped.column("flow_count").unwrap();
    let tb_col = grouped.column("total_bytes").unwrap();
    let fs_col = grouped.column("first_seen").unwrap();
    let ls_col = grouped.column("last_seen").unwrap();

    for i in 0..grouped.height() {
        let service_port = sp_col.get(i).map(|v| v as u16);
        let service_name = service_port.and_then(ports::port_service_name).map(String::from);

        flows.push(Flow {
            src_ip: src_col.get(i).unwrap_or("").to_string(),
            dst_ip: dst_col.get(i).unwrap_or("").to_string(),
            protocol: proto_col.get(i).unwrap_or("IP").to_string(),
            service_port,
            service_name,
            flow_count: fc_col.get(i).unwrap().try_extract::<u32>().unwrap_or(0),
            total_bytes: tb_col.get(i).unwrap().try_extract::<u64>().unwrap_or(0),
            first_seen: fs_col.get(i).unwrap().try_extract::<u64>().unwrap_or(0),
            last_seen: ls_col.get(i).unwrap().try_extract::<u64>().unwrap_or(0),
        });
    }

    flows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::RawPacket;

    fn make_packet(src: &str, dst: &str, proto: &str, sp: u16, dp: u16, size: u32, ts: u64) -> RawPacket {
        RawPacket {
            src_ip: src.to_string(),
            dst_ip: dst.to_string(),
            protocol: proto.to_string(),
            src_port: Some(sp),
            dst_port: Some(dp),
            packet_size: size,
            timestamp_ms: ts,
        }
    }

    #[test]
    fn aggregate_single_flow() {
        let packets = vec![
            make_packet("10.0.0.1", "10.0.0.2", "TCP", 52000, 80, 100, 1000),
            make_packet("10.0.0.1", "10.0.0.2", "TCP", 52000, 80, 200, 2000),
            make_packet("10.0.0.1", "10.0.0.2", "TCP", 52000, 80, 150, 1500),
        ];
        let flows = aggregate_flows(&packets);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].flow_count, 3);
        assert_eq!(flows[0].total_bytes, 450);
        assert_eq!(flows[0].first_seen, 1000);
        assert_eq!(flows[0].last_seen, 2000);
        assert_eq!(flows[0].service_port, Some(80));
        assert_eq!(flows[0].service_name.as_deref(), Some("HTTP"));
    }

    #[test]
    fn aggregate_multiple_flows() {
        let packets = vec![
            make_packet("10.0.0.1", "10.0.0.2", "TCP", 52000, 80, 100, 1000),
            make_packet("10.0.0.1", "10.0.0.3", "UDP", 52000, 53, 64, 1000),
            make_packet("10.0.0.1", "10.0.0.2", "TCP", 52000, 80, 200, 2000),
        ];
        let flows = aggregate_flows(&packets);
        assert_eq!(flows.len(), 2);
    }

    #[test]
    fn aggregate_empty() {
        let flows = aggregate_flows(&[]);
        assert!(flows.is_empty());
    }
}
