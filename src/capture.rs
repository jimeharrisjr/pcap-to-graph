use pnet::datalink::{self, Channel, Config, NetworkInterface};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;
use pnet::packet::Packet;
use std::time::{SystemTime, UNIX_EPOCH};

/// A parsed packet with extracted flow-relevant fields.
#[derive(Debug, Clone)]
pub struct RawPacket {
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub packet_size: u32,
    pub timestamp_ms: u64,
}

pub struct PacketCapture {
    rx: Box<dyn datalink::DataLinkReceiver>,
}

impl PacketCapture {
    pub fn open(interface_name: &str, promiscuous: bool) -> Result<Self, String> {
        let interfaces = datalink::interfaces();
        let interface = interfaces
            .into_iter()
            .find(|iface: &NetworkInterface| iface.name == interface_name)
            .ok_or_else(|| format!("Interface '{}' not found", interface_name))?;

        let mut config = Config::default();
        config.promiscuous = promiscuous;

        match datalink::channel(&interface, config) {
            Ok(Channel::Ethernet(_tx, rx)) => Ok(PacketCapture { rx }),
            Ok(_) => Err("Unsupported channel type".to_string()),
            Err(e) => Err(format!("Failed to open datalink channel: {}", e)),
        }
    }

    pub fn next_packet(&mut self) -> Option<RawPacket> {
        match self.rx.next() {
            Ok(frame) => parse_ethernet_frame(frame),
            Err(_) => None,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn parse_ethernet_frame(frame: &[u8]) -> Option<RawPacket> {
    let eth = EthernetPacket::new(frame)?;
    match eth.get_ethertype() {
        EtherTypes::Ipv4 => parse_ipv4(eth.payload()),
        EtherTypes::Ipv6 => parse_ipv6(eth.payload()),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8]) -> Option<RawPacket> {
    let ipv4 = Ipv4Packet::new(data)?;
    let src_ip = ipv4.get_source().to_string();
    let dst_ip = ipv4.get_destination().to_string();
    let packet_size = ipv4.get_total_length() as u32;
    let next = ipv4.get_next_level_protocol();

    let (protocol, src_port, dst_port) = parse_transport(next, ipv4.payload());

    Some(RawPacket {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_size,
        timestamp_ms: now_ms(),
    })
}

fn parse_ipv6(data: &[u8]) -> Option<RawPacket> {
    let ipv6 = Ipv6Packet::new(data)?;
    let src_ip = ipv6.get_source().to_string();
    let dst_ip = ipv6.get_destination().to_string();
    let packet_size = (ipv6.get_payload_length() as u32) + 40; // IPv6 header is 40 bytes
    let next = ipv6.get_next_header();

    let (protocol, src_port, dst_port) = parse_transport(next, ipv6.payload());

    Some(RawPacket {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_size,
        timestamp_ms: now_ms(),
    })
}

fn parse_transport(
    next: pnet::packet::ip::IpNextHeaderProtocol,
    payload: &[u8],
) -> (String, Option<u16>, Option<u16>) {
    match next {
        IpNextHeaderProtocols::Tcp => {
            if let Some(tcp) = TcpPacket::new(payload) {
                ("TCP".to_string(), Some(tcp.get_source()), Some(tcp.get_destination()))
            } else {
                ("TCP".to_string(), None, None)
            }
        }
        IpNextHeaderProtocols::Udp => {
            if let Some(udp) = UdpPacket::new(payload) {
                ("UDP".to_string(), Some(udp.get_source()), Some(udp.get_destination()))
            } else {
                ("UDP".to_string(), None, None)
            }
        }
        IpNextHeaderProtocols::Icmp => ("ICMP".to_string(), None, None),
        IpNextHeaderProtocols::Icmpv6 => ("ICMPv6".to_string(), None, None),
        other => (format!("IP({})", other.0), None, None),
    }
}
