use std::collections::HashMap;
use std::sync::LazyLock;

static WELL_KNOWN_PORTS: LazyLock<HashMap<u16, &'static str>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    // Well-known ports (0-1023)
    m.insert(7, "Echo");
    m.insert(20, "FTP-data");
    m.insert(21, "FTP");
    m.insert(22, "SSH");
    m.insert(23, "Telnet");
    m.insert(25, "SMTP");
    m.insert(43, "WHOIS");
    m.insert(53, "DNS");
    m.insert(67, "DHCP-server");
    m.insert(68, "DHCP-client");
    m.insert(69, "TFTP");
    m.insert(80, "HTTP");
    m.insert(88, "Kerberos");
    m.insert(110, "POP3");
    m.insert(111, "RPCbind");
    m.insert(119, "NNTP");
    m.insert(123, "NTP");
    m.insert(135, "MS-RPC");
    m.insert(137, "NetBIOS-NS");
    m.insert(138, "NetBIOS-DGM");
    m.insert(139, "NetBIOS-SSN");
    m.insert(143, "IMAP");
    m.insert(161, "SNMP");
    m.insert(162, "SNMP-trap");
    m.insert(179, "BGP");
    m.insert(194, "IRC");
    m.insert(389, "LDAP");
    m.insert(443, "HTTPS");
    m.insert(445, "SMB");
    m.insert(464, "Kerberos-pw");
    m.insert(465, "SMTPS");
    m.insert(500, "ISAKMP");
    m.insert(514, "Syslog");
    m.insert(515, "LPD");
    m.insert(520, "RIP");
    m.insert(530, "RPC");
    m.insert(543, "Klogin");
    m.insert(544, "Kshell");
    m.insert(546, "DHCPv6-client");
    m.insert(547, "DHCPv6-server");
    m.insert(554, "RTSP");
    m.insert(587, "Submission");
    m.insert(593, "MS-DCOM");
    m.insert(631, "IPP");
    m.insert(636, "LDAPS");
    m.insert(691, "MS-Exchange");
    m.insert(749, "Kerberos-admin");
    m.insert(853, "DNS-over-TLS");
    m.insert(873, "rsync");
    m.insert(902, "VMware");
    m.insert(993, "IMAPS");
    m.insert(995, "POP3S");
    // Registered / common ports (1024+)
    m.insert(1080, "SOCKS");
    m.insert(1194, "OpenVPN");
    m.insert(1433, "MS-SQL");
    m.insert(1434, "MS-SQL-Browser");
    m.insert(1521, "Oracle");
    m.insert(1723, "PPTP");
    m.insert(1883, "MQTT");
    m.insert(2049, "NFS");
    m.insert(2181, "ZooKeeper");
    m.insert(2375, "Docker");
    m.insert(2376, "Docker-TLS");
    m.insert(3000, "Grafana");
    m.insert(3306, "MySQL");
    m.insert(3389, "RDP");
    m.insert(3478, "STUN");
    m.insert(4443, "Pharos");
    m.insert(4500, "IPsec-NAT");
    m.insert(5000, "UPnP");
    m.insert(5060, "SIP");
    m.insert(5061, "SIP-TLS");
    m.insert(5222, "XMPP");
    m.insert(5228, "Google-Play");
    m.insert(5353, "mDNS");
    m.insert(5432, "PostgreSQL");
    m.insert(5671, "AMQP-TLS");
    m.insert(5672, "AMQP");
    m.insert(5900, "VNC");
    m.insert(5984, "CouchDB");
    m.insert(6379, "Redis");
    m.insert(6443, "Kubernetes");
    m.insert(6514, "Syslog-TLS");
    m.insert(6660, "IRC-alt");
    m.insert(6667, "IRC");
    m.insert(6697, "IRC-TLS");
    m.insert(7001, "WebLogic");
    m.insert(7474, "Neo4j");
    m.insert(7687, "Bolt");
    m.insert(8000, "HTTP-alt");
    m.insert(8080, "HTTP-proxy");
    m.insert(8081, "HTTP-alt2");
    m.insert(8443, "HTTPS-alt");
    m.insert(8500, "Consul");
    m.insert(8883, "MQTT-TLS");
    m.insert(8888, "HTTP-alt3");
    m.insert(9000, "SonarQube");
    m.insert(9042, "Cassandra");
    m.insert(9090, "Prometheus");
    m.insert(9092, "Kafka");
    m.insert(9200, "Elasticsearch");
    m.insert(9300, "ES-transport");
    m.insert(9418, "Git");
    m.insert(10000, "Webmin");
    m.insert(11211, "Memcached");
    m.insert(15672, "RabbitMQ-mgmt");
    m.insert(27017, "MongoDB");
    m.insert(27018, "MongoDB-shard");
    m.insert(27019, "MongoDB-config");
    m.insert(50000, "SAP");
    m
});

/// Classify the service port from a source/destination port pair.
///
/// Three-tier heuristic:
/// 1. If exactly one port is in the privileged range (< 1024), it is the service port.
/// 2. If exactly one port appears in the well-known ports table, it wins.
/// 3. Otherwise the lower port number is chosen.
///
/// Returns `None` if either port is `None`.
pub fn classify_service_port(src_port: Option<u16>, dst_port: Option<u16>) -> Option<u16> {
    let (s, d) = match (src_port, dst_port) {
        (Some(s), Some(d)) => (s, d),
        _ => return None,
    };

    let s_priv = s < 1024;
    let d_priv = d < 1024;

    // Tier 1: exactly one is privileged
    if s_priv != d_priv {
        return if s_priv { Some(s) } else { Some(d) };
    }

    // Tier 2: exactly one is a well-known port
    let s_known = WELL_KNOWN_PORTS.contains_key(&s);
    let d_known = WELL_KNOWN_PORTS.contains_key(&d);
    if s_known != d_known {
        return if s_known { Some(s) } else { Some(d) };
    }

    // Tier 3: lower port wins
    Some(s.min(d))
}

/// Look up the service name for a port number.
pub fn port_service_name(port: u16) -> Option<&'static str> {
    WELL_KNOWN_PORTS.get(&port).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_privileged_vs_ephemeral() {
        assert_eq!(classify_service_port(Some(52000), Some(443)), Some(443));
        assert_eq!(classify_service_port(Some(80), Some(52000)), Some(80));
    }

    #[test]
    fn classify_known_port_wins() {
        // Both above 1024, but 3306 is known (MySQL)
        assert_eq!(classify_service_port(Some(50000), Some(3306)), Some(3306));
        assert_eq!(classify_service_port(Some(3306), Some(50001)), Some(3306));
    }

    #[test]
    fn classify_lower_port_fallback() {
        // Neither known, neither privileged
        assert_eq!(classify_service_port(Some(40000), Some(30000)), Some(30000));
    }

    #[test]
    fn classify_none_input() {
        assert_eq!(classify_service_port(None, Some(80)), None);
        assert_eq!(classify_service_port(Some(80), None), None);
        assert_eq!(classify_service_port(None, None), None);
    }

    #[test]
    fn service_name_lookup() {
        assert_eq!(port_service_name(443), Some("HTTPS"));
        assert_eq!(port_service_name(3306), Some("MySQL"));
        assert_eq!(port_service_name(65535), None);
    }
}
