# pcap-to-graph

High-performance network traffic capture and graph ingestion for [AstraeaDB](https://github.com/your-org/astraeadb).

Captures live network traffic using `pnet`, aggregates packets into flows using Polars DataFrames, and writes them to AstraeaDB as a graph via gRPC — IP addresses become nodes, flows become edges.

## Architecture

```
┌─────────────┐    ┌──────────────┐    ┌──────────────┐    ┌────────────┐
│  pnet        │ →  │  Batch       │ →  │  Polars      │ →  │  gRPC      │
│  capture     │    │  accumulator │    │  aggregation │    │  writer    │
│  (raw pkts)  │    │  (count/time)│    │  (DataFrames)│    │  (tonic)   │
└─────────────┘    └──────────────┘    └──────────────┘    └────────────┘
```

## Build

```bash
cargo build --release
```

> **Note:** Requires `libpcap` development headers. On macOS these are included with Xcode Command Line Tools. On Debian/Ubuntu: `sudo apt install libpcap-dev`.

## Usage

```bash
# Copy and edit the example config
cp config.example.toml config.toml

# Run with sudo (simplest approach)
sudo ./target/release/pcap-to-graph --config config.toml

# Or without sudo if you've granted capture permissions (see below)
./target/release/pcap-to-graph --config config.toml
```

## Running Without Root

Raw packet capture normally requires root privileges. You can grant non-root
users capture permission on every major platform so that `sudo` is not needed.

### macOS — `access_bpf` Group

On macOS, capture requires read/write access to `/dev/bpf*` devices. If you
have Wireshark installed, its ChmodBPF installer has already done this for you —
just make sure your user is in the `access_bpf` group.

**Manual setup:**

```bash
# Create the group (skip if it already exists)
sudo dseditgroup -o create access_bpf

# Add your user
sudo dseditgroup -o edit -a "$USER" -t user access_bpf

# Set permissions on current BPF devices
sudo chgrp access_bpf /dev/bpf*
sudo chmod g+rw /dev/bpf*
```

macOS recreates `/dev/bpf*` on reboot, so you need a LaunchDaemon to persist
this. Create `/Library/LaunchDaemons/com.pcap-to-graph.chmodbpf.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.pcap-to-graph.chmodbpf</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>chgrp access_bpf /dev/bpf* &amp;&amp; chmod g+rw /dev/bpf*</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```

Then load it:

```bash
sudo chown root:wheel /Library/LaunchDaemons/com.pcap-to-graph.chmodbpf.plist
sudo chmod 644 /Library/LaunchDaemons/com.pcap-to-graph.chmodbpf.plist
sudo launchctl load /Library/LaunchDaemons/com.pcap-to-graph.chmodbpf.plist
```

Log out and back in (or reboot) for group membership to take effect.

### Linux (All Distros) — `setcap cap_net_raw`

The preferred approach on Linux is POSIX file capabilities. This grants only
raw-socket access to the binary, without full root:

```bash
sudo setcap 'cap_net_raw+eip' ./target/release/pcap-to-graph

# Verify
getcap ./target/release/pcap-to-graph
```

To restrict capture to a specific group of users:

```bash
sudo groupadd -r pcap
sudo usermod -aG pcap "$USER"
sudo chgrp pcap ./target/release/pcap-to-graph
sudo chmod 750 ./target/release/pcap-to-graph
sudo setcap 'cap_net_raw+eip' ./target/release/pcap-to-graph
```

Log out and back in for the group change to take effect.

> **Note:** Capabilities are cleared when the binary is overwritten (e.g.,
> after `cargo build`), so reapply `setcap` after each rebuild.

### Debian / Ubuntu

Debian and Ubuntu provide a streamlined setup via the `wireshark-common`
package. You can reuse its `wireshark` group:

```bash
# Creates the wireshark group and configures dumpcap
sudo dpkg-reconfigure wireshark-common
# Select "Yes" when prompted

# Add your user to the group
sudo usermod -aG wireshark "$USER"

# Grant the same capability to pcap-to-graph
sudo setcap 'cap_net_raw+eip' ./target/release/pcap-to-graph
sudo chgrp wireshark ./target/release/pcap-to-graph
sudo chmod 750 ./target/release/pcap-to-graph
```

### Fedora / RHEL / CentOS

There is no `dpkg-reconfigure` equivalent — set up capabilities and a group
manually:

```bash
sudo groupadd -r pcap
sudo usermod -aG pcap "$USER"
sudo chgrp pcap ./target/release/pcap-to-graph
sudo chmod 750 ./target/release/pcap-to-graph
sudo setcap 'cap_net_raw,cap_net_admin+eip' ./target/release/pcap-to-graph
```

If SELinux blocks capture despite correct permissions, check
`sudo ausearch -m avc -ts recent` for denials.

### Arch Linux

The `wireshark-cli` package automatically creates a `wireshark` group and
sets capabilities via a pacman hook:

```bash
sudo pacman -S wireshark-cli
sudo usermod -aG wireshark "$USER"

# Grant the same capability to pcap-to-graph
sudo setcap 'cap_net_raw+eip' ./target/release/pcap-to-graph
sudo chgrp wireshark ./target/release/pcap-to-graph
sudo chmod 750 ./target/release/pcap-to-graph
```

### Quick Reference

| Platform | Group | Key Command | Persists Across Rebuilds? |
|----------|-------|-------------|---------------------------|
| macOS | `access_bpf` | `chgrp access_bpf /dev/bpf*` + LaunchDaemon | Yes (device-level) |
| Linux (general) | `pcap` (custom) | `setcap 'cap_net_raw+eip' <binary>` | No — reapply after rebuild |
| Debian/Ubuntu | `wireshark` | `dpkg-reconfigure wireshark-common` | No — reapply after rebuild |
| Fedora/RHEL | `pcap` (custom) | `setcap` + `chgrp` manually | No — reapply after rebuild |
| Arch | `wireshark` | `pacman -S wireshark-cli` | No — reapply after rebuild |

### Security Considerations

- Any user with raw capture capability can see **all** network traffic on the
  machine, including other users' sessions. Only grant access to trusted users.
- `setcap cap_net_raw` is strictly preferred over `chmod u+s` (setuid-root) —
  it grants only raw socket access, not full root.
- Capabilities only work on compiled ELF binaries, not scripts.

### CLI Options

| Flag | Description |
|------|-------------|
| `--config <path>` | Path to TOML config file (required) |
| `--interface <name>` | Override capture interface |
| `--mode <mode>` | Override batching mode (`packet_count` or `time_window`) |
| `--count <n>` | Override packets per batch |
| `--window <secs>` | Override time window in seconds |

## Configuration

See [`config.example.toml`](config.example.toml) for a fully documented example.

### Sections

- **`[capture]`** — Network interface, BPF filter, promiscuous mode
- **`[batching]`** — Batch by packet count or time window
- **`[database]`** — AstraeaDB gRPC host and port
- **`[output]`** — Watched ports for enrichment, log level

### Batching Modes

- **`packet_count`** — Flush after collecting N packets (default: 50)
- **`time_window`** — Flush every T seconds regardless of packet count

## Graph Model

- **Nodes** — Label: `IPAddress`, properties: `{ip: "x.x.x.x"}`
- **Edges** — Type: protocol (TCP, UDP, ICMP, etc.), properties:
  - `service_port` — Classified service port (see heuristic below)
  - `service_name` — Human-readable name (e.g., "HTTPS", "SSH")
  - `flow_count` — Number of packets in the flow
  - `total_bytes` — Sum of packet sizes
  - `valid_from` / `valid_to` — Temporal window (epoch milliseconds)

### Port Classification Heuristic

1. If exactly one port is privileged (< 1024), it's the service port
2. If exactly one port is in the well-known ports table, it wins
3. Otherwise, the lower port number is chosen

## Testing

```bash
cargo test
```

## License

See the project license file.
