//! Direct-to-Origin WAF Bypass Auditing for `redguard doctor`.
//!
//! Parses Linux `/proc/net/tcp` and `/proc/net/tcp6` LISTEN sockets in pure Rust
//! and detects backend application ports or internal hub/dashboard ports bound to
//! wildcard (`0.0.0.0` / `::`) or non-loopback interfaces that allow attackers to
//! bypass Cloudflare, Nginx, or RedGuard Proxy by connecting directly to the
//! origin host IP.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Serialize;

/// Standard reverse-proxy / WAF front-door ports.
pub const DEFAULT_PROXY_PORTS: &[u16] = &[80, 443];

/// Common backend application / origin server ports that should normally be
/// bound to loopback behind a reverse proxy or WAF.
pub const BACKEND_APP_PORTS: &[u16] = &[
    3000, 3001, 3800, 4000, 5000, 5173, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090,
];

/// Internal hub / dashboard ports that must never be exposed on wildcard or
/// non-loopback interfaces.
pub const INTERNAL_HUB_PORTS: &[u16] = &[8765, 8787];

/// A parsed TCP `LISTEN` socket from `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListenSocket {
    pub addr: String,
    pub port: u16,
    pub is_wildcard: bool,
    pub is_loopback: bool,
}

/// A finding emitted when a backend origin or internal dashboard port is
/// reachable outside loopback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OriginFinding {
    pub severity: &'static str,
    pub port: u16,
    pub addr: String,
    pub issue: String,
    pub remediation: String,
}

/// Parses Linux `/proc/net/tcp` (`is_v6 = false`) or `/proc/net/tcp6`
/// (`is_v6 = true`) content and returns all `TCP_LISTEN` (state `0A`) sockets.
///
/// Header lines, non-listening sockets, and malformed entries are silently
/// skipped.
pub fn parse_proc_net_tcp(content: &str, is_v6: bool) -> Vec<ListenSocket> {
    content
        .lines()
        .filter_map(|line| parse_proc_net_line(line, is_v6))
        .collect()
}

fn parse_proc_net_line(line: &str, is_v6: bool) -> Option<ListenSocket> {
    let mut fields = line.split_whitespace();
    let _sl = fields.next()?;
    let local_endpoint = fields.next()?;
    let _remote_endpoint = fields.next()?;
    let state = fields.next()?;

    // TCP_LISTEN == 0x0A in Linux /proc/net/tcp{,6}.
    if !state.eq_ignore_ascii_case("0A") {
        return None;
    }

    let (addr_hex, port_hex) = local_endpoint.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let (addr, is_wildcard, is_loopback) = if is_v6 {
        decode_ipv6_hex(addr_hex)?
    } else {
        decode_ipv4_hex(addr_hex)?
    };

    Some(ListenSocket {
        addr,
        port,
        is_wildcard,
        is_loopback,
    })
}

/// Decodes an 8-hex-character little-endian IPv4 address from `/proc/net/tcp`.
///
/// Examples: `00000000` -> `0.0.0.0`, `0100007F` -> `127.0.0.1`.
fn decode_ipv4_hex(hex: &str) -> Option<(String, bool, bool)> {
    if hex.len() != 8 || !hex.is_ascii() {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    let ip = Ipv4Addr::from(raw.to_le_bytes());
    Some((ip.to_string(), ip.is_unspecified(), ip.is_loopback()))
}

/// Decodes a 32-hex-character IPv6 address (four little-endian 32-bit words)
/// from `/proc/net/tcp6`.
///
/// Examples:
/// - `00000000000000000000000000000000` -> `::`
/// - `00000000000000000000000001000000` -> `::1`
fn decode_ipv6_hex(hex: &str) -> Option<(String, bool, bool)> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let ip = Ipv6Addr::from(bytes);
    let is_wildcard =
        ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified());
    let is_loopback = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
    Some((ip.to_string(), is_wildcard, is_loopback))
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !is_cgnat
}

fn is_public_addr(addr: &str) -> bool {
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_public_v4(v4),
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_unspecified() && !is_ula && !is_link_local
        }
        Err(_) => false,
    }
}

/// Audits parsed listening sockets for Direct-to-Origin WAF Bypass risks and
/// exposed internal hub/dashboard ports.
///
/// - `HIGH`: An internal dashboard/hub port (`8765`, `8787`) is bound to a
///   wildcard or non-loopback interface.
/// - `HIGH`: A backend application port is bound to a wildcard or non-loopback
///   interface while a reverse proxy/WAF is listening on `80`/`443` or any port
///   in `proxy_ports`.
/// - `WARN`: A backend application port is bound to wildcard (or a public
///   interface) without an obvious local reverse proxy listening.
/// - Clean (`0` findings) when backend and internal ports bind strictly to
///   `127.0.0.1` or `::1`.
pub fn audit_origin_isolation(sockets: &[ListenSocket], proxy_ports: &[u16]) -> Vec<OriginFinding> {
    let has_front_proxy = sockets
        .iter()
        .any(|s| DEFAULT_PROXY_PORTS.contains(&s.port) || proxy_ports.contains(&s.port));

    let mut seen: BTreeSet<(u16, &str)> = BTreeSet::new();
    let mut findings = Vec::new();

    for socket in sockets {
        if socket.is_loopback {
            continue;
        }

        let port = socket.port;
        let addr = socket.addr.as_str();

        if !seen.insert((port, addr)) {
            continue;
        }

        if INTERNAL_HUB_PORTS.contains(&port) {
            findings.push(OriginFinding {
                severity: "HIGH",
                port,
                addr: socket.addr.clone(),
                issue: format!(
                    "Internal dashboard/hub port {port} is exposed on {addr} (non-loopback), allowing unauthorized direct access"
                ),
                remediation: format!(
                    "Bind the internal dashboard/hub strictly to 127.0.0.1:{port} (or [::1]:{port}) and restrict access via SSH tunnel, VPN, or an authenticated reverse proxy"
                ),
            });
            continue;
        }

        if !BACKEND_APP_PORTS.contains(&port) || proxy_ports.contains(&port) {
            continue;
        }

        if has_front_proxy {
            findings.push(OriginFinding {
                severity: "HIGH",
                port,
                addr: socket.addr.clone(),
                issue: format!(
                    "Direct-to-Origin WAF Bypass: backend app port {port} is exposed on {addr} alongside an active front proxy/WAF, allowing attackers to hit the origin IP directly"
                ),
                remediation: format!(
                    "Bind the backend application to 127.0.0.1:{port} (or [::1]:{port}) or restrict port {port} via firewall (ufw/nftables) to the reverse proxy subnet only"
                ),
            });
        } else if socket.is_wildcard || is_public_addr(addr) {
            findings.push(OriginFinding {
                severity: "WARN",
                port,
                addr: socket.addr.clone(),
                issue: format!(
                    "Backend app port {port} is exposed on {addr} without an obvious local reverse proxy/WAF, risking direct-to-origin exposure"
                ),
                remediation: format!(
                    "Front the application with a reverse proxy/WAF on ports 80/443 and bind the backend to 127.0.0.1:{port} (or restrict port {port} at the firewall to trusted proxy IP ranges)"
                ),
            });
        }
    }

    findings.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.addr.cmp(&b.addr))
    });

    findings
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "HIGH" => 0,
        "WARN" => 1,
        _ => 2,
    }
}

/// Reads `<proc_root>/net/tcp` and `<proc_root>/net/tcp6` and runs
/// [`audit_origin_isolation`].
///
/// Designed to accept `/proc` on live Linux hosts or a temporary fake `proc`
/// directory in tests without requiring root privileges.
pub fn audit_host_proc(proc_root: &Path, proxy_ports: &[u16]) -> Vec<OriginFinding> {
    let mut sockets = Vec::new();

    if let Ok(tcp) = fs::read_to_string(proc_root.join("net").join("tcp")) {
        sockets.extend(parse_proc_net_tcp(&tcp, false));
    }
    if let Ok(tcp6) = fs::read_to_string(proc_root.join("net").join("tcp6")) {
        sockets.extend(parse_proc_net_tcp(&tcp6, true));
    }

    audit_origin_isolation(&sockets, proxy_ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PROC_TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    struct TempProcRoot {
        path: PathBuf,
    }

    impl TempProcRoot {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("redguard_origin_guard_{pid}_{id}"));
            fs::create_dir_all(path.join("net")).expect("create fake proc/net dir");
            Self { path }
        }

        fn write_tcp(&self, content: &str) {
            fs::write(self.path.join("net").join("tcp"), content).expect("write net/tcp");
        }

        fn write_tcp6(&self, content: &str) {
            fs::write(self.path.join("net").join("tcp6"), content).expect("write net/tcp6");
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempProcRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_ipv4_hex_decoding_and_listen_state_filtering() {
        let tcp = format!(
            "{PROC_TCP_HEADER}\n\
              0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0\n\
              1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1002 1 0\n\
              2: 0A7100CB:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1003 1 0\n\
              3: 00000000:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 1004 1 0\n\
              4: 00000000:01BB 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 1005 1 0\n"
        );

        let sockets = parse_proc_net_tcp(&tcp, false);
        assert_eq!(
            sockets,
            vec![
                ListenSocket {
                    addr: "0.0.0.0".into(),
                    port: 80,
                    is_wildcard: true,
                    is_loopback: false,
                },
                ListenSocket {
                    addr: "127.0.0.1".into(),
                    port: 3000,
                    is_wildcard: false,
                    is_loopback: true,
                },
                ListenSocket {
                    addr: "203.0.113.10".into(),
                    port: 8080,
                    is_wildcard: false,
                    is_loopback: false,
                },
            ]
        );
    }

    #[test]
    fn parse_ipv6_hex_decoding_wildcard_loopback_and_v4_mapped() {
        let tcp6 = format!(
            "{PROC_TCP_HEADER}\n\
              0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0\n\
              1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2002 1 0\n\
              2: 0000000000000000FFFF00000100007F:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2003 1 0\n\
              3: 0000000000000000FFFF000000000000:1388 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2004 1 0\n"
        );

        let sockets = parse_proc_net_tcp(&tcp6, true);
        assert_eq!(
            sockets,
            vec![
                ListenSocket {
                    addr: "::".into(),
                    port: 443,
                    is_wildcard: true,
                    is_loopback: false,
                },
                ListenSocket {
                    addr: "::1".into(),
                    port: 8080,
                    is_wildcard: false,
                    is_loopback: true,
                },
                ListenSocket {
                    addr: "::ffff:127.0.0.1".into(),
                    port: 3000,
                    is_wildcard: false,
                    is_loopback: true,
                },
                ListenSocket {
                    addr: "::ffff:0.0.0.0".into(),
                    port: 5000,
                    is_wildcard: true,
                    is_loopback: false,
                },
            ]
        );
    }

    #[test]
    fn loopback_bound_backends_and_hubs_are_clean() {
        let sockets = vec![
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 80,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "::".into(),
                port: 443,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "127.0.0.1".into(),
                port: 3000,
                is_wildcard: false,
                is_loopback: true,
            },
            ListenSocket {
                addr: "::1".into(),
                port: 8080,
                is_wildcard: false,
                is_loopback: true,
            },
            ListenSocket {
                addr: "127.0.0.1".into(),
                port: 8765,
                is_wildcard: false,
                is_loopback: true,
            },
            ListenSocket {
                addr: "::1".into(),
                port: 8787,
                is_wildcard: false,
                is_loopback: true,
            },
        ];

        let findings = audit_origin_isolation(&sockets, &[]);
        assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
    }

    #[test]
    fn detects_direct_to_origin_waf_bypass_with_front_proxy() {
        let sockets = vec![
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 443,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 3000,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "203.0.113.10".into(),
                port: 8080,
                is_wildcard: false,
                is_loopback: false,
            },
        ];

        let findings = audit_origin_isolation(&sockets, &[]);
        assert_eq!(findings.len(), 2);

        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[0].port, 3000);
        assert_eq!(findings[0].addr, "0.0.0.0");
        assert!(findings[0].issue.contains("Direct-to-Origin WAF Bypass"));
        assert!(findings[0].remediation.contains("127.0.0.1:3000"));

        assert_eq!(findings[1].severity, "HIGH");
        assert_eq!(findings[1].port, 8080);
        assert_eq!(findings[1].addr, "203.0.113.10");
        assert!(findings[1].issue.contains("Direct-to-Origin WAF Bypass"));
        assert!(findings[1].remediation.contains("127.0.0.1:8080"));
    }

    #[test]
    fn respects_custom_proxy_ports_without_flagging_proxy_itself() {
        let sockets = vec![
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 8443,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 5000,
                is_wildcard: true,
                is_loopback: false,
            },
        ];

        let findings = audit_origin_isolation(&sockets, &[8443]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[0].port, 5000);
        assert!(findings[0].issue.contains("Direct-to-Origin WAF Bypass"));
    }

    #[test]
    fn warns_on_wildcard_backend_without_local_proxy() {
        let sockets = vec![ListenSocket {
            addr: "::".into(),
            port: 5173,
            is_wildcard: true,
            is_loopback: false,
        }];

        let findings = audit_origin_isolation(&sockets, &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "WARN");
        assert_eq!(findings[0].port, 5173);
        assert_eq!(findings[0].addr, "::");
        assert!(findings[0].remediation.contains("127.0.0.1:5173"));
    }

    #[test]
    fn detects_exposed_internal_hub_and_dashboard_ports_as_high() {
        let sockets = vec![
            ListenSocket {
                addr: "0.0.0.0".into(),
                port: 8765,
                is_wildcard: true,
                is_loopback: false,
            },
            ListenSocket {
                addr: "192.168.1.50".into(),
                port: 8787,
                is_wildcard: false,
                is_loopback: false,
            },
        ];

        // Internal dashboard/hub ports are HIGH even without a local proxy.
        let findings = audit_origin_isolation(&sockets, &[]);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[0].port, 8765);
        assert!(findings[0].remediation.contains("127.0.0.1:8765"));

        assert_eq!(findings[1].severity, "HIGH");
        assert_eq!(findings[1].port, 8787);
        assert!(findings[1].remediation.contains("127.0.0.1:8787"));
    }

    #[test]
    fn deduplicates_reuseport_duplicate_sockets() {
        let sock = ListenSocket {
            addr: "0.0.0.0".into(),
            port: 8000,
            is_wildcard: true,
            is_loopback: false,
        };
        let proxy = ListenSocket {
            addr: "0.0.0.0".into(),
            port: 80,
            is_wildcard: true,
            is_loopback: false,
        };

        let findings = audit_origin_isolation(&[proxy, sock.clone(), sock], &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].port, 8000);
    }

    #[test]
    fn audit_host_proc_reads_fake_proc_root_ipv4_and_ipv6() {
        let proc_root = TempProcRoot::new();
        // Port 80 (0050) on 0.0.0.0, Port 3000 (0BB8) on 0.0.0.0, Port 8080 (1F90) on 127.0.0.1
        proc_root.write_tcp(&format!(
            "{PROC_TCP_HEADER}\n\
              0: 00000000:0050 00000000:0000 0A 0:0 0:0 0 0 0 101\n\
              1: 00000000:0BB8 00000000:0000 0A 0:0 0:0 0 1000 0 102\n\
              2: 0100007F:1F90 00000000:0000 0A 0:0 0:0 0 1000 0 103\n"
        ));
        // Port 8765 (223D) on ::, Port 9000 (2328) on ::1
        proc_root.write_tcp6(&format!(
            "{PROC_TCP_HEADER}\n\
              0: 00000000000000000000000000000000:223D 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 201\n\
              1: 00000000000000000000000001000000:2328 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 202\n"
        ));

        let findings = audit_host_proc(proc_root.path(), &[]);
        assert_eq!(findings.len(), 2);

        assert_eq!(findings[0].severity, "HIGH");
        assert_eq!(findings[0].port, 3000);
        assert_eq!(findings[0].addr, "0.0.0.0");

        assert_eq!(findings[1].severity, "HIGH");
        assert_eq!(findings[1].port, 8765);
        assert_eq!(findings[1].addr, "::");
    }

    #[test]
    fn handles_malformed_and_non_ascii_proc_lines_safely() {
        let bad = "garbage\n0: éééééééé:0050 00000000:0000 0A\n1: 00000000:ZZZZ 00000000:0000 0A\n";
        assert!(parse_proc_net_tcp(bad, false).is_empty());
        assert!(parse_proc_net_tcp(bad, true).is_empty());
    }
}
