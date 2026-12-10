//! Connection and event-log domain types shared by engine, monitor and UI.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Transport protocol of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
    /// IANA protocol number for WFP conditions.
    pub fn number(self) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
        }
    }
}

/// TCP connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    /// UDP has no states; reported as Bound.
    Bound,
}

impl ConnState {
    /// From MIB TCP state code.
    pub fn from_mib(state: u32) -> Self {
        use ConnState::*;
        match state {
            1 => Closed,
            2 => Listen,
            3 => SynSent,
            4 => SynReceived,
            5 => Established,
            6 => FinWait1,
            7 => FinWait2,
            8 => CloseWait,
            9 => Closing,
            10 => LastAck,
            11 => TimeWait,
            12 => DeleteTcb,
            _ => Bound,
        }
    }

    /// MIB TCP state code for this state (inverse of `from_mib`).
    pub fn mib_code(self) -> u32 {
        use ConnState::*;
        match self {
            Closed => 1,
            Listen => 2,
            SynSent => 3,
            SynReceived => 4,
            Established => 5,
            FinWait1 => 6,
            FinWait2 => 7,
            CloseWait => 8,
            Closing => 9,
            LastAck => 10,
            TimeWait => 11,
            DeleteTcb => 12,
            Bound => 0,
        }
    }

    /// MIB TCP state code name for this state.
    pub fn as_str(self) -> &'static str {
        use ConnState::*;
        match self {
            Closed => "Closed",
            Listen => "Listen",
            SynSent => "SynSent",
            SynReceived => "SynReceived",
            Established => "Established",
            FinWait1 => "FinWait1",
            FinWait2 => "FinWait2",
            CloseWait => "CloseWait",
            Closing => "Closing",
            LastAck => "LastAck",
            TimeWait => "TimeWait",
            DeleteTcb => "DeleteTcb",
            Bound => "Bound",
        }
    }
}

/// One live connection row (from the socket table scan).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub proto: Proto,
    pub state: ConnState,
    /// Owning process id.
    pub pid: u32,
    /// App id (lowercased path / service key) in the app DB.
    pub app_id: String,
    /// Bytes downloaded/uploaded on this socket (best effort).
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Rates in bytes/sec.
    pub rate_in: f64,
    pub rate_out: f64,
    /// First seen / created timestamp (unix ms).
    pub first_seen: i64,
}

/// A firewall decision event (from the WFP net-event subscription).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    /// Monotonic sequence id.
    pub seq: u64,
    /// Unix ms.
    pub ts: i64,
    pub app_id: String,
    pub app_name: String,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub proto: Proto,
    /// "Allow"/"Block" decision of the filter.
    pub allowed: bool,
    /// Which filter matched (name as shown in logs).
    pub filter_name: String,
    /// Layer (ALE auth connect/recv accept).
    pub layer: String,
    /// Direction: outbound/inbound.
    pub inbound: bool,
}

/// The pending-notification queue (blocked apps awaiting a decision).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDecision {
    pub app_id: String,
    pub app_name: String,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub proto: Proto,
    pub ts: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn conn_state_mapping() {
        assert_eq!(ConnState::from_mib(5), ConnState::Established);
        assert_eq!(ConnState::from_mib(99), ConnState::Bound);
        assert_eq!(ConnState::from_mib(1).as_str(), "Closed");
    }

    #[test]
    fn proto_numbers() {
        assert_eq!(Proto::Tcp.number(), 6);
        assert_eq!(Proto::Udp.number(), 17);
        assert_eq!(Proto::Udp.as_str(), "UDP");
    }

    #[test]
    fn event_entry_serializes() {
        let e = EventLogEntry {
            seq: 1,
            ts: 1700000000000,
            app_id: "c:\\a.exe".into(),
            app_name: "a.exe".into(),
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 1234,
            remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            remote_port: 443,
            proto: Proto::Tcp,
            allowed: false,
            filter_name: "BlockConnection".into(),
            layer: "ALE_AUTH_CONNECT_V4".into(),
            inbound: false,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"BlockConnection\""));
    }
}
