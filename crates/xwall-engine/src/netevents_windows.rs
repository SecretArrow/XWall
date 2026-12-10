//! Windows net-event watcher: FwpmNetEventSubscribe0 with a callback that
//! converts FWPM_NET_EVENT1 classify events into domain EventLogEntry rows.
//!
//! Mirrors simplewall's `src/log.c` chain: subscribe, normalize the struct
//! layouts, keep CLASSIFY_DROP / CLASSIFY_ALLOW records, and buffer them
//! on a channel the service drains each tick.

use std::ffi::c_void;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmNetEventSubscribe0, FwpmNetEventUnsubscribe0, FWPM_NET_EVENT1,
    FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_BYTE_BLOB,
    FWP_IP_VERSION,
};
use xwall_core::net::{EventLogEntry, Proto};

/// Errors from the watcher.
#[derive(Debug)]
pub struct WatchError(pub String);

impl std::fmt::Display for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "netevents: {}", self.0)
    }
}

impl std::error::Error for WatchError {}

/// The subscription handle + buffered channel pair.
pub struct NetEventWatcher {
    events_handle: Mutex<Option<HANDLE>>,
    /// The engine handle the subscription was created on. `stop` must
    /// unsubscribe on the SAME session (a re-opened engine gives a
    /// different handle and the unsubscribe would silently fail).
    subscribed_on: Mutex<Option<HANDLE>>,
    sender: Mutex<Option<Sender<EventLogEntry>>>,
    receiver: Mutex<Option<Receiver<EventLogEntry>>>,
    seq: AtomicU64,
}

unsafe impl Send for NetEventWatcher {}
unsafe impl Sync for NetEventWatcher {}

impl Default for NetEventWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl NetEventWatcher {
    pub fn new() -> Self {
        Self {
            events_handle: Mutex::new(None),
            subscribed_on: Mutex::new(None),
            sender: Mutex::new(None),
            receiver: Mutex::new(None),
            seq: AtomicU64::new(0),
        }
    }

    /// Subscribe to classify events on an installed engine. The callback
    /// pushes rows into an internal channel; `drain` pulls them out.
    /// Idempotent: a second call while subscribed is a no-op (it would
    /// leak the first subscription and double-feed the channel).
    pub fn start(&mut self, engine: &super::WfpEngine) -> Result<(), WatchError> {
        let Some(handle) = engine.raw_handle() else {
            return Err(WatchError("engine not open".into()));
        };
        if self
            .events_handle
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
        {
            return Ok(()); // already subscribed on this watcher
        }
        let (tx, rx) = std::sync::mpsc::channel();
        *self.sender.lock().map_err(|e| WatchError(e.to_string()))? = Some(tx);
        *self
            .receiver
            .lock()
            .map_err(|e| WatchError(e.to_string()))? = Some(rx);
        // Request CLASSIFY_ALLOW records too (drops are always delivered);
        // the engine keyword option set at install makes BFE actually
        // collect them. Without this the "allowed" tab stays empty.
        let mut sub: FWPM_NET_EVENT_SUBSCRIPTION0 = unsafe { mem::zeroed() };
        sub.flags = FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
        let mut sub_handle: HANDLE = std::ptr::null_mut();
        let context = self as *const _ as *const c_void;
        let hr = unsafe {
            FwpmNetEventSubscribe0(handle, &sub, Some(on_net_event), context, &mut sub_handle)
        };
        if hr != 0 {
            return Err(WatchError(format!("FwpmNetEventSubscribe0 hr=0x{hr:08x}")));
        }
        *self
            .events_handle
            .lock()
            .map_err(|e| WatchError(e.to_string()))? = Some(sub_handle);
        *self
            .subscribed_on
            .lock()
            .map_err(|e| WatchError(e.to_string()))? = Some(handle);
        Ok(())
    }

    /// Stop the subscription. Unsubscribes on the SAME engine handle the
    /// subscription was created on (see `subscribed_on`), then drops it.
    pub fn stop(&mut self, engine: &super::WfpEngine) {
        let sub_engine = {
            let mut guard = match self.subscribed_on.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            match guard.take() {
                Some(h) => h,
                None => engine.raw_handle().unwrap_or(std::ptr::null_mut()),
            }
        };
        if let Ok(mut guard) = self.events_handle.lock() {
            if let Some(h) = guard.take() {
                if !sub_engine.is_null() {
                    unsafe { FwpmNetEventUnsubscribe0(sub_engine, h) };
                }
            }
        }
    }

    /// Simulator-parity API: pull queued events into this process.
    pub fn drain(&mut self) -> Vec<EventLogEntry> {
        let rx = match self.receiver.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let Some(rx) = rx.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while out.len() < 500 {
            match rx.try_recv() {
                Ok(e) => out.push(e),
                Err(_) => break,
            }
        }
        out
    }
}

impl Drop for NetEventWatcher {
    fn drop(&mut self) {
        // If the watcher is dropped without stop(), WFP would keep a
        // callback pointing into freed memory. Best-effort unsubscribe on
        // the stored session handle; a dead session takes the
        // subscription down with it anyway.
        let sub_engine = self
            .subscribed_on
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(std::ptr::null_mut());
        if let Ok(mut guard) = self.events_handle.lock() {
            if let Some(h) = guard.take() {
                if !sub_engine.is_null() {
                    unsafe { FwpmNetEventUnsubscribe0(sub_engine, h) };
                }
            }
        }
    }
}

// Callback: convert the event struct to a domain row and forward it.
unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    let watcher = &*(context as *const NetEventWatcher);
    let e = &*event;
    let hdr = &e.header;

    // Only classify drop/allow records carry the fields we show.
    let allowed = e.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW;
    if e.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
        && e.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW
    {
        return;
    }

    let (local, remote) = match hdr.ipVersion {
        FWP_IP_VERSION_V4 => {
            // Anonymous1/Anonymous2 are the local/remote address unions.
            // NET_EVENT_HEADER v4 addresses are HOST-order integers; the
            // MIB ports of conntable are the network-order ones. Rust's
            // Ipv4Addr::from(u32) already reads a host-order integer —
            // no byte swap here (a swap would octet-reverse every row).
            let l = hdr.Anonymous1.localAddrV4;
            let r = hdr.Anonymous2.remoteAddrV4;
            (IpAddr::V4(Ipv4Addr::from(l)), IpAddr::V4(Ipv4Addr::from(r)))
        }
        FWP_IP_VERSION_V6 => (
            IpAddr::V6(Ipv6Addr::from(hdr.Anonymous1.localAddrV6.byteArray16)),
            IpAddr::V6(Ipv6Addr::from(hdr.Anonymous2.remoteAddrV6.byteArray16)),
        ),
        _ => (
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
    };

    let proto = match hdr.ipProtocol {
        6 => Proto::Tcp,
        17 => Proto::Udp,
        _ => Proto::Udp, // ICMP and friends currently render as UDP
    };

    let (filter_id, inbound, layer_name) = {
        let drop = e.Anonymous.classifyDrop;
        if drop.is_null() {
            (0u64, false, "WFP".to_string())
        } else {
            let d = unsafe { &*drop };
            // msFwpDirection: FWP_DIRECTION_OUTBOUND = 0, INBOUND = 1.
            let inbound = d.msFwpDirection == 1;
            let layer_name = layer_name_of(d.layerId, inbound);
            (d.filterId, inbound, layer_name)
        }
    };

    let entry = EventLogEntry {
        seq: watcher.seq.fetch_add(1, Ordering::SeqCst) + 1,
        // Real classification time from the event (FILETIME, 100ns
        // ticks since 1601), not the arrival time; fall back to now
        // when the OS leaves it at zero.
        ts: filetime_to_unix_ms(&hdr.timeStamp).unwrap_or_else(now_ms),
        app_id: blob_to_id(&hdr.appId),
        app_name: String::new(),
        local_addr: local,
        local_port: hdr.localPort,
        remote_addr: remote,
        remote_port: hdr.remotePort,
        proto,
        allowed,
        filter_name: format!("#{filter_id:#x}"),
        layer: layer_name,
        inbound,
    };
    if let Some(sender) = watcher.sender.lock().ok().and_then(|g| g.as_ref().cloned()) {
        let _ = sender.send(entry);
    }
}

/// Map a WFP layerId to a display name. Only the two ALE layers we
/// install filters on are distinguished; other layers get a generic tag.
fn layer_name_of(layer_id: u16, inbound: bool) -> String {
    match layer_id {
        3 => "ALE_AUTH_CONNECT_V4".to_string(),
        4 => "ALE_AUTH_CONNECT_V6".to_string(),
        5 => "ALE_AUTH_RECV_ACCEPT_V4".to_string(),
        6 => "ALE_AUTH_RECV_ACCEPT_V6".to_string(),
        _ => {
            if inbound {
                "ALE_AUTH_RECV_ACCEPT".to_string()
            } else {
                "ALE_AUTH_CONNECT".to_string()
            }
        }
    }
}

const FWP_IP_VERSION_V4: FWP_IP_VERSION = 0;
const FWP_IP_VERSION_V6: FWP_IP_VERSION = 1;

/// FILETIME (100ns since 1601-01-01) → unix milliseconds; None for
/// zero/invalid stamps.
fn filetime_to_unix_ms(ft: &windows_sys::Win32::Foundation::FILETIME) -> Option<i64> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    if ticks == 0 {
        return None;
    }
    const MS_FROM_1601_TO_1970: i64 = 11_644_473_600_000;
    let ms = (ticks / 10_000) as i64 - MS_FROM_1601_TO_1970;
    (ms > 0).then_some(ms)
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn blob_to_id(blob: &FWP_BYTE_BLOB) -> String {
    // The ALE app-id blob is the NT path (\Device\HarddiskVolume3\...) as UTF-16LE.
    if blob.size == 0 || blob.data.is_null() {
        return String::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
    let mut out = String::with_capacity(bytes.len() / 2);
    for c in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            break;
        }
        out.push(char::from_u32(u as u32).unwrap_or('?'));
    }
    out.to_lowercase()
}
