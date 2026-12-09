//! Windows net-event watcher: FwpmNetEventSubscribe0 with a callback that
//! converts FWPM_NET_EVENT1 classify events into domain EventLogEntry rows.
//!
//! Mirrors simplewall's `src/log.c` chain: subscribe, normalize the struct
//! layouts, keep CLASSIFY_DROP / CLASSIFY_ALLOW records, and forward rows to
//! the app's event queue.

use std::ffi::c_void;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmNetEventSubscribe0, FwpmNetEventUnsubscribe0, FWPM_NET_EVENT1,
    FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW,
    FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_BYTE_BLOB, FWP_IP_VERSION,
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

/// The subscription handle + sender channel pair.
pub struct NetEventWatcher {
    events_handle: Mutex<Option<HANDLE>>,
    sender: Mutex<Option<Sender<EventLogEntry>>>,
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
            sender: Mutex::new(None),
            seq: AtomicU64::new(0),
        }
    }

    /// Simulator-parity API: pull queued events into this process. On
    /// Windows the callback pushes straight into the app's channel, so
    /// this returns an empty batch (the queue is the channel itself).
    pub fn drain(&mut self) -> Vec<xwall_core::net::EventLogEntry> {
        Vec::new()
    }

    /// Subscribe with the given engine handle; rows flow into `sender`.
    pub fn start(&self, engine: HANDLE, sender: Sender<EventLogEntry>) -> Result<(), WatchError> {
        *self.sender.lock().map_err(|e| WatchError(e.to_string()))? = Some(sender);
        let mut sub: FWPM_NET_EVENT_SUBSCRIPTION0 = unsafe { mem::zeroed() };
        let mut handle: HANDLE = std::ptr::null_mut();
        let context = self as *const _ as *const c_void;
        let hr = unsafe {
            FwpmNetEventSubscribe0(engine, &sub, Some(on_net_event), context, &mut handle)
        };
        if hr != 0 {
            return Err(WatchError(format!("FwpmNetEventSubscribe0 hr=0x{hr:08x}")));
        }
        *self
            .events_handle
            .lock()
            .map_err(|e| WatchError(e.to_string()))? = Some(handle);
        Ok(())
    }

    /// Stop the subscription. `engine` is the WFP engine handle used at
    /// subscription time.
    pub fn stop(&self, engine: HANDLE) {
        if let Ok(mut guard) = self.events_handle.lock() {
            if let Some(h) = guard.take() {
                unsafe { FwpmNetEventUnsubscribe0(engine, h) };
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
            let l = hdr.Anonymous1.localAddrV4;
            let r = hdr.Anonymous2.remoteAddrV4;
            (
                IpAddr::V4(Ipv4Addr::from(l.swap_bytes())),
                IpAddr::V4(Ipv4Addr::from(r.swap_bytes())),
            )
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
        _ => Proto::Udp,
    };

    let filter_id = {
        let p = e.Anonymous.classifyDrop;
        if p.is_null() {
            0
        } else {
            unsafe { (*p).filterId }
        }
    };

    let entry = EventLogEntry {
        seq: watcher.seq.fetch_add(1, Ordering::SeqCst) + 1,
        ts: now_ms(),
        app_id: blob_to_id(&hdr.appId),
        app_name: String::new(),
        local_addr: local,
        local_port: hdr.localPort,
        remote_addr: remote,
        remote_port: hdr.remotePort,
        proto,
        allowed,
        filter_name: format!("#{filter_id}"),
        layer: String::new(),
        inbound: (hdr.flags & 0x1) == 0,
    };
    if let Some(sender) = watcher.sender.lock().ok().and_then(|g| g.as_ref().cloned()) {
        let _ = sender.send(entry);
    }
}

const FWP_IP_VERSION_V4: FWP_IP_VERSION = 0;
const FWP_IP_VERSION_V6: FWP_IP_VERSION = 1;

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
