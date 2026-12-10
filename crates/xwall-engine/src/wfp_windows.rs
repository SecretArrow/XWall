//! Windows WFP engine binding (Windows-only) via windows-sys.
//!
//! Mirrors simplewall's `src/wfp.c` architecture:
//! - one persistent engine/session (non-transactional for snappy applies),
//! - provider + sublayer with fixed GUIDs and weight 0xFFFF,
//! - default-deny filters at the bottom of the weight ladder, loopback and
//!   app permits above them, user rules on the 0x08..0x0F ladder,
//! - every filter gets a unique key per layer and is tracked for teardown,
//! - install() purges stale filters from a previous run (crash-safe),
//! - uninstall() enumerates the whole sublayer so nothing can leak,
//! - app-id blobs obtained with FwpmGetAppIdFromFileName0.

#![allow(non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use uuid::Uuid;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmEngineSetOption0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0,
    FwpmProviderDeleteByKey0, FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
    FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_INTERFACE_TYPE,
    FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE0, FWP_V4_ADDR_AND_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_VALUE0, FWP_VALUE0_0,
};

/// Fixed object GUIDs for XWall (stable across versions; distinct from
/// simplewall's so both apps can coexist on one machine).
pub mod guids {
    use windows_sys::core::GUID;
    /// XWall WFP provider.
    pub const PROVIDER: GUID = GUID::from_u128(0x9b96_9d5e_4d31_4d01_96be_1e5f_14d0_1111);
    /// XWall sublayer.
    pub const SUBLAYER: GUID = GUID::from_u128(0x9b96_9d5e_4d31_4d01_96be_1e5f_14d0_2222);
    /// Sublayer weight: highest (same as simplewall).
    pub const SUBLAYER_WEIGHT: u16 = 0xFFFF;
}

/// WFP error when the object already exists (ignorable on reinstall).
pub const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

/// FWP_CONDITION_VALUE data types we emit (subset of FWP_DATA_TYPE).
mod fwp_type {
    pub const UINT8: i32 = 1;
    pub const UINT16: i32 = 2;
    pub const UINT32: i32 = 3;
    pub const BYTE_BLOB: i32 = 12;
    /// FWP_BYTE_ARRAY16_TYPE (used for v6 address range endpoints).
    pub const BYTE_ARRAY16: i32 = 11;
    pub const V4_ADDR_MASK: i32 = 0x100;
    pub const V6_ADDR_AND_MASK: i32 = 0x101;
    pub const RANGE: i32 = 0x102;
}

/// Compare two GUIDs by their 128-bit value (windows-sys GUID has no PartialEq).
fn guid_eq(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// IF_TYPE_SOFTWARE_LOOPBACK (RFC 1213 / IANAifType-MIB).
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// Errors surfaced by the engine.
#[derive(Debug)]
pub struct WfpError(pub String);

impl std::fmt::Display for WfpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wfp: {}", self.0)
    }
}

impl std::error::Error for WfpError {}

/// One match condition compiled into WFP filter conditions.
enum Cond {
    /// ALE app-id blob (the process executable).
    AppBlob(Vec<u8>),
    /// Remote IPv4 subnet/host (host-order addr + mask).
    RemoteV4(u32, u32),
    /// Remote IPv6 prefix (network-order bytes + prefix length).
    RemoteV6([u8; 16], u8),
    /// Local IPv4 subnet/host.
    LocalV4(u32, u32),
    /// Local IPv6 prefix.
    LocalV6([u8; 16], u8),
    /// Remote IPv4 address range, inclusive (host-order).
    RemoteV4Range(u32, u32),
    /// Local IPv4 address range, inclusive.
    LocalV4Range(u32, u32),
    /// Remote IPv6 address range, inclusive (network-order bytes).
    RemoteV6Range([u8; 16], [u8; 16]),
    /// Local IPv6 address range, inclusive.
    LocalV6Range([u8; 16], [u8; 16]),
    /// Remote port range (inclusive).
    RemotePort(u16, u16),
    /// Local port range (inclusive).
    LocalPort(u16, u16),
    /// IP protocol number (0 = any, not emitted).
    Protocol(u8),
    /// Loopback interface only.
    Loopback,
}
/// Kept as the canonical name used by the conditions builder.
use FWP_V4_ADDR_AND_MASK as FWP_V4_ADDR_MASK;

/// The WFP engine facade. All mutating calls serialize through internal locks.
pub struct WfpEngine {
    engine: Mutex<Option<HANDLE>>,
    installed: AtomicBool,
    temporary: AtomicBool,
    /// owner key → filter GUIDs we created (for incremental teardown).
    filter_guids: Mutex<HashMap<String, Vec<Uuid>>>,
}

// HANDLE is a raw pointer type in windows-sys; every use is serialized
// behind the engine mutex, so sharing the facade across threads is safe.
unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

fn hr_str(hr: u32) -> String {
    format!("hr=0x{hr:08x}")
}

impl WfpEngine {
    pub fn new() -> Self {
        Self {
            engine: Mutex::new(None),
            installed: AtomicBool::new(false),
            temporary: AtomicBool::new(false),
            filter_guids: Mutex::new(HashMap::new()),
        }
    }

    /// Take a clone of the open engine handle (or None).
    fn handle(&self) -> Result<Option<HANDLE>, WfpError> {
        self.engine
            .lock()
            .map_err(|e| WfpError(e.to_string()))
            .map(|g| *g)
    }

    /// Raw engine handle for subsystems that subscribe on the open session
    /// (net-event watcher). None while the engine is not installed.
    pub fn raw_handle(&self) -> Option<HANDLE> {
        self.handle().ok().flatten()
    }

    /// Open the engine, purge stale filters from previous runs, register
    /// provider + sublayer if absent.
    ///
    /// The session is NON-dynamic (flags = 0) so objects created through
    /// it survive the session close; our explicit crash-safe start (purge
    /// + rebuild in `install`/`apply_all_filters`) then owns their
    /// lifecycle instead of the OS silently deleting them.
    ///
    /// `temporary` marks a boot-time-only install.
    #[allow(clippy::doc_lazy_continuation)]
    pub fn install(&self, temporary: bool) -> Result<(), WfpError> {
        let mut session: FWPM_SESSION0 = unsafe { mem::zeroed() };
        session.flags = 0; // 0x1 would be FWPM_SESSION_FLAG_DYNAMIC —
                           // filters added through a dynamic session are deleted when the
                           // session closes, which would silently unload the firewall on
                           // exit/crash. We want persistence + explicit purge-on-start.
        session.txnWaitTimeoutInMSec = 9000;
        let mut engine: HANDLE = std::ptr::null_mut();
        let hr = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(), // local engine
                10,               // RPC_C_AUTHN_WINNT
                std::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if hr != 0 {
            return Err(WfpError(format!("FwpmEngineOpen0 {}", hr_str(hr))));
        }

        // Crash-safe start: wipe every filter left in our sublayer by an
        // earlier run before re-adding anything.
        if let Err(e) = unsafe { purge_sublayer_filters(engine) } {
            unsafe { FwpmEngineClose0(engine) };
            return Err(WfpError(e));
        }

        let mut name16: Vec<u16> = "XWall".encode_utf16().collect();
        name16.push(0);

        // Provider (persist only when not a temporary install).
        let mut provider: FWPM_PROVIDER0 = unsafe { mem::zeroed() };
        provider.providerKey = guids::PROVIDER;
        provider.displayData.name = name16.as_mut_ptr();
        provider.flags = if temporary {
            0
        } else {
            1 /* FWPM_PROVIDER_FLAG_PERSISTENT */
        };
        let hr = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
        if hr != 0 && hr != FWP_E_ALREADY_EXISTS {
            unsafe { FwpmEngineClose0(engine) };
            return Err(WfpError(format!("FwpmProviderAdd0 {}", hr_str(hr))));
        }

        // Sublayer.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { mem::zeroed() };
        sublayer.subLayerKey = guids::SUBLAYER;
        sublayer.displayData.name = name16.as_mut_ptr();
        sublayer.weight = guids::SUBLAYER_WEIGHT;
        sublayer.flags = if temporary {
            0
        } else {
            1 /* FWPM_SUBLAYER_FLAG_PERSISTENT */
        };
        let hr = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
        if hr != 0 && hr != FWP_E_ALREADY_EXISTS {
            unsafe { FwpmEngineClose0(engine) };
            return Err(WfpError(format!("FwpmSubLayerAdd0 {}", hr_str(hr))));
        }

        let mut guard = self.engine.lock().map_err(|e| WfpError(e.to_string()))?;
        if let Some(old) = guard.replace(engine) {
            unsafe { FwpmEngineClose0(old) };
        }
        drop(guard);
        self.installed.store(true, Ordering::SeqCst);
        self.temporary.store(temporary, Ordering::SeqCst);

        // Allow classify events so the "allowed" rows of the event log
        // work: WFP only reports CLASSIFY_ALLOW when the engine keyword
        // mask requests it (drops are always collected). Best-effort —
        // older platforms that reject the option still deliver drops.
        unsafe { self.enable_allow_events() };
        Ok(())
    }

    /// Set the engine net-event keyword mask to include CLASSIFY_ALLOW.
    /// Requires the engine handle to be open; errors are swallowed by the
    /// caller (feature degrades to drops-only).
    unsafe fn enable_allow_events(&self) {
        let Ok(Some(engine)) = self.handle() else {
            return;
        };
        let mut v: FWP_VALUE0 = mem::zeroed();
        v.r#type = fwp_type::UINT32;
        v.Anonymous.uint32 = FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
        let _ = FwpmEngineSetOption0(
            engine,
            FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
            &v as *const FWP_VALUE0,
        );
    }

    /// Begin a WFP transaction on the open engine session. All filter
    /// adds until commit/abort are staged atomically.
    pub fn txn_begin(&self) -> Result<(), WfpError> {
        let engine = self.open()?;
        let hr = unsafe { FwpmTransactionBegin0(engine, 0) };
        if hr != 0 {
            return Err(WfpError(format!("FwpmTransactionBegin0 {}", hr_str(hr))));
        }
        Ok(())
    }

    /// Commit the current transaction.
    pub fn txn_commit(&self) -> Result<(), WfpError> {
        let engine = self.open()?;
        let hr = unsafe { FwpmTransactionCommit0(engine) };
        if hr != 0 {
            return Err(WfpError(format!("FwpmTransactionCommit0 {}", hr_str(hr))));
        }
        Ok(())
    }

    /// Abort the current transaction (rolls back staged filter adds).
    pub fn txn_abort(&self) -> Result<(), WfpError> {
        let engine = self.open()?;
        let hr = unsafe { FwpmTransactionAbort0(engine) };
        if hr != 0 {
            return Err(WfpError(format!("FwpmTransactionAbort0 {}", hr_str(hr))));
        }
        Ok(())
    }

    /// Detect a persistent install left behind by an earlier run (e.g. the
    /// machine rebooted without the app). Cheap: only does work while the
    /// engine is not open.
    pub fn refresh_install_state(&self) {
        if self.installed.load(Ordering::SeqCst) {
            return;
        }
        unsafe {
            let mut session: FWPM_SESSION0 = mem::zeroed();
            session.flags = 0; // non-dynamic, same as `install`
            session.txnWaitTimeoutInMSec = 9000;
            let mut engine: HANDLE = std::ptr::null_mut();
            if FwpmEngineOpen0(
                std::ptr::null(),
                10,
                std::ptr::null(),
                &session,
                &mut engine,
            ) != 0
            {
                return;
            }
            let mut prov: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
            let hr = FwpmProviderGetByKey0(engine, &guids::PROVIDER, &mut prov);
            if hr == 0 {
                self.installed.store(true, Ordering::SeqCst);
            }
            if !prov.is_null() {
                FwpmFreeMemory0(&mut prov as *mut *mut FWPM_PROVIDER0 as *mut *mut c_void);
            }
            FwpmEngineClose0(engine);
        }
    }

    /// Remove all our filters, sublayer and provider; close the engine.
    /// The sublayer is fully enumerated so nothing can leak even when the
    /// in-memory bookkeeping was lost (crash / reboot).
    pub fn uninstall(&self) -> Result<(), WfpError> {
        // `take()` (not `handle()`): after FwpmEngineClose0 the stored
        // handle is dangling; leaving it in the mutex would double-close
        // on the next install()/Drop.
        let engine = self
            .engine
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .take();
        self.filter_guids
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clear();
        let Some(engine) = engine else {
            self.installed.store(false, Ordering::SeqCst);
            return Ok(());
        };
        let mut first_err = None;
        unsafe {
            if let Err(e) = purge_sublayer_filters(engine) {
                first_err = Some(e);
            }
            let hr_sub = FwpmSubLayerDeleteByKey0(engine, &guids::SUBLAYER);
            let hr_prov = FwpmProviderDeleteByKey0(engine, &guids::PROVIDER);
            FwpmEngineClose0(engine);
            if hr_sub != 0 && hr_sub != FWP_E_ALREADY_EXISTS {
                first_err =
                    first_err.or(Some(format!("FwpmSubLayerDeleteByKey0 {}", hr_str(hr_sub))));
            }
            if hr_prov != 0 && hr_prov != FWP_E_ALREADY_EXISTS {
                first_err = first_err.or(Some(format!(
                    "FwpmProviderDeleteByKey0 {}",
                    hr_str(hr_prov)
                )));
            }
        }
        self.installed.store(false, Ordering::SeqCst);
        self.temporary.store(false, Ordering::SeqCst);
        match first_err {
            None => Ok(()),
            Some(e) => Err(WfpError(e)),
        }
    }

    /// Install state derived from the tracked flag.
    pub fn install_state(&self) -> crate::InstallState {
        if !self.installed.load(Ordering::SeqCst) {
            crate::InstallState::Disabled
        } else if self.temporary.load(Ordering::SeqCst) {
            crate::InstallState::EnabledTemporary
        } else {
            crate::InstallState::Enabled
        }
    }

    /// Add an app-level permit/block filter (owner = app id key). The app
    /// blob scopes the filter to that executable only. Blocks sit above
    /// the rule ladder (user decision beats every global allow).
    ///
    /// One filter per ALE layer, each with its own key; every key is
    /// tracked under the owner so incremental teardown really deletes them.
    pub fn add_app_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        app_blob: &[u8],
    ) -> Result<Uuid, WfpError> {
        // A missing app blob would leave the filter with no scoping
        // condition, i.e. a blanket allow/block for EVERY process on the
        // machine. Fail loudly instead — the caller keeps the previous
        // filter state and surfaces the error.
        if app_blob.is_empty() {
            return Err(WfpError(format!(
                "app blob empty for {owner:?} (exe path unresolved?) — refusing blanket filter"
            )));
        }
        let engine = self.open()?;
        let conds: Vec<Cond> = vec![Cond::AppBlob(app_blob.to_vec())];
        let weight = if allow {
            xwall_core::rules::weights::APP
        } else {
            xwall_core::rules::weights::HIGHEST
        };
        let mut keys: Vec<Uuid> = Vec::with_capacity(LAYERS.len());
        for &(layer, _fam, _side) in LAYERS {
            let key = Uuid::new_v4();
            let g = uuid_to_guid(&key);
            add_filter_one(engine, g, layer, display, allow, weight, &conds).map_err(WfpError)?;
            self.track(owner, key);
            keys.push(key);
        }
        Ok(keys[0])
    }

    /// Add filters for one rule string. Every parsed part becomes one
    /// filter per applicable layer (parts are OR-ed, conditions inside a
    /// part are AND-ed). Returns how many filters were added.
    #[allow(clippy::too_many_arguments)]
    pub fn add_rule_filter(
        &self,
        owner: &str,
        display: &str,
        rule_remote: &str,
        rule_local: &str,
        direction: xwall_core::rules::Direction,
        address_family: xwall_core::rules::AddressFamily,
        protocol: u8,
        allow: bool,
        weight: u8,
        app_blob: Option<&[u8]>,
    ) -> Result<usize, WfpError> {
        let (remote_parts, err) = xwall_core::rules::parse_rule_string(rule_remote);
        if let Some(e) = err {
            return Err(WfpError(format!("rule remote: {e}")));
        }
        let (local_parts, err) = xwall_core::rules::parse_rule_string(rule_local);
        if let Some(e) = err {
            return Err(WfpError(format!("rule local: {e}")));
        }
        if remote_parts.is_empty() && local_parts.is_empty() {
            return Err(WfpError("rule has no matchers".into()));
        }

        let engine = self.open()?;
        let mut added = 0usize;
        for &(layer, fam, side) in LAYERS {
            if !direction_allows(direction, side) || !family_allows(address_family, fam) {
                continue;
            }
            // A scoped rule must keep at least one address/port condition
            // per layer: an app-only condition on a family-mismatched
            // layer would silently become a blanket allow/block for the
            // whole app, so skip the layer entirely instead.
            let any_remote = remote_parts.iter().any(|p| part_fits(&p.address, fam));
            let any_local = local_parts.iter().any(|p| part_fits(&p.address, fam));
            if app_blob.is_some() && !any_remote && !any_local {
                continue;
            }
            for p in &remote_parts {
                let mut conds: Vec<Cond> = Vec::new();
                if !part_fits(&p.address, fam) {
                    continue;
                }
                push_addr_conds(&p.address, false, &mut conds);
                if let Some(ports) = &p.ports {
                    conds.push(Cond::RemotePort(ports.start, ports.end));
                }
                if protocol != 0 {
                    conds.push(Cond::Protocol(protocol));
                }
                if let Some(b) = app_blob {
                    conds.push(Cond::AppBlob(b.to_vec()));
                }
                if conds.is_empty() {
                    continue; // never add a condition-free filter
                }
                let key = Uuid::new_v4();
                let g = uuid_to_guid(&key);
                add_filter_one(engine, g, layer, display, allow, weight, &conds)
                    .map_err(WfpError)?;
                self.track(owner, key);
                added += 1;
            }
            for p in &local_parts {
                let mut conds: Vec<Cond> = Vec::new();
                if !part_fits(&p.address, fam) {
                    continue;
                }
                push_addr_conds(&p.address, true, &mut conds);
                if let Some(ports) = &p.ports {
                    conds.push(Cond::LocalPort(ports.start, ports.end));
                }
                if protocol != 0 {
                    conds.push(Cond::Protocol(protocol));
                }
                if let Some(b) = app_blob {
                    conds.push(Cond::AppBlob(b.to_vec()));
                }
                if conds.is_empty() {
                    continue;
                }
                let key = Uuid::new_v4();
                let g = uuid_to_guid(&key);
                add_filter_one(engine, g, layer, display, allow, weight, &conds)
                    .map_err(WfpError)?;
                self.track(owner, key);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Default-deny: BLOCK filters at the bottom of the ladder for the
    /// chosen directions. Returns how many filters were added.
    pub fn add_default_deny(
        &self,
        owner: &str,
        display: &str,
        block_outbound: bool,
        block_inbound: bool,
    ) -> Result<usize, WfpError> {
        let engine = self.open()?;
        let mut added = 0usize;
        for &(layer, _fam, side) in LAYERS {
            let want = match side {
                Side::Outbound => block_outbound,
                Side::Inbound => block_inbound,
            };
            if !want {
                continue;
            }
            let key = Uuid::new_v4();
            let g = uuid_to_guid(&key);
            add_filter_one(
                engine,
                g,
                layer,
                display,
                false,
                xwall_core::rules::weights::LOWEST,
                &[],
            )
            .map_err(WfpError)?;
            self.track(owner, key);
            added += 1;
        }
        Ok(added)
    }

    /// Permit loopback traffic on every layer (top priority).
    pub fn add_loopback_permit(&self, owner: &str, display: &str) -> Result<usize, WfpError> {
        let engine = self.open()?;
        let mut added = 0usize;
        for &(layer, _fam, _side) in LAYERS {
            let key = Uuid::new_v4();
            let g = uuid_to_guid(&key);
            add_filter_one(
                engine,
                g,
                layer,
                display,
                true,
                xwall_core::rules::weights::IMPORTANT,
                &[Cond::Loopback],
            )
            .map_err(WfpError)?;
            self.track(owner, key);
            added += 1;
        }
        Ok(added)
    }

    fn open(&self) -> Result<HANDLE, WfpError> {
        match self.handle()? {
            Some(h) => Ok(h),
            None => Err(WfpError("engine not open".into())),
        }
    }

    /// Record a freshly installed filter key under its owner so
    /// `remove_owner_filters` can really delete it later.
    fn track(&self, owner: &str, key: Uuid) {
        if let Ok(mut map) = self.filter_guids.lock() {
            map.entry(owner.to_string()).or_default().push(key);
        }
    }

    /// Remove all filters belonging to one owner; returns how many were removed.
    pub fn remove_owner_filters(&self, owner: &str) -> Result<usize, WfpError> {
        let engine = self.open()?;
        let guids = self
            .filter_guids
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .remove(owner)
            .unwrap_or_default();
        for g in &guids {
            let gg = uuid_to_guid(g);
            let _ = unsafe { FwpmFilterDeleteByKey0(engine, &gg) };
        }
        Ok(guids.len())
    }

    /// Wipe every filter in our sublayer and reset bookkeeping.
    pub fn reset_filters(&self) -> Result<(), WfpError> {
        let engine = self.open()?;
        unsafe { purge_sublayer_filters(engine) }.map_err(WfpError)?;
        self.filter_guids
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clear();
        Ok(())
    }

    /// Total installed filters (diagnostics).
    pub fn filter_count(&self) -> usize {
        self.filter_guids
            .lock()
            .map(|m| m.values().map(|v| v.len()).sum())
            .unwrap_or(0)
    }

    /// Resolve an app-id blob for a file path (kept alive by caller).
    pub fn app_id_blob(path: &str) -> Result<Vec<u8>, WfpError> {
        let mut wide: Vec<u16> = path.encode_utf16().collect();
        wide.push(0);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let hr = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) };
        if hr != 0 || blob.is_null() {
            return Err(WfpError(format!(
                "FwpmGetAppIdFromFileName0 {}",
                hr_str(hr)
            )));
        }
        let out = unsafe {
            let b = &*blob;
            std::slice::from_raw_parts(b.data, b.size as usize).to_vec()
        };
        unsafe {
            FwpmFreeMemory0(&mut blob as *mut *mut FWP_BYTE_BLOB as *mut *mut c_void);
        }
        Ok(out)
    }

    /// Canonicalize an app id: NT paths from WFP events
    /// (`\device\harddiskvolume3\...`) are mapped to DOS paths and
    /// lowercased so they match the app database keys.
    pub fn canonical_app_id(&self, raw: &str) -> String {
        let lower = raw.trim_end_matches('\0').to_lowercase();
        if !lower.starts_with("\\device\\") {
            return lower;
        }
        nt_to_dos(&lower)
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.engine.lock() {
            if let Some(h) = guard.take() {
                unsafe { FwpmEngineClose0(h) };
            }
        }
    }
}

impl Default for WfpEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// (layer GUID, family, side) for the four ALE layers we filter on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Outbound,
    Inbound,
}

const LAYERS: &[(windows_sys::core::GUID, &str, Side)] = &[
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "v4", Side::Outbound),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "v6", Side::Outbound),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "v4", Side::Inbound),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "v6", Side::Inbound),
];

fn direction_allows(d: xwall_core::rules::Direction, side: Side) -> bool {
    match d {
        xwall_core::rules::Direction::Outbound => side == Side::Outbound,
        xwall_core::rules::Direction::Inbound => side == Side::Inbound,
        xwall_core::rules::Direction::Any => true,
    }
}

fn family_allows(f: xwall_core::rules::AddressFamily, fam: &str) -> bool {
    match f {
        xwall_core::rules::AddressFamily::V4 => fam == "v4",
        xwall_core::rules::AddressFamily::V6 => fam == "v6",
        xwall_core::rules::AddressFamily::Any => true,
    }
}

/// Does the part's address matcher apply on a layer of family `fam`?
/// Parts without an address matcher (ports only) fit every family.
fn part_fits(address: &Option<xwall_core::rules::AddressMatcher>, fam: &str) -> bool {
    match address {
        None => true,
        Some(m) => match m {
            xwall_core::rules::AddressMatcher::Exact(IpAddr::V4(_))
            | xwall_core::rules::AddressMatcher::Range(IpAddr::V4(_), _)
            | xwall_core::rules::AddressMatcher::Range(_, IpAddr::V4(_))
            | xwall_core::rules::AddressMatcher::Cidr(IpAddr::V4(_), _) => fam == "v4",
            _ => fam == "v6",
        },
    }
}

/// Compile the address matcher into conditions (`local` selects the local
/// address field instead of remote).
fn push_addr_conds(
    address: &Option<xwall_core::rules::AddressMatcher>,
    local: bool,
    out: &mut Vec<Cond>,
) {
    let Some(m) = address else { return };
    // Ranges compile to FWP_MATCH_RANGE (exact low..high) — a single
    // covering prefix would both over-match below `lo` and drop the top
    // of the range, silently mis-scoping the rule.
    let c = match m {
        xwall_core::rules::AddressMatcher::Exact(IpAddr::V4(a)) => {
            Cond::RemoteV4(u32::from(*a), u32::MAX)
        }
        xwall_core::rules::AddressMatcher::Range(IpAddr::V4(lo), IpAddr::V4(hi)) => {
            Cond::RemoteV4Range(u32::from(*lo), u32::from(*hi))
        }
        xwall_core::rules::AddressMatcher::Cidr(IpAddr::V4(n), bits) => {
            Cond::RemoteV4(v4_network(u32::from(*n), *bits), prefix_to_v4_mask(*bits))
        }
        xwall_core::rules::AddressMatcher::Exact(IpAddr::V6(a)) => Cond::RemoteV6(octets(a), 128),
        xwall_core::rules::AddressMatcher::Range(IpAddr::V6(lo), IpAddr::V6(hi)) => {
            Cond::RemoteV6Range(octets(lo), octets(hi))
        }
        xwall_core::rules::AddressMatcher::Cidr(IpAddr::V6(n), bits) => {
            Cond::RemoteV6(v6_network(octets(n), *bits), *bits)
        }
        _ => return,
    };
    out.push(if local { mirror_local(c) } else { c });
}

fn mirror_local(c: Cond) -> Cond {
    match c {
        Cond::RemoteV4(a, m) => Cond::LocalV4(a, m),
        Cond::RemoteV6(a, p) => Cond::LocalV6(a, p),
        Cond::RemoteV4Range(lo, hi) => Cond::LocalV4Range(lo, hi),
        Cond::RemoteV6Range(lo, hi) => Cond::LocalV6Range(lo, hi),
        other => other,
    }
}

fn octets(a: &std::net::Ipv6Addr) -> [u8; 16] {
    a.octets()
}

fn v4_network(addr: u32, bits: u8) -> u32 {
    if bits == 0 {
        0
    } else if bits >= 32 {
        addr
    } else {
        addr & (u32::MAX << (32 - bits as u32))
    }
}

fn prefix_to_v4_mask(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else if bits >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - bits as u32)
    }
}

fn v6_network(addr: [u8; 16], bits: u8) -> [u8; 16] {
    let mut net = [0u8; 16];
    let full = (bits.div_ceil(8)) as usize;
    net[..full.min(16)].copy_from_slice(&addr[..full.min(16)]);
    if full < 16 && !bits.is_multiple_of(8) {
        let mask = 0xFFu8 << (8 - (bits % 8));
        net[full] = addr[full] & mask;
    }
    net
}

fn uuid_to_guid(u: &Uuid) -> windows_sys::core::GUID {
    windows_sys::core::GUID::from_u128(u.as_u128())
}

/// Add one filter on one layer with the compiled conditions.
fn add_filter_one(
    engine: HANDLE,
    key: windows_sys::core::GUID,
    layer: windows_sys::core::GUID,
    display: &str,
    allow: bool,
    weight: u8,
    conds: &[Cond],
) -> Result<(), String> {
    let action = if allow {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };

    let mut desc16: Vec<u16> = display.encode_utf16().collect();
    desc16.push(0);
    let mut name16: Vec<u16> = "XWall".encode_utf16().collect();
    name16.push(0);

    // Backing storage for every condition value. All pointers are taken
    // AFTER every value is stored (two-phase build): pushing to a Vec can
    // reallocate it, which would dangle pointers taken on earlier entries.
    let mut blob_holder: Vec<Vec<u8>> = Vec::new();
    let mut v4_masks: Vec<FWP_V4_ADDR_MASK> = Vec::new();
    let mut v6_masks: Vec<FWP_V6_ADDR_AND_MASK> = Vec::new();
    let mut ranges: Vec<FWP_RANGE0> = Vec::new();
    let mut v6_arrays: Vec<FWP_BYTE_ARRAY16> = Vec::new();

    // Phase 1: store every value; remember where it will live.
    // Slot = (field key, match type, kind, index into its storage Vec).
    enum Slot {
        Blob(usize),
        V4Mask(usize),
        V6Mask(usize),
        Range(usize),
        Uint8(u8),
        Uint32(u32),
    }
    let mut slots: Vec<(windows_sys::core::GUID, i32, Slot)> = Vec::with_capacity(conds.len());
    for c in conds {
        let slot = match c {
            Cond::AppBlob(b) => {
                blob_holder.push(b.clone());
                Slot::Blob(blob_holder.len() - 1)
            }
            Cond::RemoteV4(addr, mask) | Cond::LocalV4(addr, mask) => {
                v4_masks.push(FWP_V4_ADDR_MASK {
                    addr: *addr,
                    mask: *mask,
                });
                Slot::V4Mask(v4_masks.len() - 1)
            }
            Cond::RemoteV6(addr, prefix) | Cond::LocalV6(addr, prefix) => {
                v6_masks.push(FWP_V6_ADDR_AND_MASK {
                    addr: *addr,
                    prefixLength: *prefix,
                });
                Slot::V6Mask(v6_masks.len() - 1)
            }
            Cond::RemoteV6Range(lo, hi) | Cond::LocalV6Range(lo, hi) => {
                ranges.push(v6_range_value(*lo, *hi, &mut v6_arrays));
                Slot::Range(ranges.len() - 1)
            }
            Cond::RemoteV4Range(lo, hi) | Cond::LocalV4Range(lo, hi) => {
                ranges.push(u32_range_value(*lo, *hi));
                Slot::Range(ranges.len() - 1)
            }
            Cond::RemotePort(lo, hi) | Cond::LocalPort(lo, hi) => {
                ranges.push(range_value(*lo, *hi));
                Slot::Range(ranges.len() - 1)
            }
            Cond::Protocol(p) => Slot::Uint8(*p),
            Cond::Loopback => Slot::Uint32(IF_TYPE_SOFTWARE_LOOPBACK),
        };
        let (field, match_type) = match c {
            Cond::AppBlob(_) => (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL),
            Cond::RemoteV4(_, _) | Cond::RemoteV4Range(_, _) => {
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::LocalV4(_, _) | Cond::LocalV4Range(_, _) => {
                (FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::RemoteV6(_, _) | Cond::RemoteV6Range(_, _) => {
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::LocalV6(_, _) | Cond::LocalV6Range(_, _) => {
                (FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::RemotePort(_, _) => (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_RANGE),
            Cond::LocalPort(_, _) => (FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_RANGE),
            Cond::Protocol(_) => (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL),
            Cond::Loopback => (FWPM_CONDITION_INTERFACE_TYPE, FWP_MATCH_EQUAL),
        };
        // Address ranges need FWP_MATCH_RANGE, not FWP_MATCH_EQUAL.
        let match_type = match c {
            Cond::RemoteV4Range(_, _)
            | Cond::LocalV4Range(_, _)
            | Cond::RemoteV6Range(_, _)
            | Cond::LocalV6Range(_, _) => FWP_MATCH_RANGE,
            _ => match_type,
        };
        slots.push((field, match_type, slot));
    }

    // Phase 2: all storage Vecs are final; take pointers safely.
    let blob_ptrs: Vec<FWP_BYTE_BLOB> = blob_holder
        .iter()
        .map(|d| FWP_BYTE_BLOB {
            size: d.len() as u32,
            data: d.as_ptr() as *mut u8,
        })
        .collect();
    let mut built: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(slots.len());
    for (field, match_type, slot) in slots {
        let value = match slot {
            Slot::Blob(i) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::BYTE_BLOB,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &blob_ptrs[i] as *const _ as *mut FWP_BYTE_BLOB,
                },
            },
            Slot::V4Mask(i) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &v4_masks[i] as *const _ as *mut FWP_V4_ADDR_MASK,
                },
            },
            Slot::V6Mask(i) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::V6_ADDR_AND_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &v6_masks[i] as *const _ as *mut FWP_V6_ADDR_AND_MASK,
                },
            },
            Slot::Range(i) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::RANGE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    rangeValue: &ranges[i] as *const _ as *mut FWP_RANGE0,
                },
            },
            Slot::Uint8(v) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: v },
            },
            Slot::Uint32(v) => FWP_CONDITION_VALUE0 {
                r#type: fwp_type::UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
            },
        };
        built.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: match_type,
            conditionValue: value,
        });
    }

    let mut f: FWPM_FILTER0 = unsafe { mem::zeroed() };
    f.filterKey = key;
    f.displayData.name = name16.as_mut_ptr();
    f.displayData.description = desc16.as_mut_ptr();
    f.flags = 1; // FWPM_FILTER_FLAG_PERSISTENT
    f.layerKey = layer;
    f.subLayerKey = guids::SUBLAYER;
    f.weight = FWP_VALUE0 {
        r#type: fwp_type::UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: weight },
    };
    f.numFilterConditions = built.len() as u32;
    f.filterCondition = if built.is_empty() {
        std::ptr::null_mut()
    } else {
        built.as_mut_ptr()
    };
    f.action = FWPM_ACTION0 {
        r#type: action,
        Anonymous: FWPM_ACTION0_0 {
            filterType: windows_sys::core::GUID::from_u128(0),
        },
    };
    let mut id: u64 = 0;
    let hr = unsafe { FwpmFilterAdd0(engine, &f, std::ptr::null_mut(), &mut id) };
    if hr != 0 {
        return Err(format!("FwpmFilterAdd0 {}", hr_str(hr)));
    }
    Ok(())
}

fn range_value(lo: u16, hi: u16) -> FWP_RANGE0 {
    FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: fwp_type::UINT16,
            Anonymous: FWP_VALUE0_0 { uint16: lo },
        },
        valueHigh: FWP_VALUE0 {
            r#type: fwp_type::UINT16,
            Anonymous: FWP_VALUE0_0 { uint16: hi },
        },
    }
}

/// IPv4 address range as FWP_MATCH_RANGE (host-order UINT32 endpoints).
fn u32_range_value(lo: u32, hi: u32) -> FWP_RANGE0 {
    FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: fwp_type::UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: lo },
        },
        valueHigh: FWP_VALUE0 {
            r#type: fwp_type::UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: hi },
        },
    }
}

/// IPv6 address range as FWP_MATCH_RANGE (BYTE_ARRAY16 endpoints).
/// The 16-byte endpoint arrays must outlive the FwpmFilterAdd0 call; the
/// caller's `v6_array_storage` keeps them alive.
fn v6_range_value(lo: [u8; 16], hi: [u8; 16], storage: &mut Vec<FWP_BYTE_ARRAY16>) -> FWP_RANGE0 {
    storage.push(FWP_BYTE_ARRAY16 { byteArray16: lo });
    storage.push(FWP_BYTE_ARRAY16 { byteArray16: hi });
    let n = storage.len();
    FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: fwp_type::BYTE_ARRAY16,
            Anonymous: FWP_VALUE0_0 {
                byteArray16: &mut storage[n - 2],
            },
        },
        valueHigh: FWP_VALUE0 {
            r#type: fwp_type::BYTE_ARRAY16,
            Anonymous: FWP_VALUE0_0 {
                byteArray16: &mut storage[n - 1],
            },
        },
    }
}

/// Delete every filter in the XWall sublayer (crash-safe teardown).
/// The WFP enum template cannot filter by sublayer, so we enumerate all
/// filters and match the sublayer key in code.
unsafe fn purge_sublayer_filters(engine: HANDLE) -> Result<(), String> {
    let mut handle = std::ptr::null_mut();
    let hr = FwpmFilterCreateEnumHandle0(engine, std::ptr::null(), &mut handle);
    if hr != 0 {
        return Err(format!("FwpmFilterCreateEnumHandle0 {}", hr_str(hr)));
    }
    loop {
        let mut filters: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned: u32 = 0;
        let hr = FwpmFilterEnum0(engine, handle, 256, &mut filters, &mut returned);
        if hr != 0 || filters.is_null() || returned == 0 {
            if hr != 0 {
                FwpmFilterDestroyEnumHandle0(engine, handle);
                return Err(format!("FwpmFilterEnum0 {}", hr_str(hr)));
            }
            break;
        }
        for i in 0..returned as usize {
            let f = *filters.add(i);
            if guid_eq(&(*f).subLayerKey, &guids::SUBLAYER) {
                let _ = FwpmFilterDeleteByKey0(engine, &(*f).filterKey);
            }
        }
        FwpmFreeMemory0(&mut filters as *mut *mut *mut FWPM_FILTER0 as *mut *mut c_void);
        if returned < 256 {
            break;
        }
    }
    FwpmFilterDestroyEnumHandle0(engine, handle);
    Ok(())
}

/// Map `\device\harddiskvolumeN\...` to a DOS path using QueryDosDeviceW.
fn nt_to_dos(nt: &str) -> String {
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
    const BUF: usize = 1024;
    let mut drives = [0u16; BUF];
    let n = unsafe { GetLogicalDriveStringsW(BUF as u32, drives.as_mut_ptr()) } as usize;
    if n == 0 || n > BUF {
        return nt.to_string();
    }
    // drives is a NUL-separated list: "C:\\\0D:\\\0..."
    let mut start = 0usize;
    while start < n && drives[start] != 0 {
        let end = drives[start..n].iter().position(|&c| c == 0).unwrap_or(n);
        let drive = &drives[start..end];
        start = end + 1;
        if drive.is_empty() {
            continue;
        }
        // Query the NT prefix of the drive (e.g. "C:\" -> "\Device\HarddiskVolume3").
        let mut target = drive.to_vec();
        if target.last() == Some(&0) {
            target.pop();
        }
        let mut nt_prefix = [0u16; BUF];
        let m = unsafe { QueryDosDeviceW(target.as_ptr(), nt_prefix.as_mut_ptr(), BUF as u32) }
            as usize;
        if m == 0 {
            continue;
        }
        let nt_path: String = nt_prefix[..m]
            .split(|&c| c == 0)
            .next()
            .unwrap_or(&[])
            .iter()
            .map(|&c| char::from_u32(c as u32).unwrap_or('?'))
            .collect::<String>()
            .to_lowercase();
        if nt.starts_with(&nt_path) {
            let rest = &nt[nt_path.len()..];
            let letter: String = drive
                .iter()
                .map(|&c| char::from_u32(c as u32).unwrap_or('?'))
                .collect();
            return format!("{}{}", letter.trim_end_matches('\\'), rest);
        }
    }
    nt.to_string()
}
