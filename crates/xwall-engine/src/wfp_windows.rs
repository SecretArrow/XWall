//! Windows WFP engine binding (Windows-only) via windows-sys.
//!
//! Mirrors simplewall's `src/wfp.c` architecture:
//! - one persistent engine/session,
//! - provider + sublayer with fixed GUIDs and weight 0xFFFF,
//! - per-app / per-rule filters on the weight ladder 0x08..0x0F,
//! - every filter key tracked for precise teardown,
//! - app-id blobs obtained with FwpmGetAppIdFromFileName0.

#![allow(non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use uuid::Uuid;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_PROVIDER0, FWPM_SESSION0,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_VALUE0,
    FWP_VALUE0_0,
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

/// Errors surfaced by the engine.
#[derive(Debug)]
pub struct WfpError(pub String);

impl std::fmt::Display for WfpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wfp: {}", self.0)
    }
}

impl std::error::Error for WfpError {}

/// The WFP engine facade. All mutating calls serialize through internal locks.
pub struct WfpEngine {
    engine: Mutex<Option<HANDLE>>,
    installed: AtomicBool,
    temporary: AtomicBool,
    /// owner key → filter GUIDs we created (for teardown).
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

    /// Open the engine and register provider + sublayer if absent.
    pub fn install(&self, temporary: bool) -> Result<(), WfpError> {
        let mut session: FWPM_SESSION0 = unsafe { mem::zeroed() };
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
        Ok(())
    }

    /// Remove all our filters, sublayer and provider; close the engine.
    pub fn uninstall(&self) -> Result<(), WfpError> {
        let engine = self
            .engine
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clone();
        let Some(engine) = engine else {
            self.installed.store(false, Ordering::SeqCst);
            return Ok(());
        };
        let all: Vec<Uuid> = {
            let mut map = self
                .filter_guids
                .lock()
                .map_err(|e| WfpError(e.to_string()))?;
            map.values().flatten().cloned().collect()
        };
        for u in &all {
            let g = uuid_to_guid(u);
            let _ = unsafe { FwpmFilterDeleteByKey0(engine, &g) };
        }
        self.filter_guids
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clear();
        let _ = unsafe { FwpmSubLayerDeleteByKey0(engine, &guids::SUBLAYER) };
        let _ = unsafe { FwpmProviderDeleteByKey0(engine, &guids::PROVIDER) };
        unsafe { FwpmEngineClose0(engine) };
        self.installed.store(false, Ordering::SeqCst);
        Ok(())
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

    /// Add an app-level permit/block filter (owner = app id key).
    pub fn add_app_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        app_blob: &[u8],
    ) -> Result<Uuid, WfpError> {
        self.add_scoped_filter(
            owner,
            display,
            allow,
            xwall_core::rules::weights::APP,
            Some(app_blob),
        )
    }

    /// Add a rule filter with an explicit weight; `app_blob` scopes it to one app.
    pub fn add_rule_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        weight: u8,
        app_blob: Option<&[u8]>,
    ) -> Result<Uuid, WfpError> {
        self.add_scoped_filter(owner, display, allow, weight, app_blob)
    }

    fn add_scoped_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        weight: u8,
        app_blob: Option<&[u8]>,
    ) -> Result<Uuid, WfpError> {
        let engine = self
            .engine
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clone();
        let Some(engine) = engine else {
            return Err(WfpError("engine not open".into()));
        };
        let key = Uuid::new_v4();
        add_filter_on_layers(engine, uuid_to_guid(&key), display, allow, weight, app_blob)
            .map_err(WfpError)?;
        self.filter_guids
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .entry(owner.to_string())
            .or_default()
            .push(key);
        Ok(key)
    }

    /// Remove all filters belonging to one owner; returns how many were removed.
    pub fn remove_owner_filters(&self, owner: &str) -> Result<usize, WfpError> {
        let engine = self
            .engine
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clone();
        let Some(engine) = engine else {
            return Ok(0);
        };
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

fn uuid_to_guid(u: &Uuid) -> windows_sys::core::GUID {
    windows_sys::core::GUID::from_u128(u.as_u128())
}

use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFreeMemory0, FWP_BYTE_BLOB,
};

/// Add one filter on both ALE connect layers (v4 + v6), app-scoped when a
/// blob is given, with the given weight and action.
fn add_filter_on_layers(
    engine: HANDLE,
    key: windows_sys::core::GUID,
    display: &str,
    allow: bool,
    weight: u8,
    app_blob: Option<&[u8]>,
) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_PERMIT, FWP_MATCH_EQUAL,
    };
    let layers = [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "outbound"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "outbound"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "inbound"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "inbound"),
    ];
    let action = if allow {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };

    let mut desc16: Vec<u16> = display.encode_utf16().collect();
    desc16.push(0);
    let mut name16: Vec<u16> = "XWall".encode_utf16().collect();
    name16.push(0);

    // Keep the blob alive across the FwpmFilterAdd0 calls.
    let mut blob_holder: Vec<u8> = Vec::new();
    let mut condition_storage: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    let mut blob_struct: FWP_BYTE_BLOB = unsafe { mem::zeroed() };
    if let Some(b) = app_blob {
        blob_holder = b.to_vec();
        blob_struct.size = blob_holder.len() as u32;
        // NOTE: cast to keep the pointer stable while `holder` is alive.
        blob_struct.data = blob_holder.as_mut_ptr();
        condition_storage.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: 12, // FWP_BYTE_BLOB_TYPE
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &blob_struct as *const _ as *mut FWP_BYTE_BLOB,
                },
            },
        });
    }
    let (cond_ptr, cond_len) = if condition_storage.is_empty() {
        (std::ptr::null_mut(), 0u32)
    } else {
        (
            condition_storage.as_mut_ptr(),
            condition_storage.len() as u32,
        )
    };

    let mut last_err = String::new();
    for (layer, _side) in layers {
        let mut f: FWPM_FILTER0 = unsafe { mem::zeroed() };
        f.filterKey = key;
        f.displayData = FWPM_DISPLAY_DATA0 {
            name: name16.as_mut_ptr(),
            description: desc16.as_mut_ptr(),
        };
        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
        f.layerKey = layer;
        f.subLayerKey = guids::SUBLAYER;
        f.weight = FWP_VALUE0 {
            r#type: 1, // FWP_UINT8
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        };
        f.numFilterConditions = cond_len;
        f.filterCondition = cond_ptr;
        f.action = FWPM_ACTION0 {
            r#type: action,
            Anonymous: FWPM_ACTION0_0 {
                filterType: windows_sys::core::GUID::from_u128(0),
            },
        };
        let mut id: u64 = 0;
        let hr = unsafe { FwpmFilterAdd0(engine, &f, std::ptr::null_mut(), &mut id) };
        if hr != 0 {
            last_err = format!("FwpmFilterAdd0 {}", hr_str(hr));
        }
    }
    if last_err.is_empty() {
        Ok(())
    } else {
        Err(last_err)
    }
}

impl Default for WfpEngine {
    fn default() -> Self {
        Self::new()
    }
}
