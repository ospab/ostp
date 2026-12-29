//! Static blocks survive helper failure until explicit recovery or BFE shutdown.
//! All outside access, including exclusions, belongs to the dynamic session.
use anyhow::{bail, Result};
use std::{net::SocketAddr, os::windows::ffi::OsStrExt, ptr::{null, null_mut}, sync::Arc};
use windows_sys::{core::GUID, Win32::{Foundation::HANDLE, NetworkManagement::{
    IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
}, System::Rpc::RPC_C_AUTHN_WINNT}};

const SUBLAYER: GUID = GUID::from_u128(0x74d55bb8_3507_4ddd_86fd_d00188f66e22);
const LAYERS: [GUID; 2] = [FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6];

fn check(code: u32) -> Result<()> {
    if code != 0 { bail!("OSTP kill switch: Windows filtering error {code:#x}"); }
    Ok(())
}

// One fixed key per family and action. Never enumerate or clear unrelated rules.
const BLOCK: [GUID; 2] = [
    GUID::from_u128(0x9adebb93_727e_4dce_9ef6_30a4c02c20aa),
    GUID::from_u128(0x6fff3502_bc39_4eb1_b5be_86caaeddd670),
];
const LOOPBACK: [GUID; 2] = [
    GUID::from_u128(0x6083aa06_233b_456c_a738_5feeb3fd29f7),
    GUID::from_u128(0x84945a23_854f_4c53_a088_5c7d80a267aa),
];

struct Engine(HANDLE);
pub struct Policy {
    permits: Option<Engine>,
    stop: tokio::sync::watch::Receiver<bool>,
}

// WFP engine handles are thread-safe. Arc keeps the handle alive until the
// last adapter permit is removed. Only setup modifies the transaction.
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0); }
    }
}

type Condition = FWPM_FILTER_CONDITION0;
type Value = FWP_CONDITION_VALUE0_0;

fn equal(key: GUID, kind: FWP_DATA_TYPE, value: Value) -> Condition {
    Condition {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
    }
}

fn port(key: GUID, n: u16) -> Condition {
    equal(key, FWP_UINT16, Value { uint16: n })
}

fn protocol(n: u8) -> Condition {
    equal(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: n })
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn current() -> Result<Self> {
        let path: Vec<u16> = std::env::current_exe()?.as_os_str().encode_wide().chain([0]).collect();
        let mut id = null_mut();
        unsafe { check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id))?; }
        Ok(Self(id))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        let mut ptr = self.0.cast();
        unsafe { FwpmFreeMemory0(&mut ptr) };
    }
}

impl Engine {
    fn begin(dynamic: bool) -> Result<Self> {
        let session = FWPM_SESSION0 {
            flags: if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 },
            txnWaitTimeoutInMSec: 5000,
            ..Default::default()
        };
        let mut handle = null_mut();
        unsafe {
            check(FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle))?;
            let engine = Self(handle);
            check(FwpmTransactionBegin0(handle, 0))?;
            Ok(engine)
        }
    }

    fn commit(&self) -> Result<()> {
        unsafe { check(FwpmTransactionCommit0(self.0)) }
    }

    unsafe fn add(&self, layer: GUID, conditions: &mut [Condition]) -> Result<u64> {
        unsafe { self.insert(layer, GUID::default(), true, conditions) }
    }

    // All pointer-valued conditions must live through the synchronous add.
    unsafe fn insert(&self, layer: GUID, key: GUID, permit: bool, conditions: &mut [Condition]) -> Result<u64> {
        let mut name: Vec<_> = "OSTP kill switch".encode_utf16().chain([0]).collect();
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER;
        // Higher weight range for exceptions, soft permits respect other firewalls.
        filter.filterKey = key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if permit { 15 } else { 0 };
        filter.action.r#type = if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        if !conditions.is_empty() {
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = conditions.as_mut_ptr();
        }
        let mut id = 0;
        unsafe { check(FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id))?; }
        Ok(id)
    }

    fn stage_blocks(&self, scopes: [&mut [Condition]; 2]) -> Result<()> {
        let mut name: Vec<_> = "OSTP protected TUN".encode_utf16().chain([0]).collect();
        unsafe {
            let mut sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER, weight: 0x8000, ..Default::default()
            };
            sub.displayData.name = name.as_mut_ptr();
            check(FwpmSubLayerAdd0(self.0, &sub, null_mut()))?;
            for (i, (layer, scope)) in LAYERS.into_iter().zip(scopes).enumerate() {
                self.insert(layer, BLOCK[i], false, scope)?;
                // Keep local IPC available for recovery, even without ostpd.
                let mut local = equal(FWPM_CONDITION_FLAGS, FWP_UINT32, Value { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK });
                local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                self.insert(layer, LOOPBACK[i], true, &mut [local])?;
            }
        }
        Ok(())
    }

    fn stage_permits(&self, server: SocketAddr, tcp: bool, ips: &[String]) -> Result<()> {
        unsafe {
            for (i, layer) in LAYERS.into_iter().enumerate() {
                let (client, router) = if i == 0 { (68, 67) } else { (546, 547) };
                self.add(layer, &mut [protocol(17), port(FWPM_CONDITION_IP_LOCAL_PORT, client),
                    port(FWPM_CONDITION_IP_REMOTE_PORT, router)])?;
            }
            // IPv6 router and neighbour discovery. ICMP type maps to local port.
            for ty in [133, 135, 136] {
                self.add(LAYERS[1], &mut [protocol(58), port(FWPM_CONDITION_IP_LOCAL_PORT, ty)])?;
            }
            let remote = port(FWPM_CONDITION_IP_REMOTE_PORT, server.port());
            let transport = protocol(if tcp { 6 } else { 17 });
            let app_id = AppId::current()?;
            let mut other_app = equal(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, Value { byteBlob: app_id.0 });
            other_app.matchType = FWP_MATCH_NOT_EQUAL;
            // ALE knows the owning executable. The transport layer still
            // enforces interface, address and protocol for outgoing packets.
            match server {
                SocketAddr::V4(v4) => {
                    let ip = equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, Value { uint32: u32::from(*v4.ip()) });
                    self.insert(FWPM_LAYER_ALE_AUTH_CONNECT_V4, GUID::default(), false,
                        &mut [ip, remote, transport, other_app])?;
                    self.add(LAYERS[0], &mut [ip, remote, transport])?;
                }
                SocketAddr::V6(v6) => {
                    let mut addr = FWP_BYTE_ARRAY16 { byteArray16: v6.ip().octets() };
                    let ip = equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE, Value { byteArray16: &mut addr });
                    self.insert(FWPM_LAYER_ALE_AUTH_CONNECT_V6, GUID::default(), false,
                        &mut [ip, remote, transport, other_app])?;
                    self.add(LAYERS[1], &mut [ip, remote, transport])?;
                }
            }
            for text in ips {
                if let Some(ostp_core::net::Cidr::V4(ip, bits)) = ostp_core::net::parse_cidr(text) {
                    if bits == 0 { bail!("IPv4 /0 would disable the kill switch"); }
                    let mask = u32::MAX << (32 - bits);
                    let mut net = FWP_V4_ADDR_AND_MASK { addr: ip & mask, mask };
                    self.add(LAYERS[0], &mut [equal(FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V4_ADDR_MASK, Value { v4AddrMask: &mut net })])?;
                }
            }
            Ok(())
        }
    }

}

// The last delete fails while any dynamic permit references the sublayer.
// Closing an uncommitted transaction rolls back ALL deletes in that case.
pub fn recover() -> Result<()> {
    remove_blocks()?;
    // A hard exit also skipped the ordinary WindowsRouteGuard teardown.
    super::remove_guard_rules();
    Ok(())
}

fn remove_blocks() -> Result<()> {
    let engine = Engine::begin(false)?;
    unsafe {
        for key in BLOCK.iter().chain(LOOPBACK.iter()) {
            check(FwpmFilterDeleteByKey0(engine.0, key))?;
        }
        check(FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER))?;
    }
    engine.commit()
}

impl Policy {
    pub fn start(server: SocketAddr, tcp: bool, ips: &[String], stop: tokio::sync::watch::Receiver<bool>) -> Result<Arc<Self>> {
        let base = Engine::begin(false)?;
        base.stage_blocks([&mut [], &mut []]).map_err(|e| anyhow::anyhow!(
            "{e}. If a previous tunnel crashed, use Settings > Connection > Release emergency block."
        ))?;
        base.commit()?;
        // Never open a gap. Failure in the second transaction leaves the block.
        let permits = (|| -> Result<Engine> {
            let permits = Engine::begin(true)?;
            permits.stage_permits(server, tcp, ips)?;
            permits.commit()?;
            Ok(permits)
        })().map_err(|e| anyhow::anyhow!(
            "{e}. Traffic is blocked. Use Settings > Connection > Release emergency block."
        ))?;
        Ok(Arc::new(Self { permits: Some(permits), stop }))
    }

    fn engine(&self) -> &Engine {
        self.permits.as_ref().expect("live policy")
    }

    pub(super) fn attach(self: &Arc<Self>, idx: u32) -> Result<Adapter> {
        let mut adapter = Adapter(self.clone(), Vec::new());
        unsafe {
            let mut luid = NET_LUID_LH::default();
            check(ConvertInterfaceIndexToLuid(idx, &mut luid))?;
            for layer in LAYERS {
                let interface = equal(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, Value { uint64: &mut luid.Value });
                adapter.1.push(self.engine().add(layer, &mut [interface])?);
            }
        }
        Ok(adapter)
    }
}

pub(super) struct Adapter(Arc<Policy>, Vec<u64>);
impl Drop for Adapter {
    fn drop(&mut self) {
        for id in self.1.drain(..) {
            if let Err(e) = check(unsafe { FwpmFilterDeleteById0(self.0.engine().0, id) }) {
                tracing::error!("Failed to retire Wintun permit: {e}");
            }
        }
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        drop(self.permits.take());
        if *self.stop.borrow() && !std::thread::panicking() {
            if let Err(e) = remove_blocks() {
                tracing::error!("Emergency block still active: {e}");
            }
        }
    }
}

// Exercise the real rules but never commit a system-wide block on a CI runner.
#[test]
fn windows_accepts_protected_session_filters() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    for endpoint in ["192.0.2.1:443", "[2001:db8::1]:443"] {
        let base = Engine::begin(false).unwrap();
        base.stage_blocks([&mut [], &mut []]).unwrap();
        base.stage_permits(endpoint.parse().unwrap(), true, &["198.51.100.0/24".into()]).unwrap();
        unsafe { check(FwpmTransactionAbort0(base.0)).unwrap(); }
    }
    verify_static_block_lifetime();
}

#[cfg(test)]
fn verify_static_block_lifetime() {
    // Limit the committed filters to documentation addresses. Use the same
    // sublayer, keys, transactions and recovery path as the real policy.
    let mut v6 = FWP_BYTE_ARRAY16 {
        byteArray16: "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
    };
    let mut scope_v4 = [equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32,
        Value { uint32: u32::from_be_bytes([192, 0, 2, 1]) })];
    let mut scope_v6 = [equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE,
        Value { byteArray16: &mut v6 })];
    let base = Engine::begin(false).unwrap();
    base.stage_blocks([&mut scope_v4, &mut scope_v6]).unwrap();
    base.commit().unwrap();
    drop(base);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let permits = Engine::begin(true).unwrap();
        unsafe { permits.add(LAYERS[0], &mut scope_v4).unwrap(); }
        permits.commit().unwrap();
        assert!(remove_blocks().is_err(), "recovery must refuse a live policy");
        drop(permits);
    }));
    let cleanup = remove_blocks();
    result.unwrap();
    // Closing both sessions must leave the static objects available to delete.
    cleanup.unwrap();
}
