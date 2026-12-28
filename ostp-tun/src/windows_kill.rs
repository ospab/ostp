//! A dynamic WFP session lives across runner retries. Only the two adapter
//! permits belong to a particular Wintun device. No persistent firewall changes.
use anyhow::{bail, Result};
use std::{net::SocketAddr, ptr::{null, null_mut}, sync::Arc};
use windows_sys::{core::GUID, Win32::{Foundation::HANDLE, NetworkManagement::{
    IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
}, System::Rpc::RPC_C_AUTHN_WINNT}};

const SUBLAYER: GUID = GUID::from_u128(0x74d55bb8_3507_4ddd_86fd_d00188f66e22);
const LAYERS: [GUID; 2] = [FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6];

fn check(code: u32) -> Result<()> {
    if code != 0 { bail!("OSTP kill switch: Windows filtering error {code:#x}"); }
    Ok(())
}

pub struct Policy(HANDLE);
// WFP engine handles are thread-safe. Arc keeps the handle alive until the
// last adapter permit is removed. Only setup modifies the transaction.
unsafe impl Send for Policy {}
unsafe impl Sync for Policy {}

impl Drop for Policy {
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

impl Policy {
    // All pointer-valued conditions must live through the synchronous add.
    unsafe fn add(&self, layer: GUID, conditions: &mut [Condition]) -> Result<u64> {
        let mut name: Vec<_> = "OSTP kill switch".encode_utf16().chain([0]).collect();
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER;
        // Higher weight range for exceptions, soft permits respect other firewalls.
        let permit = !conditions.is_empty();
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if permit { 15 } else { 0 };
        filter.action.r#type = if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        if permit {
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = conditions.as_mut_ptr();
        }
        let mut id = 0;
        unsafe { check(FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id))?; }
        Ok(id)
    }

    pub fn start(server: SocketAddr, ips: &[String]) -> Result<Arc<Self>> {
        let policy = Self::stage(server, ips)?;
        unsafe { check(FwpmTransactionCommit0(policy.0))?; }
        Ok(policy)
    }

    fn stage(server: SocketAddr, ips: &[String]) -> Result<Arc<Self>> {
        let mut name: Vec<_> = "OSTP protected TUN".encode_utf16().chain([0]).collect();
        let mut session = FWPM_SESSION0::default();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = name.as_mut_ptr();
        let mut handle = null_mut();
        // Closing the engine on any error rolls back the transaction.
        unsafe {
            check(FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle))?;
            let policy = Arc::new(Self(handle));
            check(FwpmTransactionBegin0(handle, 0))?;
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER, displayData: session.displayData, weight: 0x8000,
                ..Default::default()
            };
            check(FwpmSubLayerAdd0(handle, &sub, null_mut()))?;
            for (i, layer) in LAYERS.into_iter().enumerate() {
                policy.add(layer, &mut [])?;
                let mut local = equal(FWPM_CONDITION_FLAGS, FWP_UINT32, Value { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK });
                local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                policy.add(layer, &mut [local])?;
                let (client, router) = if i == 0 { (68, 67) } else { (546, 547) };
                policy.add(layer, &mut [protocol(17), port(FWPM_CONDITION_IP_LOCAL_PORT, client),
                    port(FWPM_CONDITION_IP_REMOTE_PORT, router)])?;
            }
            // IPv6 router and neighbour discovery. ICMP type maps to local port.
            for ty in [133, 135, 136] {
                policy.add(LAYERS[1], &mut [protocol(58), port(FWPM_CONDITION_IP_LOCAL_PORT, ty)])?;
            }
            let remote = port(FWPM_CONDITION_IP_REMOTE_PORT, server.port());
            match server {
                SocketAddr::V4(v4) => {
                    let ip = equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, Value { uint32: u32::from(*v4.ip()) });
                    policy.add(LAYERS[0], &mut [ip, remote])?;
                }
                SocketAddr::V6(v6) => {
                    let mut addr = FWP_BYTE_ARRAY16 { byteArray16: v6.ip().octets() };
                    let ip = equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE, Value { byteArray16: &mut addr });
                    policy.add(LAYERS[1], &mut [ip, remote])?;
                }
            }
            for text in ips {
                if let Some(ostp_core::net::Cidr::V4(ip, bits)) = ostp_core::net::parse_cidr(text) {
                    if bits == 0 { bail!("IPv4 /0 would disable the kill switch"); }
                    let mask = u32::MAX << (32 - bits);
                    let mut net = FWP_V4_ADDR_AND_MASK { addr: ip & mask, mask };
                    policy.add(LAYERS[0], &mut [equal(FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_V4_ADDR_MASK, Value { v4AddrMask: &mut net })])?;
                }
            }
            Ok(policy)
        }
    }

    pub(super) fn attach(self: &Arc<Self>, idx: u32) -> Result<Adapter> {
        let mut adapter = Adapter(self.clone(), Vec::new());
        unsafe {
            let mut luid = NET_LUID_LH::default();
            check(ConvertInterfaceIndexToLuid(idx, &mut luid))?;
            for layer in LAYERS {
                let interface = equal(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, Value { uint64: &mut luid.Value });
                adapter.1.push(self.add(layer, &mut [interface])?);
            }
        }
        Ok(adapter)
    }
}

pub(super) struct Adapter(Arc<Policy>, Vec<u64>);
impl Drop for Adapter {
    fn drop(&mut self) {
        for id in self.1.drain(..) {
            if let Err(e) = check(unsafe { FwpmFilterDeleteById0(self.0.0, id) }) {
                tracing::error!("Failed to retire Wintun permit: {e}");
            }
        }
    }
}

// Validate the actual rules with Windows without ever committing the transaction.
// The hosted Windows runner has administrator privileges.
#[test]
fn windows_accepts_protected_session_filters() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    for endpoint in ["192.0.2.1:443", "[2001:db8::1]:443"] {
        let policy = Policy::stage(endpoint.parse().unwrap(), &["198.51.100.0/24".into()]).unwrap();
        drop(policy.attach(1).unwrap());
        unsafe { check(FwpmTransactionAbort0(policy.0)).unwrap(); }
    }
}
