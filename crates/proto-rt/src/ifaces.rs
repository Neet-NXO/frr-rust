use rib_api::{InterfaceInfo, RibEvent, VrfId, VrfInfo};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Interfaces and VRFs as last told by the RIB.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Ifaces {
    pub ifs: BTreeMap<u32, InterfaceInfo>,
    pub vrfs: BTreeMap<VrfId, VrfInfo>,
}

impl Ifaces {
    pub fn update(&mut self, ev: &RibEvent) {
        match ev {
            RibEvent::Interface(i) => {
                self.ifs.insert(i.ifindex, i.clone());
            }
            RibEvent::InterfaceGone { ifindex, .. } => {
                self.ifs.remove(ifindex);
            }
            RibEvent::Vrf(v) => {
                self.vrfs.insert(v.id, v.clone());
            }
            RibEvent::VrfGone { id, .. } => {
                self.vrfs.remove(id);
            }
            _ => {}
        }
    }
    pub fn get(&self, ifindex: u32) -> Option<&InterfaceInfo> {
        self.ifs.get(&ifindex)
    }
    pub fn by_name(&self, name: &str) -> Option<&InterfaceInfo> {
        self.ifs.values().find(|i| i.name == name)
    }
    pub fn name(&self, ifindex: u32) -> String {
        self.get(ifindex)
            .map_or_else(|| format!("if{ifindex}"), |i| i.name.clone())
    }
    /// The id of a VRF; the default VRF is always known.
    pub fn vrf(&self, name: &str) -> Option<VrfId> {
        if name == "default" {
            Some(VrfId::DEFAULT)
        } else {
            self.vrfs.values().find(|v| v.name == name).map(|v| v.id)
        }
    }
    pub fn vrf_name(&self, id: VrfId) -> String {
        if id == VrfId::DEFAULT {
            "default".into()
        } else {
            self.vrfs
                .get(&id)
                .map_or_else(|| format!("vrf{}", id.0), |v| v.name.clone())
        }
    }
    /// The interface that owns an address.
    pub fn owner(&self, a: IpAddr, vrf: VrfId) -> Option<&InterfaceInfo> {
        self.ifs
            .values()
            .find(|i| i.vrf == vrf && i.addrs.iter().any(|x| x.addr == a))
    }
}

pub fn ipv4_of(i: &InterfaceInfo) -> impl Iterator<Item = (Ipv4Addr, u8)> + '_ {
    i.addrs.iter().filter_map(|a| {
        if let IpAddr::V4(v) = a.addr {
            Some((v, a.len))
        } else {
            None
        }
    })
}

pub fn ipv6_of(i: &InterfaceInfo) -> impl Iterator<Item = (Ipv6Addr, u8)> + '_ {
    i.addrs.iter().filter_map(|a| {
        if let IpAddr::V6(v) = a.addr {
            Some((v, a.len))
        } else {
            None
        }
    })
}

pub fn is_link_local(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

pub fn link_local_of(i: &InterfaceInfo) -> Option<Ipv6Addr> {
    ipv6_of(i).map(|a| a.0).find(|a| is_link_local(*a))
}
