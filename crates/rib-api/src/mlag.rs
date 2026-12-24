//! Two routers that hosts are attached to with one bond each (MLAG): what the module that
//! looks after the pair and the RIB tell each other. The RIB does everything that is about
//! the bridge, the bonds and their hosts here; the module knows the other router.

use crate::Mac;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// How bridge and bonds should be. Always all of it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MlagSetup {
    /// Comes back in [`crate::RibEvent::MlagApplied`].
    pub generation: u64,
    /// Only tell about the ports. Whatever has been set up before stays.
    pub ask: bool,
    /// The bridge port that leads to the other router. Its bridge is the one all of this is
    /// about.
    pub peer_link: String,
    /// What bonds call themselves in LACP: address and priority.
    pub system: Option<(Mac, u16)>,
    pub bonds: Vec<MlagBond>,
    /// Tunnels start at this address, which this host has for as long, instead of their own.
    pub anycast: Option<IpAddr>,
    /// Their own addresses, for those that have been told in [`MlagPorts::tunnels`].
    pub own: Vec<(String, IpAddr)>,
    /// If both routers have heard a host at the same time, this one is right.
    pub first: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MlagBond {
    pub name: String,
    /// The same number on both routers.
    pub id: u16,
    /// Keep the members down, so that the other end notices. They come up only when the
    /// filters are in effect.
    pub hold: bool,
    /// The other router serves this one as well, so what comes from there must not go out
    /// here.
    pub shared: bool,
    /// Do not send flooded frames there for now: the other router has not yet confirmed that
    /// it no longer sends what comes from here.
    pub quiet: bool,
    /// Whoever is behind it, it is not the same as at the other router: a port like others.
    pub alone: bool,
}

/// What there is of the ports in the [`MlagSetup`].
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MlagPorts {
    /// Seconds since the RIB has started.
    pub age: u64,
    pub bridge: Option<MlagBridge>,
    pub peer_link: Option<MlagPort>,
    pub bonds: Vec<MlagPort>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MlagBridge {
    pub name: String,
    /// Keeps VLANs apart. If not, all is VLAN 0.
    pub filtering: bool,
    /// VLANs and their VXLAN networks.
    pub vnis: Vec<(u16, u32)>,
    /// Tunnel devices of the bridge, with the address they have by themselves.
    pub tunnels: Vec<(String, IpAddr)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MlagPort {
    pub name: String,
    pub ifindex: u32,
    /// Up, with carrier.
    pub up: bool,
    /// A port of the bridge.
    pub bridged: bool,
    pub mtu: u32,
    /// Ranges of VLANs.
    pub vlans: Vec<(u16, u16)>,
    /// The configuration makes an EVPN Ethernet segment of it as well.
    pub segment: bool,
    /// `None`: not a bond.
    pub bond: Option<MlagLacp>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlagLacp {
    /// Mode 802.3ad.
    pub lacp: bool,
    /// What it calls itself, if that is not its own address.
    pub system: Option<Mac>,
    /// At the other end.
    pub partner: Option<Mac>,
    /// A member is not shut down.
    pub enabled: bool,
}

/// Where a host is, as both routers understand it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MlagPlace {
    /// Behind the bond with this number.
    Bond(u16),
    /// Behind a port that only the router that says so has.
    Port,
    /// The router itself.
    Router,
}

/// What one router tells the other. This also goes over the network.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlagNews {
    /// Heard there, or no longer (`None`). A higher number is newer. `failed`: only because
    /// the port is down, so the host may still be there.
    Host { vlan: u16, mac: Mac, at: Option<(MlagPlace, u32)>, failed: bool },
    /// An IP neighbor. `fresh`: it has just answered.
    Neighbor { vlan: u16, ip: IpAddr, mac: Mac, router: bool, fresh: bool },
    /// A neighbor is asked whether it is still there, or has not answered. Has it answered you?
    Ask { vlan: u16, ip: IpAddr },
}

/// What the module passes on from the other router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum MlagPeer {
    /// Everything follows now. What is not repeated before [`MlagPeer::Complete`] is over.
    Begin,
    News(Vec<MlagNews>),
    Complete,
    /// It is gone.
    Lost,
}
