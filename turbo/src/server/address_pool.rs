use dashmap::DashSet;
use ipnet::{IpAddrRange, IpNet, Ipv4AddrRange, Ipv6AddrRange};
use std::net::IpAddr;

/// Represents a pool of addresses from which addresses can be requested and released.
///
/// `network_primary` may be either family. `network_secondary`, when present,
/// is the opposite family, so allocation is described in terms of
/// primary/secondary rather than V4/V6.
pub struct AddressPool {
    network_primary: IpNet,
    network_secondary: Option<IpNet>,
    used_addresses: DashSet<IpAddr>,
}

impl AddressPool {
    /// Creates a new instance of an `AddressPool`.
    ///
    /// ### Arguments
    /// - `network_primary` - the primary network (IPv4 or IPv6)
    /// - `network_secondary` - the optional opposite-family network
    pub fn new(network_primary: IpNet, network_secondary: Option<IpNet>) -> Self {
        let pool = Self {
            network_primary,
            network_secondary,
            used_addresses: DashSet::new(),
        };

        pool.reset();

        pool
    }

    /// Returns the configured primary network.
    pub fn primary_network(&self) -> IpNet {
        self.network_primary
    }

    /// Returns the configured secondary network, if any.
    pub fn secondary_network(&self) -> Option<IpNet> {
        self.network_secondary
    }

    /// Returns the next available address pair (primary, secondary?).
    pub fn next_available_address(&self) -> (Option<IpNet>, Option<IpNet>) {
        let Some(primary) = self.find_available(self.network_primary) else {
            return (None, None);
        };
        if let Some(sec_net) = self.network_secondary {
            match self.find_available(sec_net) {
                Some(secondary) => (Some(primary), Some(secondary)),
                None => {
                    self.release_address(&primary.addr());
                    (None, None)
                }
            }
        } else {
            (Some(primary), None)
        }
    }

    /// Allocates a dynamic address from the primary network.
    pub fn allocate_dynamic_primary(&self) -> Option<IpNet> {
        self.find_available(self.network_primary)
    }

    /// Allocates a dynamic address from the secondary network, if configured.
    pub fn allocate_dynamic_secondary(&self) -> Option<IpNet> {
        self.network_secondary
            .and_then(|net| self.find_available(net))
    }

    /// Allocates a dynamic address from the IPv4 side (whichever slot holds it).
    /// Kept for callers that still think in terms of address families.
    pub fn allocate_dynamic_v4(&self) -> Option<IpNet> {
        self.network_for_family(true)
            .and_then(|net| self.find_available(net))
    }

    /// Allocates a dynamic address from the IPv6 side (whichever slot holds it).
    /// Kept for callers that still think in terms of address families.
    pub fn allocate_dynamic_v6(&self) -> Option<IpNet> {
        self.network_for_family(false)
            .and_then(|net| self.find_available(net))
    }

    fn network_for_family(&self, v4: bool) -> Option<IpNet> {
        if matches!(self.network_primary, IpNet::V4(_)) == v4 {
            Some(self.network_primary)
        } else {
            self.network_secondary
                .filter(|net| matches!(net, IpNet::V4(_)) == v4)
        }
    }

    fn find_available(&self, network: IpNet) -> Option<IpNet> {
        let range = match network {
            IpNet::V4(network) => {
                IpAddrRange::V4(Ipv4AddrRange::new(network.network(), network.broadcast()))
            }
            IpNet::V6(network) => {
                IpAddrRange::V6(Ipv6AddrRange::new(network.network(), network.broadcast()))
            }
        };

        // Reserve atomically: `DashSet::insert` returns true only for the
        // caller that actually added the address. Checking `contains` first
        // would let two concurrent authentications both see the same lowest
        // free address and both be handed it (try_reserve uses this same rule).
        for address in range {
            if self.used_addresses.insert(address) {
                return IpNet::with_netmask(address, network.netmask()).ok();
            }
        }
        None
    }

    /// Attempts to reserve a specific IP address.
    ///
    /// Returns `Some(IpNet)` if successful, or `None` if the address is already in use
    /// or not part of the configured networks.
    pub fn try_reserve(&self, address: IpAddr) -> Option<IpNet> {
        // Determine which network this address belongs to (family-agnostic).
        let network = if self.network_primary.contains(&address) {
            self.network_primary
        } else if self.network_secondary.is_some_and(|n| n.contains(&address)) {
            self.network_secondary.expect("checked with is_some_and")
        } else {
            return None;
        };

        // Try to insert into used_addresses
        // DashSet::insert returns true if the value was NOT present (i.e. we reserved it)
        if self.used_addresses.insert(address) {
            IpNet::with_netmask(address, network.netmask()).ok()
        } else {
            None
        }
    }

    /// Returns true if `address` is permanently reserved (network, broadcast, or server IP).
    fn is_reserved(&self, address: &IpAddr) -> bool {
        for net in [Some(self.network_primary), self.network_secondary]
            .into_iter()
            .flatten()
        {
            if *address == net.network() || *address == net.addr() {
                return true;
            }
            if matches!(net, IpNet::V4(_)) && *address == net.broadcast() {
                return true;
            }
        }
        false
    }

    /// Releases the specified address so it can be used in further requests.
    ///
    /// Reserved network, broadcast, and server addresses are never released.
    ///
    /// ### Arguments
    /// - `address` - the address to release
    pub fn release_address(&self, address: &IpAddr) {
        if self.is_reserved(address) {
            return;
        }
        self.used_addresses.remove(address);
    }

    /// Resets the address pool by releasing all addresses.
    pub fn reset(&self) {
        self.used_addresses.clear();

        // Reserve network/broadcast for the V4 side (whichever slot holds it),
        // and the network/server address for the V6 side.
        for net in [Some(self.network_primary), self.network_secondary]
            .into_iter()
            .flatten()
        {
            self.used_addresses.insert(net.network());
            if matches!(net, IpNet::V4(_)) {
                self.used_addresses.insert(net.broadcast());
            }
            self.used_addresses.insert(net.addr()); // server IP
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::server::address_pool::AddressPool;
    use ipnet::{IpNet, Ipv4Net};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    #[test]
    fn test_address_pool() {
        let pool = AddressPool::new(
            IpNet::V4(
                Ipv4Net::with_netmask(
                    Ipv4Addr::new(10, 0, 0, 1),
                    Ipv4Addr::new(255, 255, 255, 252),
                )
                .unwrap(),
            ),
            None,
        );

        let (v4, v6) = pool.next_available_address();
        assert_eq!(
            v4.unwrap(),
            IpNet::V4(
                Ipv4Net::with_netmask(
                    Ipv4Addr::new(10, 0, 0, 2),
                    Ipv4Addr::new(255, 255, 255, 252),
                )
                .unwrap()
            )
        );
        assert_eq!(v6, None);

        assert_eq!(pool.next_available_address(), (None, None));
        pool.release_address(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));

        let (v4, _) = pool.next_available_address();
        assert_eq!(
            v4.unwrap(),
            IpNet::V4(
                Ipv4Net::with_netmask(
                    Ipv4Addr::new(10, 0, 0, 2),
                    Ipv4Addr::new(255, 255, 255, 252),
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn v6_primary_allocates_unique_addresses_and_routes_reservations() {
        let primary: IpNet = "fd00::1/64".parse().unwrap();
        let pool = AddressPool::new(primary, None);
        assert_eq!(pool.primary_network(), primary);
        assert_eq!(pool.secondary_network(), None);

        let first = pool.allocate_dynamic_primary().unwrap();
        let second = pool.allocate_dynamic_primary().unwrap();
        assert!(first.addr().is_ipv6());
        assert_ne!(first, second);
        assert_eq!(first, "fd00::2/64".parse::<IpNet>().unwrap());
        assert_eq!(second, "fd00::3/64".parse::<IpNet>().unwrap());

        // try_reserve routes by family, not by slot position.
        let reserved = pool
            .try_reserve(IpAddr::V6("fd00::10".parse().unwrap()))
            .unwrap();
        assert!(reserved.addr().is_ipv6());
        assert!(pool.try_reserve(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
        // Already used addresses are rejected.
        assert!(pool.try_reserve(first.addr()).is_none());

        pool.release_address(&first.addr());
        assert_eq!(pool.allocate_dynamic_primary().unwrap(), first);
    }

    #[test]
    fn v6_primary_with_v4_secondary_allocates_both_families() {
        let pool = AddressPool::new(
            "fd00::1/64".parse().unwrap(),
            Some("10.11.12.1/24".parse().unwrap()),
        );

        let primary = pool.allocate_dynamic_primary().unwrap();
        let secondary = pool.allocate_dynamic_secondary().unwrap();
        assert!(primary.addr().is_ipv6());
        assert!(secondary.addr().is_ipv4());
        assert_eq!(primary, "fd00::2/64".parse::<IpNet>().unwrap());
        assert_eq!(secondary, "10.11.12.2/24".parse::<IpNet>().unwrap());

        // Family-based compatibility helpers pick the right slot.
        assert_eq!(
            pool.allocate_dynamic_v4().unwrap(),
            "10.11.12.3/24".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            pool.allocate_dynamic_v6().unwrap(),
            "fd00::3/64".parse::<IpNet>().unwrap()
        );

        assert!(pool
            .try_reserve(IpAddr::V4(Ipv4Addr::new(10, 11, 12, 20)))
            .is_some());
        assert!(pool
            .try_reserve(IpAddr::V6("fd00::20".parse().unwrap()))
            .is_some());
        assert!(pool
            .try_reserve(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)))
            .is_none());
    }

    /// The reservation must be atomic: many tasks allocating at once on a
    /// multi-thread runtime must never receive the same address twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_dynamic_allocations_are_unique() {
        const ALLOCATIONS: usize = 64;
        let pool = Arc::new(AddressPool::new(
            "10.0.0.1/24".parse().unwrap(),
            Some("fd00::1/64".parse().unwrap()),
        ));

        let mut tasks = Vec::with_capacity(ALLOCATIONS);
        for _ in 0..ALLOCATIONS {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                (
                    pool.allocate_dynamic_primary().unwrap().addr(),
                    pool.allocate_dynamic_secondary().unwrap().addr(),
                )
            }));
        }

        let mut primaries = HashSet::new();
        let mut secondaries = HashSet::new();
        for task in tasks {
            let (primary, secondary) = task.await.unwrap();
            assert!(primaries.insert(primary), "duplicate primary: {primary}");
            assert!(
                secondaries.insert(secondary),
                "duplicate secondary: {secondary}"
            );
        }
        assert_eq!(primaries.len(), ALLOCATIONS);
        assert_eq!(secondaries.len(), ALLOCATIONS);
    }
}
