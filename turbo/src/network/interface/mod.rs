#![allow(async_fn_in_trait)]

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub mod tun_rs;

use crate::network::packet::Packet;
use crate::Result;
use ipnet::IpNet;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::error;

pub trait InterfaceIO: Send + Sync + 'static {
    /// True when this backend routes through the host routing table, so the
    /// client must install anti-loop/exclusion routes itself. Mobile and Apple
    /// Network Extension backends return false: the OS VPN API applies the
    /// excluded routes declaratively and raw route-table access is not allowed.
    #[inline]
    fn manages_os_routes() -> bool
    where
        Self: Sized,
    {
        true
    }

    /// Creates a new interface with the specified parameters.
    #[allow(clippy::too_many_arguments)]
    fn create_interface(
        interface_address: IpNet,
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        tunnel_gateway_v6: Option<IpAddr>,
        interface_name: Option<&str>,
        routes: Option<&[IpNet]>,
        dns_servers: Option<&[IpAddr]>,
    ) -> Result<Self>
    where
        Self: Sized;

    /// Configures the runtime routes for the interface.
    fn configure_routes(
        &self,
        routes: &[IpNet],
        gateway_v4: Option<IpAddr>,
        gateway_v6: Option<IpAddr>,
    ) -> Result<()>;

    /// Configures the runtime DNS servers for the interface.
    fn configure_dns(&self, dns_servers: &[IpAddr]) -> Result<()>;

    /// Cleans up runtime configuration of routes.
    fn cleanup_routes(&self, routes: &[IpNet]) -> Result<()>;

    /// Cleans up runtime configuration of DNS servers.
    fn cleanup_dns(&self, dns_servers: &[IpAddr]) -> Result<()>;

    /// Brings the interface down, making it operational.
    fn down(&self) -> Result<()>;

    /// Returns the MTU (Maximum Transmission Unit) of the interface.
    fn mtu(&self) -> u16;

    /// Returns the name of the interface.
    fn name(&self) -> Option<String>;

    /// Reads a packet from the interface.
    fn read_packet(&self) -> impl Future<Output = Result<Packet>> + Send;

    /// Reads multiple packets from the interface.
    #[inline]
    fn read_packets(&self) -> impl Future<Output = Result<Vec<Packet>>> + Send {
        async move { Ok(vec![self.read_packet().await?]) }
    }

    /// Writes a packet to the interface.
    fn write_packet(&self, packet: Packet) -> impl Future<Output = Result<()>> + Send;

    /// Returns true if this interface overrides synchronous `write_packet_data`.
    #[inline]
    fn supports_zero_copy_write(&self) -> bool {
        false
    }

    /// Zero-copy synchronous write: passes raw packet bytes to the interface
    /// without allocating a Packet. Used by the FFI inbound path with
    /// `FramedReader::recv_and_write()` to avoid per-packet heap allocations.
    ///
    /// Only meaningful for FFI implementations where the write callback is
    /// synchronous. The default is a no-op; override in FFI implementations.
    #[inline]
    fn write_packet_data(&self, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Writes multiple packets to the interface.
    #[inline]
    fn write_packets(&self, packets: Vec<Packet>) -> impl Future<Output = Result<()>> + Send {
        async move {
            for packet in packets {
                self.write_packet(packet).await?;
            }
            Ok(())
        }
    }
}

/// Splits the two optional gateway slots by IP family instead of by position.
///
/// The primary gateway was historically assumed to be IPv4; with an
/// IPv6-primary tunnel the first slot can hold a V6 address and the second a
/// V4 secondary. Routing must therefore select gateways by family.
fn gateways_by_family(
    first: Option<IpAddr>,
    second: Option<IpAddr>,
) -> (Option<IpAddr>, Option<IpAddr>) {
    let ips = [first, second];
    let gateway_v4 = ips.iter().flatten().find(|ip| ip.is_ipv4()).copied();
    let gateway_v6 = ips.iter().flatten().find(|ip| ip.is_ipv6()).copied();
    (gateway_v4, gateway_v6)
}

pub struct Interface<I: InterfaceIO> {
    inner: Arc<I>,
    routes: Option<Vec<IpNet>>,
    dns_servers: Option<Vec<IpAddr>>,
    gateway_v4: Option<IpAddr>,
    gateway_v6: Option<IpAddr>,
}

impl<I: InterfaceIO> Interface<I> {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        interface_address: IpNet,
        interface_address_v6: Option<IpNet>,
        mtu: u16,
        tunnel_gateway: Option<IpAddr>,
        tunnel_gateway_v6: Option<IpAddr>,
        interface_name: Option<String>,
        routes: Option<Vec<IpNet>>,
        dns_servers: Option<Vec<IpAddr>>,
    ) -> Result<Self> {
        let interface = I::create_interface(
            interface_address,
            interface_address_v6,
            mtu,
            tunnel_gateway,
            tunnel_gateway_v6,
            interface_name.as_deref(),
            routes.as_deref(),
            dns_servers.as_deref(),
        )?;

        let (gateway_v4, gateway_v6) = gateways_by_family(tunnel_gateway, tunnel_gateway_v6);

        Ok(Interface {
            inner: Arc::new(interface),
            routes,
            dns_servers,
            gateway_v4,
            gateway_v6,
        })
    }

    pub fn configure(&self) -> Result<()> {
        let mut installed_routes = false;
        if let Some(routes) = self.routes.as_deref() {
            if !routes.is_empty() {
                self.inner
                    .configure_routes(routes, self.gateway_v4, self.gateway_v6)?;
                installed_routes = true;
            }
        }

        if let Some(dns_servers) = self.dns_servers.as_deref() {
            if !dns_servers.is_empty() {
                if let Err(e) = self.inner.configure_dns(dns_servers) {
                    if installed_routes {
                        if let Some(routes) = self.routes.as_deref() {
                            if let Err(cleanup_err) = self.inner.cleanup_routes(routes) {
                                error!(
                                    "Failed to roll back routes after DNS configuration error: {cleanup_err}"
                                );
                            }
                        }
                    }
                    return Err(e);
                }
            }
        }

        Ok(())
    }

    pub fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    pub fn name(&self) -> Option<String> {
        self.inner.name()
    }

    #[inline]
    pub async fn read_packet(&self) -> Result<Packet> {
        self.inner.read_packet().await
    }

    #[inline]
    pub async fn read_packets(&self) -> Result<Vec<Packet>> {
        self.inner.read_packets().await
    }

    #[inline]
    pub async fn write_packet(&self, packet: Packet) -> Result<()> {
        self.inner.write_packet(packet).await
    }

    /// Returns true if the underlying interface supports synchronous zero-copy writes.
    #[inline]
    pub fn supports_zero_copy_write(&self) -> bool {
        self.inner.supports_zero_copy_write()
    }

    /// Zero-copy write: passes raw bytes directly to the interface without
    /// allocating a Packet. On iOS FFI, this calls the C callback directly.
    #[inline]
    pub fn write_packet_data(&self, data: &[u8]) -> Result<()> {
        self.inner.write_packet_data(data)
    }

    #[inline]
    pub async fn write_packets(&self, packets: Vec<Packet>) -> Result<()> {
        self.inner.write_packets(packets).await
    }
}

impl<I: InterfaceIO> Drop for Interface<I> {
    fn drop(&mut self) {
        if let Some(routes) = self.routes.as_deref() {
            if !routes.is_empty() {
                if let Err(e) = self.inner.cleanup_routes(routes) {
                    error!("Failed to cleanup TUN interface: {e}");
                }
            }
        }

        if let Some(dns_servers) = self.dns_servers.as_deref() {
            if !dns_servers.is_empty() {
                if let Err(e) = self.inner.cleanup_dns(dns_servers) {
                    error!("Failed to cleanup DNS servers: {e}");
                }
            }
        }

        if let Err(e) = self.inner.down() {
            error!("Failed to bring down TUN interface: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::gateways_by_family;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    fn v6() -> IpAddr {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }

    #[test]
    fn gateways_are_assigned_by_family_not_position() {
        // Legacy V4-primary dual-stack: (V4, V6) stays as before.
        assert_eq!(
            gateways_by_family(Some(v4()), Some(v6())),
            (Some(v4()), Some(v6()))
        );

        // IPv6-primary with a V4 secondary: the slots are swapped, but routing
        // must still see the V4 gateway as V4 and the V6 gateway as V6.
        assert_eq!(
            gateways_by_family(Some(v6()), Some(v4())),
            (Some(v4()), Some(v6()))
        );

        // V6-only and V4-only.
        assert_eq!(gateways_by_family(Some(v6()), None), (None, Some(v6())));
        assert_eq!(gateways_by_family(Some(v4()), None), (Some(v4()), None));
        assert_eq!(gateways_by_family(None, None), (None, None));
    }
}
