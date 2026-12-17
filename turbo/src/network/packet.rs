use crate::error::NetworkError;
use crate::Result;
use bytes::{Bytes, BytesMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, DerefMut};

/// Structure encapsulating a network packet (its data) with additional metadata parsed from the packet.
#[derive(Debug, Clone)]
pub struct Packet {
    pub data: Bytes,
}

impl Packet {
    pub fn new(data: Bytes) -> Self {
        Self { data }
    }

    /// Returns the source IP address of the packet after validating basic
    /// IPv4/IPv6 header bounds.
    #[inline]
    pub fn source(&self) -> Result<IpAddr> {
        if self.is_empty() {
            return Err(NetworkError::PacketError {
                reason: "Packet is empty".to_string(),
            }
            .into());
        }

        let version = self.data[0] >> 4;

        match version {
            4 => {
                self.validate_ipv4_header()?;
                let src_slice: [u8; 4] = self.data[12..16]
                    .try_into()
                    .expect("slice has valid length");
                Ok(IpAddr::V4(Ipv4Addr::from(src_slice)))
            }
            6 => {
                self.validate_ipv6_header()?;
                let src_slice: [u8; 16] =
                    self.data[8..24].try_into().expect("slice has valid length");
                Ok(IpAddr::V6(Ipv6Addr::from(src_slice)))
            }
            _ => Err(NetworkError::PacketError {
                reason: format!("Unsupported IP version: {version}"),
            }
            .into()),
        }
    }

    /// Returns the destination IP address of the packet.
    #[inline]
    pub fn destination(&self) -> Result<IpAddr> {
        if self.is_empty() {
            return Err(NetworkError::PacketError {
                reason: "Packet is empty".to_string(),
            }
            .into());
        }

        let version = self.data[0] >> 4;

        match version {
            4 => {
                let dest_addr = self.parse_ipv4_destination()?;
                Ok(IpAddr::V4(dest_addr))
            }
            6 => {
                let dest_addr = self.parse_ipv6_destination()?;
                Ok(IpAddr::V6(dest_addr))
            }
            _ => Err(NetworkError::PacketError {
                reason: format!("Unsupported IP version: {version}"),
            }
            .into()),
        }
    }

    #[inline]
    fn validate_ipv4_header(&self) -> Result<()> {
        if self.data.len() < 20 {
            return Err(NetworkError::PacketError {
                reason: "Packet is too short for IPv4 header".to_string(),
            }
            .into());
        }
        let ihl_bytes = ((self.data[0] & 0x0f) as usize) * 4;
        if ihl_bytes < 20 || ihl_bytes > self.data.len() {
            return Err(NetworkError::PacketError {
                reason: format!("Invalid IPv4 IHL: {ihl_bytes} bytes"),
            }
            .into());
        }
        let total_len = u16::from_be_bytes([self.data[2], self.data[3]]) as usize;
        if total_len < ihl_bytes || total_len > self.data.len() {
            return Err(NetworkError::PacketError {
                reason: format!(
                    "Invalid IPv4 total length: {total_len} (ihl={ihl_bytes}, len={})",
                    self.data.len()
                ),
            }
            .into());
        }
        Ok(())
    }

    #[inline]
    fn validate_ipv6_header(&self) -> Result<()> {
        if self.data.len() < 40 {
            return Err(NetworkError::PacketError {
                reason: "Packet is too short for IPv6 header".to_string(),
            }
            .into());
        }
        let payload_len = u16::from_be_bytes([self.data[4], self.data[5]]) as usize;
        if 40usize.saturating_add(payload_len) > self.data.len() {
            return Err(NetworkError::PacketError {
                reason: format!(
                    "Invalid IPv6 payload length: {payload_len} (len={})",
                    self.data.len()
                ),
            }
            .into());
        }
        Ok(())
    }

    #[inline]
    fn parse_ipv4_destination(&self) -> Result<Ipv4Addr> {
        self.validate_ipv4_header()?;

        let destination_slice: [u8; 4] = self.data[16..20]
            .try_into()
            .expect("slice has valid length");

        let dest_addr = Ipv4Addr::from(destination_slice);

        Ok(dest_addr)
    }

    #[inline]
    fn parse_ipv6_destination(&self) -> Result<Ipv6Addr> {
        self.validate_ipv6_header()?;

        let destination_slice: [u8; 16] = self.data[24..40]
            .try_into()
            .expect("slice had valid length");

        let dest_addr = Ipv6Addr::from(destination_slice);

        Ok(dest_addr)
    }
}

impl Deref for Packet {
    type Target = Bytes;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for Packet {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl From<BytesMut> for Packet {
    fn from(data: BytesMut) -> Self {
        Self::new(data.freeze())
    }
}

impl From<Bytes> for Packet {
    fn from(data: Bytes) -> Self {
        Self::new(data)
    }
}

impl From<Packet> for Bytes {
    fn from(packet: Packet) -> Self {
        packet.data
    }
}
