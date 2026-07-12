#![allow(clippy::missing_docs_in_private_items)]

//! Resolve a Minecraft server address into an IP address and port.
//! Source:
//! https://docs.rs/azalea-protocol/latest/src/azalea_protocol/resolve.rs.html

use std::{
  net::{IpAddr, SocketAddr},
  sync::LazyLock,
};

use hickory_resolver::{
  TokioResolver,
  config::{GOOGLE, ResolverConfig},
  net::{NetError, runtime::TokioRuntimeProvider},
  proto::rr::{Name, RData::SRV},
};

use crate::address::ServerAddr;

static RESOLVER: LazyLock<TokioResolver> = LazyLock::new(|| {
  TokioResolver::builder_tokio()
    .unwrap_or_else(|_| {
      log::warn!(
        "System DNS resolver unavailable; falling back to Google DNS."
      );
      TokioResolver::builder_with_config(
        ResolverConfig::udp_and_tcp(&GOOGLE),
        TokioRuntimeProvider::default(),
      )
    })
    .build()
    .expect("")
});

/// Resolve a Minecraft server address into an IP address and port.
///
/// If it's already an IP address, it's returned as-is.
pub async fn resolve_address(
  mut address: &ServerAddr,
) -> Result<SocketAddr, NetError> {
  let redirect = resolve_srv_redirect(address).await;
  if let Ok(redirect_target) = &redirect {
    address = redirect_target;
  }

  resolve_ip_without_redirects(address).await
}

async fn resolve_ip_without_redirects(
  address: &ServerAddr,
) -> Result<SocketAddr, NetError> {
  if let Ok(ip) = address.host.parse::<IpAddr>() {
    // no need to do a lookup
    return Ok(SocketAddr::new(ip, address.port));
  }

  let name = Name::from_ascii(&address.host)?;
  let lookup_ip = RESOLVER.lookup_ip(name).await?;

  let ip = lookup_ip
    .iter()
    .next()
    .ok_or(NetError::from("No A/AAAA record found"))?;

  Ok(SocketAddr::new(ip, address.port))
}

async fn resolve_srv_redirect(
  address: &ServerAddr,
) -> Result<ServerAddr, NetError> {
  if address.port != 25565 {
    return Err(NetError::from("Port must be 25565 to do a SRV lookup"));
  }

  let query = format!("_minecraft._tcp.{}", address.host);
  let res = RESOLVER.srv_lookup(query).await?;

  let Some(SRV(srv)) = res.answers().first().map(|r| &r.data) else {
    return Err(NetError::from("No SRV record found"));
  };
  Ok(ServerAddr {
    host: srv.target.to_ascii(),
    port: srv.port,
  })
}
