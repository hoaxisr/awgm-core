use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use h2::RecvStream as H2RecvStream;
use h2::SendStream as H2SendStream;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use p256::ecdsa::SigningKey as P256SigningKey;
use quinn::{
    Connection, Endpoint, RecvStream as QuicRecvStream, SendStream as QuicSendStream,
    TransportConfig,
};
use tokio::sync::{Mutex, Notify, mpsc};
use zeroize::Zeroizing;

use awgm_crypto::quic_crypto::new_pure_endpoint_config_with_cid_len;
use awgm_crypto::tls::{parse_ec_p256_private_key, parse_ec_p256_spki_pem, parse_pem_certificates};
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::{
    EndpointConfig, TlsConfig, parse_ip_or_cidr, split_host_port_default,
    validate_http_extra_headers,
};
use awgm_proto::{
    BoxFuture, EndpointSwapResult, EndpointSwapSpec, L3Channel, Outbound, PacketStream,
    ProxyStream, TargetAddr,
};

use crate::direct::{
    DialOptions, bind_udp_with_opts, parse_duration_opt, resolve_target_with_opts,
};
use crate::ip_stack::{
    L3Dispatcher, L3Hub, VirtualIpConfig, VirtualIpStack, decrement_ip_ttl_in_place,
};
use crate::transport::{
    ResolvedQuicCrypto, StreamSecurity, build_outbound_quic_crypto, connect_quic_with_ech_retry,
    resolve_dynamic_quic_crypto,
};

const DEFAULT_CF_MASQUE_URI: &str = "https://cloudflareaccess.com";
const DEFAULT_CF_MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
const DEFAULT_CF_MASQUE_PROTO: &str = "cf-connect-ip";
const MAX_INBOUND_IP_PACKET_BYTES: usize = 9_216;
#[cfg(target_pointer_width = "64")]
const MASQUE_TUNNEL_CHAN_CAP: usize = 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_TUNNEL_CHAN_CAP: usize = 512;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_STREAM_RECV_WINDOW: u32 = 256 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_STREAM_RECV_WINDOW: u32 = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_CONN_RECV_WINDOW: u32 = 512 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_CONN_RECV_WINDOW: u32 = 256 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_SEND_WINDOW: u64 = 2 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_SEND_WINDOW: u64 = 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_DGRAM_BUF_BYTES: usize = 2 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_DGRAM_BUF_BYTES: usize = 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_UDP_SOCKBUF_BYTES: usize = 2 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_UDP_SOCKBUF_BYTES: usize = 1024 * 1024;
const MASQUE_H3_TX_BATCH: usize = 32;
const MASQUE_H3_SEND_SLAB_BYTES: usize = 64 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H2_STREAM_WINDOW: u32 = 512 * 1024;
#[cfg(target_pointer_width = "64")]
const MASQUE_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H2_CONN_WINDOW: u32 = 1024 * 1024;
const DEFAULT_MASQUE_IPV4: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);
const DEFAULT_MASQUE_MTU: usize = 1280;
pub(crate) const CF_QUIC_CID_LEN: usize = 20;

pub(crate) const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
pub(crate) const H3_FRAME_HEADERS: u64 = 0x01;
pub(crate) const H3_FRAME_SETTINGS: u64 = 0x04;
pub(crate) const H3_SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(crate) const H3_SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const H3_SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;
const H3_SETTING_H3_DATAGRAM_DRAFT00: u64 = 0x276;

const CAPSULE_DATAGRAM: u64 = 0x00;
const MAX_CAPSULE_PAYLOAD: usize = 65_535;
const MAX_H3_CONNECT_ATTEMPTS: usize = 3;
const MAX_MASQUE_CONNECTIONS: u8 = 8;
const FRAG_TABLE_MAX_ENTRIES: usize = 1024;
const FRAG_TABLE_TTL: Duration = Duration::from_secs(60);
const MULTI_MEMBER_CHANNEL_CAP: usize = 256;
const MASQUE_H3_TOTAL_DG_BUF_BYTES: usize = MASQUE_H3_DGRAM_BUF_BYTES;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_MIN_DG_BUF_BYTES: usize = 256 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_MIN_DG_BUF_BYTES: usize = 64 * 1024;
const MASQUE_H3_TOTAL_CONN_RECV_WIN: u32 = MASQUE_H2_CONN_WINDOW;
const MASQUE_H3_TOTAL_STREAM_RECV_WIN: u32 = MASQUE_H2_STREAM_WINDOW;
#[cfg(target_pointer_width = "64")]
const MASQUE_H3_MIN_RECV_WIN: u32 = 256 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MASQUE_H3_MIN_RECV_WIN: u32 = 64 * 1024;

pub(crate) struct MasqueTargetState {
    pub(crate) server: TargetAddr,
    pub(crate) sni: String,
    pub(crate) use_h2: bool,
    pub(crate) h2_security: StreamSecurity,
    pub(crate) h3_quic_crypto: ResolvedQuicCrypto,
    pub(crate) h3_dynamic_ech: Option<(UtlsClientConfig, String)>,
}

pub(crate) struct MasqueInnerConfig {
    pub(crate) tag: String,
    pub(crate) target: StdRwLock<Arc<MasqueTargetState>>,
    pub(crate) swap_mu: StdMutex<()>,
    pub(crate) tls_cfg: Option<TlsConfig>,
    pub(crate) client_key: Option<P256SigningKey>,
    pub(crate) pinned_spki: Option<[u8; 65]>,
    pub(crate) uri_host: String,
    pub(crate) uri_port: u16,
    pub(crate) uri_path: String,
    pub(crate) protocol: String,
    pub(crate) auth_header: Option<Zeroizing<String>>,
    pub(crate) extra_headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) keepalive: Duration,
    pub(crate) mtu: usize,
    pub(crate) initial_packet_size: u16,
    pub(crate) masque_connections: u8,
    pub(crate) dial_opts: DialOptions,
    pub(crate) net_epoch: AtomicU32,
    pub(crate) net_change: Notify,
}

impl MasqueInnerConfig {
    pub(crate) fn current_target(&self) -> Arc<MasqueTargetState> {
        Arc::clone(&self.target.read().unwrap_or_else(|e| e.into_inner()))
    }
}

struct MasqueRuntime {
    stack: Arc<VirtualIpStack>,
    l3_hub: Arc<L3Hub>,
    _loop_guard: MasqueLoopGuard,
}

struct MasqueLoopGuard(tokio::task::JoinHandle<()>);

impl Drop for MasqueLoopGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Pure-Rust MASQUE (`CONNECT-IP`, RFC 9484 + Cloudflare WARP `usque`, and L4 HTTP/3 TCP `CONNECT`)
/// outbound supporting HTTP/3 over QUIC datagrams, HTTP/2 over TCP+TLS capsules, and L4 H3 TCP CONNECT pools.
pub struct MasqueOutbound {
    cfg: Arc<MasqueInnerConfig>,
    ip_cfg: VirtualIpConfig,
    runtime: Mutex<Option<Arc<MasqueRuntime>>>,
    l4_pool: Option<Arc<crate::masque_l4::MasqueL4Pool>>,
}

impl MasqueOutbound {
    #[cfg(test)]
    pub(crate) fn inner_cfg(&self) -> &MasqueInnerConfig {
        &self.cfg
    }

    #[cfg(test)]
    pub(crate) fn inner_cfg_arc(&self) -> &Arc<MasqueInnerConfig> {
        &self.cfg
    }

    pub fn from_endpoint(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<Self> {
        if let Some(mode) = ep
            .masque_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let valid = mode.eq_ignore_ascii_case("l3")
                || mode.eq_ignore_ascii_case("connect-ip")
                || mode.eq_ignore_ascii_case("l4")
                || mode.eq_ignore_ascii_case("tcp-connect")
                || mode.eq_ignore_ascii_case("connect");
            if !valid {
                bail!(
                    "masque '{}' unsupported masque_mode '{}' (expected l3/connect-ip or l4/tcp-connect)",
                    ep.tag,
                    mode
                );
            }
        }
        let l4_mode = ep.masque_is_l4();
        let use_h2 = ep.masque_uses_h2();
        if l4_mode && use_h2 {
            bail!(
                "masque '{}' masque_mode='l4' requires HTTP/3 (QUIC) and cannot be combined with HTTP/2",
                ep.tag
            );
        }
        if !use_h2 && dial_opts.detour.is_some() {
            bail!("masque '{}' (HTTP/3) does not support detour", ep.tag);
        }

        let (host, port) = resolve_masque_server(ep, use_h2)?;
        let connect_uri = ep
            .connect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CF_MASQUE_URI)
            .to_string();
        let (uri_host, uri_port, uri_path) = parse_https_uri(&connect_uri)?;

        let is_cf_default = uri_host.eq_ignore_ascii_case("cloudflareaccess.com");
        let protocol = ep
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_cf_default {
                    DEFAULT_CF_MASQUE_PROTO.to_string()
                } else {
                    "connect-ip".to_string()
                }
            });
        validate_masque_protocol(&ep.tag, &protocol)?;

        let tls_sni = ep
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let raw_sni = ep
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tls_sni)
            .unwrap_or_else(|| {
                let host_bare = host.trim_start_matches('[').trim_end_matches(']');
                if l4_mode && host_bare.parse::<IpAddr>().is_err() {
                    host.clone()
                } else if protocol == DEFAULT_CF_MASQUE_PROTO {
                    DEFAULT_CF_MASQUE_SNI.to_string()
                } else {
                    host.clone()
                }
            });
        // Strip IPv6 brackets and validate once so both QUIC H3 and TLS H2 receive a valid SNI.
        let sni = normalize_and_validate_sni(&ep.tag, &raw_sni, "SNI")?;

        let client_key: Option<P256SigningKey> = match ep
            .private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                parse_ec_p256_private_key(raw)
                    .with_context(|| format!("masque '{}' invalid private_key", ep.tag))?,
            ),
            None => None,
        };
        let pinned_spki: Option<[u8; 65]> = match ep
            .endpoint_pub_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                parse_ec_p256_spki_pem(raw)
                    .with_context(|| format!("masque '{}' invalid endpoint_pub_key", ep.tag))?,
            ),
            None => None,
        };

        // Inline file-backed CA / ECH paths once at startup so runtime `swap_endpoint()` never
        // performs blocking filesystem I/O while holding `swap_mu` on a Tokio worker thread.
        let mut tls_cfg = ep.tls.clone();
        if let Some(ref mut tls) = tls_cfg {
            if let Some(path) = tls
                .certificate_path
                .take()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let content = std::fs::read_to_string(&path)
                    .with_context(|| format!("failed to read tls.certificate_path '{path}'"))?;
                if content.trim().is_empty() {
                    bail!("tls.certificate_path '{path}' is empty");
                }
                if !tls.insecure && pinned_spki.is_none() {
                    let inline_parts: Vec<&str> = tls
                        .certificate
                        .0
                        .iter()
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !inline_parts.is_empty() {
                        let inline_certs = parse_pem_certificates(&inline_parts.join("\n"))?;
                        let mut store = rustls::RootCertStore::empty();
                        let (ok, _) = store.add_parsable_certificates(inline_certs);
                        if ok == 0 {
                            bail!(
                                "masque '{}': inline tls.certificate contains no usable X.509 CA certificates",
                                ep.tag
                            );
                        }
                    }
                    let file_certs = parse_pem_certificates(&content)?;
                    let mut store = rustls::RootCertStore::empty();
                    let (ok, _) = store.add_parsable_certificates(file_certs);
                    if ok == 0 {
                        bail!(
                            "masque '{}': tls.certificate_path '{path}' contains no usable X.509 CA certificates",
                            ep.tag
                        );
                    }
                }
                tls.certificate.0.push(content);
            }
            if let Some(ref mut ech) = tls.ech {
                let path = ech
                    .config_path
                    .take()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let has_inline = ech.config.0.iter().any(|s| !s.trim().is_empty());
                if ech.enabled
                    && !has_inline
                    && let Some(p) = path
                {
                    let content = std::fs::read_to_string(&p)
                        .with_context(|| format!("failed to read tls.ech.config_path '{p}'"))?;
                    if content.trim().is_empty() {
                        bail!("tls.ech.config_path '{p}' is empty");
                    }
                    ech.config.0.push(content);
                }
            }
        }

        let h2_security = StreamSecurity::from_mandatory_tls(
            tls_cfg.as_ref(),
            &sni,
            vec!["h2".to_string()],
            client_key.as_ref(),
            pinned_spki,
        )?;
        let (h3_quic_crypto, h3_dynamic_ech) = build_outbound_quic_crypto(
            tls_cfg.as_ref(),
            &sni,
            &["h3".to_string()],
            client_key.as_ref(),
            pinned_spki,
        )?;

        let auth_header = match (
            ep.username.as_deref().unwrap_or(""),
            ep.password.as_deref().unwrap_or(""),
        ) {
            ("", "") => None,
            (u, p) => {
                let creds = Zeroizing::new(format!("{u}:{p}"));
                let encoded = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD.encode(creds.as_bytes()),
                );
                Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
            }
        };
        validate_http_extra_headers(&ep.extra_headers)
            .map_err(|e| anyhow::anyhow!("masque '{}': {e}", ep.tag))?;
        let mut extra_headers = Vec::new();
        for (k, v) in &ep.extra_headers {
            let k_ows = k.trim_matches([' ', '\t']);
            let v_ows = v.trim_matches([' ', '\t']);
            let name = HeaderName::from_bytes(k_ows.as_bytes())
                .with_context(|| format!("masque '{}' invalid extra header '{k}'", ep.tag))?;
            if matches!(
                name.as_str(),
                "capsule-protocol" | "cf-connect-proto" | "pq-enabled"
            ) {
                bail!(
                    "masque '{}' extra_headers cannot override protocol-managed header '{}'",
                    ep.tag,
                    name.as_str()
                );
            }
            let managed_auth = if l4_mode {
                http::header::PROXY_AUTHORIZATION
            } else {
                http::header::AUTHORIZATION
            };
            if auth_header.is_some() && name == managed_auth {
                bail!(
                    "masque '{}' extra_headers cannot duplicate '{}' when username/password is configured",
                    ep.tag,
                    managed_auth.as_str()
                );
            }
            if extra_headers.iter().any(|(existing, _)| existing == name) {
                bail!(
                    "masque '{}' extra_headers contains duplicate header '{}'",
                    ep.tag,
                    name.as_str()
                );
            }
            let val = HeaderValue::from_str(v_ows).with_context(|| {
                format!("masque '{}' invalid extra header value for '{k}'", ep.tag)
            })?;
            extra_headers.push((name, val));
        }

        let mut local_v4 = None;
        let mut local_v6 = None;
        for a in &ep.address.0 {
            let (ip, pfx) = parse_ip_or_cidr(a)?;
            match ip {
                IpAddr::V4(v4) if local_v4.is_none() => local_v4 = Some((v4, pfx)),
                IpAddr::V6(v6) if local_v6.is_none() => local_v6 = Some((v6, pfx)),
                _ => {}
            }
        }
        if local_v4.is_none()
            && let Some(v4_str) = ep.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let (IpAddr::V4(v4), pfx) = parse_ip_or_cidr(v4_str)?
        {
            local_v4 = Some((v4, pfx));
        }
        if local_v6.is_none()
            && let Some(v6_str) = ep.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let (IpAddr::V6(v6), pfx) = parse_ip_or_cidr(v6_str)?
        {
            local_v6 = Some((v6, pfx));
        }
        if local_v4.is_none() && local_v6.is_none() {
            local_v4 = Some((DEFAULT_MASQUE_IPV4, 32));
        }

        let initial_packet_size = ep.initial_packet_size.unwrap_or(0);
        // Always clamp tunnel MTU to QUIC's effective max datagram payload whenever H3 is possible
        // (including H2 -> H3 live `swap_endpoint` when no detour is configured) so `VirtualIpStack`
        // never emits full-MSS TCP segments exceeding QUIC `max_datagram_size` (smoltcp lacks TCP PMTUD).
        let h3_possible = !use_h2 || dial_opts.detour.is_none();
        let h3_quic_udp_cap = if initial_packet_size > 0 {
            initial_packet_size.clamp(1200, 1500) as usize
        } else {
            1452
        };
        let h3_max_fit = h3_quic_udp_cap.saturating_sub(80).clamp(576, 1440);
        let default_mtu = if h3_possible && initial_packet_size > 0 {
            h3_max_fit as u32
        } else {
            DEFAULT_MASQUE_MTU as u32
        };
        let mut mtu = ep.mtu.unwrap_or(default_mtu).clamp(576, 9000) as usize;
        if h3_possible && mtu > h3_max_fit {
            mtu = h3_max_fit;
        }
        let raw_keepalive = parse_duration_opt(ep.keepalive.as_deref(), Duration::from_secs(30));
        let keepalive = if raw_keepalive.is_zero() {
            Duration::ZERO
        } else {
            raw_keepalive.clamp(Duration::from_secs(1), Duration::from_secs(3600))
        };

        let masque_connections = match ep.masque_connections {
            Some(c) if (1..=MAX_MASQUE_CONNECTIONS).contains(&c) => c,
            Some(c) => bail!(
                "masque '{}' masque_connections={c} out of range (expected 1..={MAX_MASQUE_CONNECTIONS})",
                ep.tag
            ),
            None => 1,
        };

        let initial_target = Arc::new(MasqueTargetState {
            server: TargetAddr::from_host_port(&host, port),
            sni,
            use_h2,
            h2_security,
            h3_quic_crypto,
            h3_dynamic_ech,
        });

        let cfg = Arc::new(MasqueInnerConfig {
            tag: ep.tag.clone(),
            target: StdRwLock::new(initial_target),
            swap_mu: StdMutex::new(()),
            tls_cfg,
            client_key,
            pinned_spki,
            uri_host,
            uri_port,
            uri_path,
            protocol,
            auth_header,
            extra_headers,
            keepalive,
            mtu,
            initial_packet_size,
            masque_connections,
            dial_opts,
            net_epoch: AtomicU32::new(0),
            net_change: Notify::new(),
        });
        let l4_pool = if l4_mode {
            Some(Arc::new(crate::masque_l4::MasqueL4Pool::new(Arc::clone(
                &cfg,
            ))))
        } else {
            None
        };

        Ok(Self {
            cfg,
            ip_cfg: VirtualIpConfig {
                local_v4,
                local_v6,
                mtu,
            },
            runtime: Mutex::new(None),
            l4_pool,
        })
    }

    async fn get_or_start_runtime(&self) -> Result<Arc<MasqueRuntime>> {
        let mut guard = self.runtime.lock().await;
        if let Some(rt) = guard.as_ref() {
            return Ok(Arc::clone(rt));
        }

        let (tx_to_tunnel, rx_from_stack) = mpsc::channel::<Vec<u8>>(MASQUE_TUNNEL_CHAN_CAP);
        let (tx_to_stack, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(MASQUE_TUNNEL_CHAN_CAP);
        let l3_hub = L3Hub::new(self.ip_cfg.clone(), tx_to_tunnel.clone());
        let stack = VirtualIpStack::spawn(self.ip_cfg.clone(), tx_to_tunnel, rx_from_tunnel)?;
        let inbound_disp = L3Dispatcher::new(tx_to_stack, Arc::clone(&l3_hub))
            .with_udp_bypass(stack.udp_bypass_table());

        let cfg = Arc::clone(&self.cfg);
        let handle = if cfg.masque_connections <= 1 {
            tokio::spawn(async move {
                run_masque_supervisor(cfg, rx_from_stack, inbound_disp, None, false).await;
            })
        } else {
            tokio::spawn(async move {
                run_masque_multi_supervisor(cfg, rx_from_stack, inbound_disp).await;
            })
        };

        let rt = Arc::new(MasqueRuntime {
            stack,
            l3_hub,
            _loop_guard: MasqueLoopGuard(handle),
        });
        *guard = Some(Arc::clone(&rt));
        Ok(rt)
    }
}

impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &'static str {
        if self.l4_pool.is_some() {
            "MASQUE-L4"
        } else if self.cfg.current_target().use_h2 {
            "MASQUE-H2"
        } else {
            "MASQUE-H3"
        }
    }

    fn supports_udp(&self) -> bool {
        self.l4_pool.is_none()
    }

    fn supports_l3(&self) -> bool {
        self.l4_pool.is_none()
    }

    fn l3_families(&self) -> (bool, bool) {
        if self.l4_pool.is_some() {
            return (false, false);
        }
        (
            self.ip_cfg.local_v4.is_some(),
            self.ip_cfg.local_v6.is_some(),
        )
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            if self.l4_pool.is_some() {
                bail!(
                    "masque '{}' (L4 mode) does not support L3 tunnel attachment",
                    self.cfg.tag
                );
            }
            let rt = self.get_or_start_runtime().await?;
            rt.l3_hub.attach()
        })
    }

    fn detour_tag(&self) -> Option<&str> {
        self.cfg.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if let Some(pool) = &self.l4_pool {
                return pool.dial_tcp(target).await;
            }
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_tcp(target, &self.cfg.dial_opts).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if self.l4_pool.is_some() {
                bail!(
                    "masque '{}' (L4 mode) does not support UDP (HTTP/3 TCP CONNECT only)",
                    self.cfg.tag
                );
            }
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_udp(self.cfg.dial_opts.clone()).await
        })
    }

    fn on_network_change(&self) {
        self.cfg.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.cfg.net_change.notify_waiters();
        if let Some(pool) = &self.l4_pool {
            pool.on_network_change();
        }
    }

    fn supports_endpoint_swap(&self) -> bool {
        true
    }

    fn swap_endpoint(&self, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ep_raw = spec.endpoint.trim();
        if ep_raw.is_empty() {
            bail!("masque '{}': swap endpoint is required", self.cfg.tag);
        }
        let (host, port) = split_host_port_default(ep_raw, 0)?;
        validate_masque_host(&self.cfg.tag, &host, "swap endpoint host")?;
        if port == 0 {
            bail!(
                "masque '{}': swap endpoint '{ep_raw}' requires port 1..65535",
                self.cfg.tag
            );
        }

        // Serialize concurrent swaps so partial overrides (sni/transport) never race or clobber each other.
        let _swap_guard = self.cfg.swap_mu.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.cfg.current_target();
        let new_use_h2 = match spec
            .transport
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tr) if tr.eq_ignore_ascii_case("h2") || tr.eq_ignore_ascii_case("http2") => {
                if self.l4_pool.is_some() {
                    bail!(
                        "masque '{}' (L4 mode) requires HTTP/3 transport and cannot swap to HTTP/2",
                        self.cfg.tag
                    );
                }
                true
            }
            Some(tr)
                if tr.eq_ignore_ascii_case("h3")
                    || tr.eq_ignore_ascii_case("http3")
                    || (self.l4_pool.is_some()
                        && (tr.eq_ignore_ascii_case("h3-l4") || tr.eq_ignore_ascii_case("l4"))) =>
            {
                false
            }
            Some(other) => {
                let expected = if self.l4_pool.is_some() {
                    "h3/http3 or h3-l4/l4"
                } else {
                    "h3/http3 or h2/http2"
                };
                bail!(
                    "masque '{}': invalid swap transport '{other}' (expected {expected})",
                    self.cfg.tag
                );
            }
            None => prev.use_h2,
        };
        if !new_use_h2 && self.cfg.dial_opts.detour.is_some() {
            bail!("masque '{}' (HTTP/3) does not support detour", self.cfg.tag);
        }

        let new_sni = match spec.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => normalize_and_validate_sni(&self.cfg.tag, s, "swap SNI")?,
            None => prev.sni.clone(),
        };

        let (h2_security, h3_quic_crypto, h3_dynamic_ech) = if new_sni == prev.sni {
            (
                prev.h2_security.clone(),
                prev.h3_quic_crypto.clone(),
                prev.h3_dynamic_ech.clone(),
            )
        } else {
            let h2_sec = StreamSecurity::from_mandatory_tls(
                self.cfg.tls_cfg.as_ref(),
                &new_sni,
                vec!["h2".to_string()],
                self.cfg.client_key.as_ref(),
                self.cfg.pinned_spki,
            )?;
            let (h3_qc, h3_ech) = build_outbound_quic_crypto(
                self.cfg.tls_cfg.as_ref(),
                &new_sni,
                &["h3".to_string()],
                self.cfg.client_key.as_ref(),
                self.cfg.pinned_spki,
            )?;
            (h2_sec, h3_qc, h3_ech)
        };

        let new_server = TargetAddr::from_host_port(&host, port);
        let next = Arc::new(MasqueTargetState {
            server: new_server.clone(),
            sni: new_sni.clone(),
            use_h2: new_use_h2,
            h2_security,
            h3_quic_crypto,
            h3_dynamic_ech,
        });
        {
            let mut guard = self.cfg.target.write().unwrap_or_else(|e| e.into_inner());
            *guard = next;
        }
        self.cfg.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.cfg.net_change.notify_waiters();
        if let Some(pool) = &self.l4_pool {
            pool.on_network_change();
        }

        let (tr_str, kind_str) = if self.l4_pool.is_some() {
            ("h3-l4", "MASQUE-L4")
        } else if new_use_h2 {
            ("h2", "MASQUE-H2")
        } else {
            ("h3", "MASQUE-H3")
        };
        log::info!(
            "masque '{}' ({tr_str}): live endpoint swapped to {new_server} (sni={new_sni})",
            self.cfg.tag
        );
        Ok(EndpointSwapResult {
            tag: self.cfg.tag.clone(),
            kind: kind_str.to_string(),
            endpoint: new_server.to_string(),
            sni: Some(new_sni),
            transport: Some(tr_str.to_string()),
        })
    }
}

fn validate_masque_host(tag: &str, host: &str, label: &str) -> Result<()> {
    if host.is_empty()
        || host.len() > 255
        || host
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'/' || b == b'\\' || b == b'[' || b == b']')
    {
        bail!("masque '{tag}': invalid {label}");
    }
    Ok(())
}

fn resolve_masque_server(ep: &EndpointConfig, use_h2: bool) -> Result<(String, u16)> {
    let default_port = ep.server_port.unwrap_or(443);
    let (host, port) = if let Some(s) = ep
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        split_host_port_default(s, default_port)?
    } else if let Some(raw) = ep
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        split_host_port_default(raw, default_port)?
    } else {
        let candidates: &[Option<&str>] = if use_h2 {
            &[
                ep.endpoint_h2_v4.as_deref(),
                ep.endpoint_h2_v6.as_deref(),
                ep.endpoint_v4.as_deref(),
                ep.endpoint_v6.as_deref(),
            ]
        } else {
            &[ep.endpoint_v4.as_deref(), ep.endpoint_v6.as_deref()]
        };
        let mut found = None;
        for cand in candidates.iter().flatten() {
            let t = cand.trim();
            if !t.is_empty() {
                found = Some(split_host_port_default(t, default_port)?);
                break;
            }
        }
        found.ok_or_else(|| anyhow::anyhow!("masque '{}' missing server / endpoint", ep.tag))?
    };
    validate_masque_host(&ep.tag, &host, "server host")?;
    Ok((host, port))
}

fn validate_masque_protocol(tag: &str, protocol: &str) -> Result<()> {
    let is_http_tchar = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if protocol.is_empty() || protocol.len() > 128 || !protocol.bytes().all(is_http_tchar) {
        bail!("masque '{tag}': invalid protocol token '{protocol}'");
    }
    Ok(())
}

fn normalize_and_validate_sni(tag: &str, raw: &str, label: &str) -> Result<String> {
    let clean = if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("masque '{tag}': invalid {label} '{raw}'");
        }
        inner
    } else {
        if raw.contains(['[', ']']) {
            bail!("masque '{tag}': invalid {label} '{raw}'");
        }
        raw
    };
    if clean.is_empty()
        || clean.len() > 255
        || clean
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'/' || b == b'\\')
        || rustls::pki_types::ServerName::try_from(clean.to_string()).is_err()
    {
        bail!("masque '{tag}': invalid {label} '{raw}'");
    }
    Ok(clean.to_string())
}

fn format_authority_host(host: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    }
}

fn parse_https_uri(raw: &str) -> Result<(String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("MASQUE connect_uri contains control or whitespace characters");
    }
    if !trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        bail!("MASQUE connect_uri must start with https:// (got '{raw}')");
    }
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let rest = &no_frag[8..];
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        bail!("MASQUE connect_uri must not contain userinfo '@'");
    }
    let (host, port) = split_host_port_default(authority, 443)?;
    if host.contains(['[', ']']) {
        bail!("MASQUE connect_uri contains malformed brackets in host '{host}'");
    }
    let _ = build_normalized_masque_h2_uri(&host, port, &path)?;
    Ok((host, port, path))
}

// ---- MASQUE Connection Supervisor (Lazy Connect + Transparent Reconnect) ----

enum MasqueSessionOutcome {
    Shutdown,
    NetworkChanged,
}

pub(crate) async fn wait_for_network_change(cfg: &MasqueInnerConfig, seen_epoch: u32) -> u32 {
    loop {
        let notified = cfg.net_change.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let cur = cfg.net_epoch.load(Ordering::Acquire);
        if cur != seen_epoch {
            return cur;
        }
        notified.await;
    }
}

struct HealthGuard<'a> {
    flag: Option<&'a AtomicBool>,
}

impl<'a> HealthGuard<'a> {
    fn new(flag: Option<&'a AtomicBool>) -> Self {
        Self { flag }
    }

    fn mark_healthy(&self) {
        if let Some(f) = self.flag {
            f.store(true, Ordering::Release);
        }
    }
}

impl Drop for HealthGuard<'_> {
    fn drop(&mut self) {
        if let Some(f) = self.flag {
            f.store(false, Ordering::Release);
        }
    }
}

struct AbortVecGuard(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortVecGuard {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            h.abort();
        }
    }
}

/// Scales QUIC datagram buffer and connection/stream receive windows across `N + 1` slots
/// when parallel multiplexing (`masque_connections > 1`) is enabled, keeping router memory bounded
/// while reserving headroom for a draining/reconnecting session.
pub(crate) fn h3_connection_send_window(connections: u8) -> u64 {
    let n = u64::from(connections.clamp(1, MAX_MASQUE_CONNECTIONS));
    if n <= 1 {
        return MASQUE_H3_SEND_WINDOW;
    }
    (MASQUE_H3_SEND_WINDOW / (n + 1)).max(u64::from(MASQUE_H3_MIN_RECV_WIN))
}

pub(crate) fn h3_connection_memory_budget(connections: u8) -> (usize, u32, u32) {
    let n = connections.clamp(1, MAX_MASQUE_CONNECTIONS);
    if n <= 1 {
        return (
            MASQUE_H3_TOTAL_DG_BUF_BYTES,
            MASQUE_H3_TOTAL_CONN_RECV_WIN,
            MASQUE_H3_TOTAL_STREAM_RECV_WIN,
        );
    }
    let divisor = usize::from(n) + 1;
    let dg_buf = (MASQUE_H3_TOTAL_DG_BUF_BYTES / divisor).max(MASQUE_H3_MIN_DG_BUF_BYTES);
    let conn_win =
        (MASQUE_H3_TOTAL_CONN_RECV_WIN / (divisor as u32)).max(MASQUE_H3_MIN_RECV_WIN * 2);
    let stream_win =
        (MASQUE_H3_TOTAL_STREAM_RECV_WIN / (divisor as u32)).max(MASQUE_H3_MIN_RECV_WIN);
    (dg_buf, conn_win, stream_win)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FragKey {
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        id: u16,
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        id: u32,
    },
}

#[derive(Debug, Clone, Copy)]
struct FragEntry {
    member: usize,
    inserted_at: Instant,
    seq: u64,
}

/// Deterministic 5-tuple + ICMP Echo ID flow router with bounded IPv4/IPv6 fragment affinity
/// (`max 1024` entries, `60s` TTL) so packets belonging to the same TCP/UDP/ICMP flow or
/// fragmented datagram stay pinned to the same MASQUE session.
struct MasqueFlowRouter {
    seed: u64,
    next_seq: u64,
    frags: HashMap<FragKey, FragEntry>,
    frag_order: VecDeque<(FragKey, Instant, u64)>,
}

impl MasqueFlowRouter {
    fn new() -> Self {
        let mut raw = [0u8; 8];
        let _ = awgm_crypto::random_bytes(&mut raw);
        Self::with_seed(u64::from_le_bytes(raw))
    }

    fn with_seed(seed: u64) -> Self {
        Self {
            seed,
            next_seq: 0,
            frags: HashMap::new(),
            frag_order: VecDeque::new(),
        }
    }

    fn evict_expired_and_enforce_cap(&mut self, now: Instant) {
        while let Some(&(key, ts, seq)) = self.frag_order.front() {
            if now.duration_since(ts) > FRAG_TABLE_TTL {
                self.frag_order.pop_front();
                if self.frags.get(&key).is_some_and(|e| e.seq == seq) {
                    self.frags.remove(&key);
                }
            } else {
                break;
            }
        }
        while self.frags.len() >= FRAG_TABLE_MAX_ENTRIES {
            let Some((key, _ts, seq)) = self.frag_order.pop_front() else {
                self.frags.clear();
                break;
            };
            if self.frags.get(&key).is_some_and(|e| e.seq == seq) {
                self.frags.remove(&key);
            }
        }
        // Compact stale duplicate queue markers if the same fragment ID was reinserted repeatedly.
        if self.frag_order.len() > FRAG_TABLE_MAX_ENTRIES * 2 {
            let frags = &self.frags;
            self.frag_order
                .retain(|(k, _ts, seq)| frags.get(k).is_some_and(|e| e.seq == *seq));
        }
    }

    fn record_frag(&mut self, key: FragKey, member: usize, now: Instant) {
        self.evict_expired_and_enforce_cap(now);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.frags.insert(
            key,
            FragEntry {
                member,
                inserted_at: now,
                seq,
            },
        );
        self.frag_order.push_back((key, now, seq));
    }

    fn lookup_frag(&mut self, key: FragKey, remove_on_hit: bool, now: Instant) -> Option<usize> {
        let entry = *self.frags.get(&key)?;
        if now.duration_since(entry.inserted_at) > FRAG_TABLE_TTL {
            self.frags.remove(&key);
            return None;
        }
        if remove_on_hit {
            self.frags.remove(&key);
        }
        Some(entry.member)
    }

    fn hash_flow(&self, src: &[u8], dst: &[u8], proto: u8, l4_key: u32) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ self.seed;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        for &b in src.iter().chain(dst.iter()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(PRIME);
        }
        h ^= u64::from(proto);
        h = h.wrapping_mul(PRIME);
        for b in l4_key.to_be_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(PRIME);
        }
        // Finalizer avalanche (SplitMix64) so low bits distribute evenly across 2..=8 slots
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^ (h >> 31)
    }

    /// Selects a member index in `0..member_count` for `pkt`, or returns `None` for orphan
    /// non-initial IPv4/IPv6 fragments whose initial fragment was never observed or expired.
    #[cfg(test)]
    fn route_packet(&mut self, pkt: &[u8], member_count: usize, now: Instant) -> Option<usize> {
        self.route_packet_with_health(pkt, member_count, now, |_| true)
    }

    /// Selects a member index in `0..member_count` for `pkt` while applying health-aware failover
    /// BEFORE recording initial fragments so subsequent fragments follow the actually dispatched
    /// member even if the preferred slot later recovers.
    fn route_packet_with_health<F: Fn(usize) -> bool>(
        &mut self,
        pkt: &[u8],
        member_count: usize,
        now: Instant,
        is_healthy: F,
    ) -> Option<usize> {
        if member_count <= 1 {
            return Some(0);
        }
        if pkt.is_empty() {
            return Some(resolve_healthy_slot(0, member_count, &is_healthy));
        }
        match pkt[0] >> 4 {
            4 => self.route_ipv4(pkt, member_count, now, &is_healthy),
            6 => self.route_ipv6(pkt, member_count, now, &is_healthy),
            _ => Some(resolve_healthy_slot(0, member_count, &is_healthy)),
        }
    }

    fn route_ipv4<F: Fn(usize) -> bool>(
        &mut self,
        pkt: &[u8],
        member_count: usize,
        now: Instant,
        is_healthy: &F,
    ) -> Option<usize> {
        if pkt.len() < 20 {
            return Some(resolve_healthy_slot(0, member_count, is_healthy));
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return Some(resolve_healthy_slot(0, member_count, is_healthy));
        }
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        let proto = pkt[9];
        let id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
        let more_frags = (frag_field & 0x2000) != 0;
        let frag_offset = frag_field & 0x1fff;

        if frag_offset > 0 {
            let key = FragKey::V4 {
                src,
                dst,
                proto,
                id,
            };
            return self
                .lookup_frag(key, !more_frags, now)
                .map(|m| resolve_healthy_slot(m % member_count, member_count, is_healthy));
        }

        let l4_key = extract_l4_discriminator(proto, &pkt[ihl..], false);
        let preferred = (self.hash_flow(&src, &dst, proto, l4_key) as usize) % member_count;
        let chosen = resolve_healthy_slot(preferred, member_count, is_healthy);
        if more_frags {
            self.record_frag(
                FragKey::V4 {
                    src,
                    dst,
                    proto,
                    id,
                },
                chosen,
                now,
            );
        }
        Some(chosen)
    }

    fn route_ipv6<F: Fn(usize) -> bool>(
        &mut self,
        pkt: &[u8],
        member_count: usize,
        now: Instant,
        is_healthy: &F,
    ) -> Option<usize> {
        if pkt.len() < 40 {
            return Some(resolve_healthy_slot(0, member_count, is_healthy));
        }
        let src: [u8; 16] = pkt[8..24].try_into().unwrap();
        let dst: [u8; 16] = pkt[24..40].try_into().unwrap();
        let mut next_hdr = pkt[6];
        let mut offset = 40usize;
        let mut initial_frag: Option<(u32, bool)> = None;

        for _ in 0..8 {
            match next_hdr {
                0 | 43 | 60 => {
                    if offset + 2 > pkt.len() {
                        break;
                    }
                    let nh = pkt[offset];
                    let ext_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                    if offset + ext_len > pkt.len() {
                        break;
                    }
                    next_hdr = nh;
                    offset += ext_len;
                }
                51 => {
                    if offset + 2 > pkt.len() {
                        break;
                    }
                    let nh = pkt[offset];
                    let ext_len = (usize::from(pkt[offset + 1]) + 2) * 4;
                    if offset + ext_len > pkt.len() {
                        break;
                    }
                    next_hdr = nh;
                    offset += ext_len;
                }
                44 => {
                    if offset + 8 > pkt.len() {
                        return None;
                    }
                    let nh = pkt[offset];
                    let frag_off_m = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                    let frag_offset = frag_off_m >> 3;
                    let more_frags = (frag_off_m & 0x0001) != 0;
                    let id = u32::from_be_bytes([
                        pkt[offset + 4],
                        pkt[offset + 5],
                        pkt[offset + 6],
                        pkt[offset + 7],
                    ]);
                    if frag_offset > 0 {
                        let key = FragKey::V6 { src, dst, id };
                        return self.lookup_frag(key, !more_frags, now).map(|m| {
                            resolve_healthy_slot(m % member_count, member_count, is_healthy)
                        });
                    }
                    initial_frag = Some((id, more_frags));
                    next_hdr = nh;
                    offset += 8;
                }
                _ => break,
            }
        }

        let payload = pkt.get(offset..).unwrap_or(&[]);
        let l4_key = extract_l4_discriminator(next_hdr, payload, true);
        let preferred = (self.hash_flow(&src, &dst, next_hdr, l4_key) as usize) % member_count;
        let chosen = resolve_healthy_slot(preferred, member_count, is_healthy);
        if let Some((id, true)) = initial_frag {
            self.record_frag(FragKey::V6 { src, dst, id }, chosen, now);
        }
        Some(chosen)
    }
}

fn resolve_healthy_slot<F: Fn(usize) -> bool>(
    preferred: usize,
    member_count: usize,
    is_healthy: &F,
) -> usize {
    if is_healthy(preferred) {
        preferred
    } else {
        (1..member_count)
            .map(|off| (preferred + off) % member_count)
            .find(|&idx| is_healthy(idx))
            .unwrap_or(preferred)
    }
}

fn extract_l4_discriminator(proto: u8, payload: &[u8], is_v6: bool) -> u32 {
    match proto {
        // TCP, UDP, DCCP, SCTP, UDP-Lite all carry (src_port, dst_port) in bytes 0..4
        6 | 17 | 33 | 132 | 136 if payload.len() >= 4 => {
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
        }
        // ICMPv4 Echo Request (8) / Echo Reply (0) -> Echo Identifier in bytes 4..6
        1 if !is_v6 && payload.len() >= 6 && matches!(payload[0], 0 | 8) => {
            u32::from(u16::from_be_bytes([payload[4], payload[5]]))
        }
        // ICMPv6 Echo Request (128) / Echo Reply (129) -> Echo Identifier in bytes 4..6
        58 if is_v6 && payload.len() >= 6 && matches!(payload[0], 128 | 129) => {
            u32::from(u16::from_be_bytes([payload[4], payload[5]]))
        }
        _ => 0,
    }
}

struct MultiMemberSlot {
    tx: mpsc::Sender<Vec<u8>>,
    healthy: Arc<AtomicBool>,
}

async fn run_masque_multi_supervisor(
    cfg: Arc<MasqueInnerConfig>,
    mut rx_from_stack: mpsc::Receiver<Vec<u8>>,
    inbound_disp: L3Dispatcher,
) {
    // Lazy connect: open 0 upstream connections until the first outbound IP packet arrives.
    let Some(first_pkt) = rx_from_stack.recv().await else {
        return;
    };

    let n = usize::from(cfg.masque_connections.clamp(2, MAX_MASQUE_CONNECTIONS));
    let mut members = Vec::with_capacity(n);
    let mut handles = Vec::with_capacity(n);
    for idx in 0..n {
        let (mtx, mrx) = mpsc::channel::<Vec<u8>>(MULTI_MEMBER_CHANNEL_CAP);
        let healthy = Arc::new(AtomicBool::new(false));
        let cfg_c = Arc::clone(&cfg);
        let disp_c = inbound_disp.clone();
        let healthy_c = Arc::clone(&healthy);
        handles.push(tokio::spawn(async move {
            log::debug!(
                "masque '{}' starting parallel worker {}/{n}",
                cfg_c.tag,
                idx + 1
            );
            run_masque_supervisor(cfg_c, mrx, disp_c, Some(healthy_c), true).await;
        }));
        members.push(MultiMemberSlot { tx: mtx, healthy });
    }
    let _worker_guard = AbortVecGuard(handles);
    let mut router = MasqueFlowRouter::new();

    let mut dispatch = |pkt: Vec<u8>| {
        let Some(chosen) = router.route_packet_with_health(&pkt, n, Instant::now(), |idx| {
            members[idx].healthy.load(Ordering::Acquire)
        }) else {
            return;
        };
        let _ = members[chosen].tx.try_send(pkt);
    };

    dispatch(first_pkt);
    while let Some(pkt) = rx_from_stack.recv().await {
        dispatch(pkt);
    }
}

async fn run_masque_supervisor(
    cfg: Arc<MasqueInnerConfig>,
    mut rx_from_stack: mpsc::Receiver<Vec<u8>>,
    inbound_disp: L3Dispatcher,
    member_health: Option<Arc<AtomicBool>>,
    pre_activate: bool,
) {
    let mut backoff = Duration::from_secs(1);
    let mut pending_first: Option<Vec<u8>> = None;
    let mut reconnect_now = pre_activate;
    let mut activated = pre_activate;
    let mut last_epoch = cfg.net_epoch.load(Ordering::Acquire);

    loop {
        // Wait for at least one outbound IP packet before opening the upstream tunnel (lazy connect).
        // Once activated, also wake on host network changes even if an outage outlasted backoff.
        if pending_first.is_none() && !reconnect_now {
            if !activated {
                match rx_from_stack.recv().await {
                    Some(pkt) => {
                        pending_first = Some(pkt);
                        activated = true;
                    }
                    None => return,
                }
            } else {
                let net_wait = wait_for_network_change(&cfg, last_epoch);
                tokio::pin!(net_wait);
                tokio::select! {
                    pkt = rx_from_stack.recv() => {
                        match pkt {
                            Some(p) => pending_first = Some(p),
                            None => return,
                        }
                    }
                    _ = &mut net_wait => {
                        backoff = Duration::from_secs(1);
                        let tr_name = if cfg.current_target().use_h2 { "h2" } else { "h3" };
                        log::info!(
                            "masque '{}' ({tr_name}) woke on network change after outage; reconnecting now",
                            cfg.tag,
                        );
                    }
                }
            }
        }
        reconnect_now = false;

        let seen_epoch = cfg.net_epoch.load(Ordering::Acquire);
        last_epoch = seen_epoch;
        let target = cfg.current_target();
        let tr_name = if target.use_h2 { "h2" } else { "h3" };
        let mut connected_ok = false;
        let res = if target.use_h2 {
            run_masque_h2_session(
                &cfg,
                &target,
                seen_epoch,
                &mut connected_ok,
                &mut pending_first,
                &mut rx_from_stack,
                &inbound_disp,
                member_health.as_deref(),
            )
            .await
        } else {
            run_masque_h3_session(
                &cfg,
                &target,
                seen_epoch,
                &mut connected_ok,
                &mut pending_first,
                &mut rx_from_stack,
                &inbound_disp,
                member_health.as_deref(),
            )
            .await
        };

        if connected_ok {
            backoff = Duration::from_secs(1);
        }

        match res {
            Ok(MasqueSessionOutcome::Shutdown) => {
                // rx_from_stack closed -> clean shutdown
                return;
            }
            Ok(MasqueSessionOutcome::NetworkChanged) => {
                backoff = Duration::from_secs(1);
                // Always reconnect immediately (lazy-connect was already satisfied before entering session),
                // ensuring two-step WAN flaps (link-down -> handshaking -> link-up) never stall.
                reconnect_now = true;
                log::info!(
                    "masque '{}' ({tr_name}) reconnecting immediately after network change",
                    cfg.tag,
                );
            }
            Err(e) => {
                log::warn!(
                    "masque '{}' ({tr_name}) session ended: {e:#}; reconnecting in {}s",
                    cfg.tag,
                    backoff.as_secs()
                );
                // Drain stale packets briefly while backing off, waking immediately on WAN change.
                let mut woke_by_net_change = false;
                let sleep = tokio::time::sleep(backoff);
                tokio::pin!(sleep);
                let net_wait = wait_for_network_change(&cfg, seen_epoch);
                tokio::pin!(net_wait);
                loop {
                    tokio::select! {
                        _ = &mut sleep => break,
                        _ = &mut net_wait => {
                            woke_by_net_change = true;
                            break;
                        }
                        pkt = rx_from_stack.recv() => {
                            match pkt {
                                Some(p) => pending_first = Some(p),
                                None => return,
                            }
                        }
                    }
                }
                if woke_by_net_change {
                    backoff = Duration::from_secs(1);
                    reconnect_now = true;
                    log::info!(
                        "masque '{}' ({tr_name}) woke from backoff on network change; retrying now",
                        cfg.tag,
                    );
                } else {
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                    // Parallel pool workers (pre_activate == true) receive no traffic while
                    // unhealthy because the flow router fails over to healthy siblings; force
                    // an active reconnect after backoff so dropped workers self-heal.
                    if pre_activate {
                        if rx_from_stack.is_closed() {
                            return;
                        }
                        reconnect_now = true;
                    }
                }
            }
        }
    }
}

// ---- HTTP/3 (QUIC Datagrams) MASQUE Session ----

struct H3MasqueConn {
    _endpoint: Endpoint,
    _ctrl: QuicSendStream,
    _req_send: QuicSendStream,
    req_recv: QuicRecvStream,
    conn: Connection,
    quarter_stream_id: u64,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for H3MasqueConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        for h in self.bg_tasks.drain(..) {
            h.abort();
        }
    }
}

struct H3CleanupGuard {
    conn: Connection,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl Drop for H3CleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.conn.close(0u32.into(), b"");
            for h in self.bg_tasks.drain(..) {
                h.abort();
            }
        }
    }
}

async fn connect_masque_h3(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
) -> Result<H3MasqueConn> {
    let addrs = resolve_target_with_opts(&target.server, &cfg.dial_opts).await?;
    let mut last_err = None;

    for attempt in 0..MAX_H3_CONNECT_ATTEMPTS {
        let mut saw_protocol_violation = false;
        for &server_sa in &addrs {
            match connect_masque_h3_once(cfg, target, server_sa).await {
                Ok(c) => return Ok(c),
                Err(e) => {
                    if format!("{e:#}").contains("PROTOCOL_VIOLATION") {
                        saw_protocol_violation = true;
                    }
                    last_err = Some(e);
                }
            }
        }
        if !saw_protocol_violation || attempt + 1 >= MAX_H3_CONNECT_ATTEMPTS {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("masque '{}' H3 connect failed", cfg.tag)))
}

async fn connect_masque_h3_once(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    server_sa: SocketAddr,
) -> Result<H3MasqueConn> {
    let quic_crypto = resolve_dynamic_quic_crypto(
        &target.h3_quic_crypto,
        target.h3_dynamic_ech.as_ref(),
        &cfg.dial_opts,
    )
    .await?;
    let mut transport = TransportConfig::default();
    let idle = cfg.keepalive.saturating_mul(3).max(Duration::from_secs(60));
    transport.max_idle_timeout(Some(idle.try_into()?));
    if !cfg.keepalive.is_zero() {
        transport.keep_alive_interval(Some(cfg.keepalive));
    }
    let (dg_buf, _, _) = h3_connection_memory_budget(cfg.masque_connections);
    let send_win = h3_connection_send_window(cfg.masque_connections);
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.stream_receive_window(MASQUE_H3_STREAM_RECV_WINDOW.into());
    transport.receive_window(MASQUE_H3_CONN_RECV_WINDOW.into());
    transport.send_window(send_win);
    transport.datagram_receive_buffer_size(Some(dg_buf));
    transport.datagram_send_buffer_size(dg_buf);
    if cfg.initial_packet_size > 0 {
        transport.initial_mtu(cfg.initial_packet_size.clamp(1200, 1500));
        transport.mtu_discovery_config(None);
    } else {
        // Ensure initial QUIC UDP packet size accommodates tunnel MTU + 20B CID + QUIC/H3 framing
        // so full-MTU IP packets are not dropped as `TooLarge` before PMTUD finishes probing.
        transport.initial_mtu((cfg.mtu.saturating_add(80)).clamp(1200, 1452) as u16);
    }
    let transport = Arc::new(transport);

    let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &cfg.dial_opts)?;
    let std_udp = tokio_udp.into_std()?;
    let sock_ref = socket2::SockRef::from(&std_udp);
    let per_conn_sockbuf = (MASQUE_UDP_SOCKBUF_BYTES / usize::from(cfg.masque_connections.max(1)))
        .max({
            #[cfg(target_pointer_width = "64")]
            {
                512 * 1024
            }
            #[cfg(not(target_pointer_width = "64"))]
            {
                256 * 1024
            }
        });
    let _ = sock_ref.set_recv_buffer_size(per_conn_sockbuf);
    let _ = sock_ref.set_send_buffer_size(per_conn_sockbuf);
    let ep_cfg = new_pure_endpoint_config_with_cid_len(CF_QUIC_CID_LEN)?;
    let endpoint = Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?;

    let label = format!("masque '{}'", cfg.tag);
    let conn = connect_quic_with_ech_retry(
        &endpoint,
        &quic_crypto,
        transport,
        server_sa,
        &target.sni,
        cfg.dial_opts.connect_timeout,
        &label,
    )
    .await?;

    // Guard closes `conn` and aborts background drain tasks immediately on any error during H3 setup.
    let mut cleanup = H3CleanupGuard {
        conn: conn.clone(),
        bg_tasks: Vec::new(),
        armed: true,
    };

    // 1. Open H3 unidirectional control stream and advertise Extended CONNECT + H3 Datagrams
    let ctrl_frame = build_h3_masque_settings();
    let ctrl = tokio::time::timeout(cfg.dial_opts.connect_timeout, async {
        let mut ctrl = conn.open_uni().await.context("masque open H3 ctrl")?;
        ctrl.write_all(&ctrl_frame)
            .await
            .context("masque write H3 ctrl")?;
        Ok::<quinn::SendStream, anyhow::Error>(ctrl)
    })
    .await
    .context("masque H3 ctrl setup timeout")??;

    // 2. Receive and validate server H3 control stream SETTINGS before sending Extended CONNECT
    // or H3 Datagrams (RFC 9220 §3, RFC 9297 §2.1.1, RFC 9114 §6.2.1).
    let srv_settings = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        await_h3_server_settings(&conn, &mut cleanup.bg_tasks),
    )
    .await
    .context("masque H3 server SETTINGS timeout")??;
    if conn.max_datagram_size().is_none() {
        bail!(
            "masque '{}' H3 server did not negotiate QUIC max_datagram_frame_size (RFC 9297)",
            cfg.tag
        );
    }
    if !srv_settings.h3_datagram {
        bail!(
            "masque '{}' H3 server did not advertise SETTINGS_H3_DATAGRAM=1 (RFC 9297)",
            cfg.tag
        );
    }
    if cfg.protocol != DEFAULT_CF_MASQUE_PROTO && !srv_settings.enable_connect_protocol {
        bail!(
            "masque '{}' H3 server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 9220)",
            cfg.tag
        );
    }

    // Drain any subsequent server unidirectional streams (QPACK / GREASE) in a bounded JoinSet
    // so teardown deterministically aborts all child drain tasks and peers cannot spawn unbounded tasks.
    let conn_uni = conn.clone();
    cleanup.bg_tasks.push(tokio::spawn(async move {
        const MAX_UNI_DRAIN_TASKS: usize = 16;
        let mut drain_set = tokio::task::JoinSet::new();
        loop {
            while drain_set.len() >= MAX_UNI_DRAIN_TASKS {
                if drain_set.join_next().await.is_none() {
                    break;
                }
            }
            tokio::select! {
                _ = drain_set.join_next(), if !drain_set.is_empty() => {}
                res = conn_uni.accept_uni() => {
                    let Ok(mut uni) = res else {
                        break;
                    };
                    drain_set.spawn(async move {
                        let mut sink = [0u8; 512];
                        while let Ok(Some(_)) = uni.read(&mut sink).await {}
                    });
                }
            }
        }
    }));

    // 3. Open bidi Extended CONNECT request stream
    let hdr_frame = build_h3_connect_ip_headers(cfg);
    let (req_send, mut req_recv, quarter_stream_id) =
        tokio::time::timeout(cfg.dial_opts.connect_timeout, async {
            let (mut req_send, req_recv) =
                conn.open_bi().await.context("masque open H3 CONNECT")?;
            let stream_id: u64 = req_send.id().into();
            let quarter_stream_id = stream_id / 4;
            req_send
                .write_all(&hdr_frame)
                .await
                .context("masque write H3 CONNECT headers")?;
            Ok::<(quinn::SendStream, quinn::RecvStream, u64), anyhow::Error>((
                req_send,
                req_recv,
                quarter_stream_id,
            ))
        })
        .await
        .context("masque H3 CONNECT send timeout")??;

    // 4. Read H3 response HEADERS frame and verify 2xx
    let status = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        read_h3_response_status(&mut req_recv),
    )
    .await
    .context("masque H3 CONNECT response timeout")??;
    if !(200..=299).contains(&status) {
        bail!(
            "masque '{}' H3 CONNECT rejected with HTTP {status}",
            cfg.tag
        );
    }

    log::info!(
        "masque '{}' (H3) connected to {server_sa} (qsid={quarter_stream_id})",
        cfg.tag
    );

    cleanup.armed = false;
    let bg_tasks = std::mem::take(&mut cleanup.bg_tasks);
    Ok(H3MasqueConn {
        _endpoint: endpoint,
        _ctrl: ctrl,
        _req_send: req_send,
        req_recv,
        conn,
        quarter_stream_id,
        bg_tasks,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_masque_h3_session(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    seen_epoch: u32,
    connected_ok: &mut bool,
    pending_first: &mut Option<Vec<u8>>,
    rx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    inbound_disp: &L3Dispatcher,
    member_health: Option<&AtomicBool>,
) -> Result<MasqueSessionOutcome> {
    let mut h3 = tokio::select! {
        res = connect_masque_h3(cfg, target) => res?,
        _ = wait_for_network_change(cfg, seen_epoch) => {
            return Ok(MasqueSessionOutcome::NetworkChanged);
        }
    };
    *connected_ok = true;
    let health_guard = HealthGuard::new(member_health);
    health_guard.mark_healthy();
    let qsid = h3.quarter_stream_id;
    let mut h3_prefix = Vec::with_capacity(9);
    push_quic_varint(&mut h3_prefix, qsid);
    h3_prefix.push(0x00); // Context ID = 0 (RFC 9484 §6)
    let mut send_slab = BytesMut::with_capacity(MASQUE_H3_SEND_SLAB_BYTES);

    if let Some(mut first) = pending_first.take() {
        send_h3_ip_datagram_slab(
            &cfg.tag,
            &h3.conn,
            &h3_prefix,
            &mut first,
            &mut send_slab,
            inbound_disp,
        )?;
    }

    // Hoist network-change waiter outside the hot per-packet loop (zero Notify mutex churn per packet).
    let net_wait = wait_for_network_change(cfg, seen_epoch);
    tokio::pin!(net_wait);
    let mut ctrl_buf = vec![0u8; 2048];
    let mut req_parser = H3ReqStreamCapsuleParser::default();
    loop {
        tokio::select! {
            _ = &mut net_wait => {
                return Ok(MasqueSessionOutcome::NetworkChanged);
            }
            maybe_pkt = rx_from_stack.recv() => {
                let Some(mut pkt) = maybe_pkt else {
                    return Ok(MasqueSessionOutcome::Shutdown);
                };
                send_h3_ip_datagram_slab(
                    &cfg.tag,
                    &h3.conn,
                    &h3_prefix,
                    &mut pkt,
                    &mut send_slab,
                    inbound_disp,
                )?;
                for _ in 1..MASQUE_H3_TX_BATCH {
                    match rx_from_stack.try_recv() {
                        Ok(mut more) => {
                            send_h3_ip_datagram_slab(
                                &cfg.tag,
                                &h3.conn,
                                &h3_prefix,
                                &mut more,
                                &mut send_slab,
                                inbound_disp,
                            )?;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            return Ok(MasqueSessionOutcome::Shutdown);
                        }
                    }
                }
            }
            dg_res = h3.conn.read_datagram() => {
                let dg = dg_res.context("masque H3 datagram recv closed")?;
                if let Some(ip_pkt) = decode_h3_ip_datagram(&dg, qsid) {
                    inbound_disp.dispatch(ip_pkt);
                }
            }
            ctrl_res = h3.req_recv.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(Some(0)) | Ok(None) => bail!("masque H3 CONNECT-IP stream closed by server"),
                    Ok(Some(n)) => {
                        req_parser.feed(&ctrl_buf[..n], |ip_pkt| {
                            inbound_disp.dispatch(ip_pkt);
                        })?;
                    }
                    Err(e) => return Err(e).context("masque H3 CONNECT-IP stream read error"),
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct H3ReqStreamCapsuleParser {
    hdr_buf: BytesMut,
    active_frame: Option<(bool, u64)>,
    capsule_buf: BytesMut,
}

impl H3ReqStreamCapsuleParser {
    fn feed(&mut self, mut chunk: &[u8], mut on_ip: impl FnMut(Vec<u8>)) -> Result<()> {
        while !chunk.is_empty() {
            if let Some((is_data, rem)) = self.active_frame.as_mut() {
                let take = (*rem).min(chunk.len() as u64) as usize;
                if *is_data {
                    self.capsule_buf.extend_from_slice(&chunk[..take]);
                    while try_pop_capsule_in_place(&mut self.capsule_buf, |ctype, payload| {
                        if ctype == CAPSULE_DATAGRAM
                            && let Some(ip_pkt) = decode_h2_datagram_capsule_payload(payload, true)
                        {
                            on_ip(ip_pkt);
                        }
                    })? {}
                    if self.capsule_buf.len() > MAX_CAPSULE_PAYLOAD + 32 {
                        bail!("masque H3 capsule buffer overflow");
                    }
                }
                *rem -= take as u64;
                chunk = &chunk[take..];
                if *rem == 0 {
                    self.active_frame = None;
                }
                continue;
            }
            if self.hdr_buf.is_empty() {
                self.hdr_buf.extend_from_slice(&chunk[..1]);
                chunk = &chunk[1..];
            }
            let n1 = 1usize << (self.hdr_buf[0] >> 6);
            if self.hdr_buf.len() < n1 {
                let need = (n1 - self.hdr_buf.len()).min(chunk.len());
                self.hdr_buf.extend_from_slice(&chunk[..need]);
                chunk = &chunk[need..];
                if self.hdr_buf.len() < n1 {
                    break;
                }
            }
            if self.hdr_buf.len() == n1 {
                if chunk.is_empty() {
                    break;
                }
                self.hdr_buf.extend_from_slice(&chunk[..1]);
                chunk = &chunk[1..];
            }
            let n2 = 1usize << (self.hdr_buf[n1] >> 6);
            let hdr_total = n1 + n2;
            if self.hdr_buf.len() < hdr_total {
                let need = (hdr_total - self.hdr_buf.len()).min(chunk.len());
                self.hdr_buf.extend_from_slice(&chunk[..need]);
                chunk = &chunk[need..];
                if self.hdr_buf.len() < hdr_total {
                    break;
                }
            }
            let Some((ftype, got_n1)) = decode_quic_varint(&self.hdr_buf) else {
                bail!("malformed H3 frame type varint on CONNECT-IP stream");
            };
            let Some((flen, _)) = decode_quic_varint(&self.hdr_buf[got_n1..]) else {
                bail!("malformed H3 frame length varint on CONNECT-IP stream");
            };
            self.hdr_buf.clear();
            if matches!(
                ftype,
                0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d
            ) {
                bail!("masque H3 unexpected frame type 0x{ftype:x} on CONNECT-IP stream");
            }
            if flen > 0 {
                self.active_frame = Some((ftype == 0x00, flen));
            }
        }
        Ok(())
    }
}

fn encode_h3_ip_datagram_slab(h3_prefix: &[u8], pkt: &[u8], send_slab: &mut BytesMut) -> Bytes {
    let frame_len = h3_prefix.len() + pkt.len();
    if frame_len <= MASQUE_H3_SEND_SLAB_BYTES {
        if send_slab.capacity() < frame_len {
            send_slab.reserve(MASQUE_H3_SEND_SLAB_BYTES);
        }
        send_slab.extend_from_slice(h3_prefix);
        send_slab.extend_from_slice(pkt);
        send_slab.split().freeze()
    } else {
        let mut jumbo = BytesMut::with_capacity(frame_len);
        jumbo.extend_from_slice(h3_prefix);
        jumbo.extend_from_slice(pkt);
        jumbo.freeze()
    }
}

fn send_h3_ip_datagram_slab(
    tag: &str,
    conn: &Connection,
    h3_prefix: &[u8],
    pkt: &mut [u8],
    send_slab: &mut BytesMut,
    inbound_disp: &L3Dispatcher,
) -> Result<()> {
    if decrement_ip_ttl_in_place(pkt).is_err() {
        return Ok(());
    }
    let h3_overhead = h3_prefix.len();
    let frame = encode_h3_ip_datagram_slab(h3_prefix, pkt, send_slab);
    match conn.send_datagram(frame) {
        Ok(()) => Ok(()),
        Err(quinn::SendDatagramError::TooLarge) => {
            let max_dg = conn.max_datagram_size();
            let eff_mtu = max_dg
                .unwrap_or(1200)
                .saturating_sub(h3_overhead)
                .clamp(576, 1500) as u16;
            log::debug!(
                "masque '{tag}' (H3) dropped {}B IP packet exceeding QUIC max datagram size ({max_dg:?}); synthesizing PMTUD mtu={eff_mtu}",
                pkt.len(),
            );
            if let Some(icmp) = build_pmtud_icmp_for_oversized(pkt, eff_mtu) {
                inbound_disp.dispatch(icmp);
            }
            Ok(())
        }
        Err(e) => Err(e).context("masque H3 send_datagram failed"),
    }
}

fn ip_checksum_ones_complement(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesizes an ICMPv4 Fragmentation Needed (Type 3, Code 4) or ICMPv6 Packet Too Big
/// (Type 2, Code 0) message so senders immediately perform PMTUD instead of blackholing
/// when QUIC's active `max_datagram_size()` is smaller than the outbound IP packet.
fn build_pmtud_icmp_for_oversized(orig_pkt: &[u8], next_hop_mtu: u16) -> Option<Vec<u8>> {
    if orig_pkt.is_empty() {
        return None;
    }
    match orig_pkt[0] >> 4 {
        4 => {
            if orig_pkt.len() < 20 {
                return None;
            }
            let ihl = ((orig_pkt[0] & 0x0f) as usize) * 4;
            let frag_offset = u16::from_be_bytes([orig_pkt[6], orig_pkt[7]]) & 0x1fff;
            if ihl < 20
                || orig_pkt.len() < ihl + 8
                || frag_offset != 0
                || (orig_pkt[9] == 1 && matches!(orig_pkt[ihl], 3 | 4 | 5 | 11 | 12))
            {
                return None;
            }
            let quoted_len = (ihl + 8).min(orig_pkt.len());
            let total_len = 20 + 8 + quoted_len;
            let mut out = vec![0u8; total_len];
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            out[8] = 64;
            out[9] = 1; // ICMP
            // Swap dst -> src, src -> dst
            out[12..16].copy_from_slice(&orig_pkt[16..20]);
            out[16..20].copy_from_slice(&orig_pkt[12..16]);
            let ip_csum = ip_checksum_ones_complement(&out[..20]);
            out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            // ICMP Type 3 (Dest Unreachable), Code 4 (Frag Needed), Next-Hop MTU
            out[20] = 3;
            out[21] = 4;
            out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
            out[28..28 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);
            let icmp_csum = ip_checksum_ones_complement(&out[20..]);
            out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(out)
        }
        6 => {
            if orig_pkt.len() < 48 || (orig_pkt[6] == 58 && orig_pkt[40] < 128) {
                return None;
            }
            let quoted_len = orig_pkt.len().min(1280 - 40 - 8);
            let icmp_len = 8 + quoted_len;
            let mut out = vec![0u8; 40 + icmp_len];
            out[0] = 0x60;
            out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out[6] = 58; // ICMPv6
            out[7] = 64;
            out[8..24].copy_from_slice(&orig_pkt[24..40]);
            out[24..40].copy_from_slice(&orig_pkt[8..24]);
            out[40] = 2; // Packet Too Big
            out[41] = 0;
            let mtu_v6 = (next_hop_mtu as u32).max(1280);
            out[44..48].copy_from_slice(&mtu_v6.to_be_bytes());
            out[48..48 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);
            // ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message
            let mut sum = 0u32;
            for chunk in out[8..40].as_chunks::<2>().0 {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += icmp_len as u32;
            sum += 58u32;
            let mut i = 40;
            while i + 1 < out.len() {
                sum += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
                i += 2;
            }
            if i < out.len() {
                sum += (out[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let csum = !(sum as u16);
            out[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
fn encode_h3_ip_datagram(quarter_stream_id: u64, ip_pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + ip_pkt.len());
    push_quic_varint(&mut out, quarter_stream_id);
    out.push(0x00); // Context ID = 0 (RFC 9484 §6)
    out.extend_from_slice(ip_pkt);
    out
}

fn decode_h3_ip_datagram(dg: &[u8], expected_qsid: u64) -> Option<Vec<u8>> {
    let (qsid, n1) = decode_quic_varint(dg)?;
    if qsid != expected_qsid {
        return None;
    }
    let (ctx_id, n2) = decode_quic_varint(&dg[n1..])?;
    if ctx_id != 0 {
        return None;
    }
    let ip = &dg[n1 + n2..];
    if ip.len() <= MAX_INBOUND_IP_PACKET_BYTES && is_plausible_ip_packet(ip) {
        Some(awgm_proto::take_l3_pkt_buf(ip))
    } else {
        None
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn build_normalized_masque_h2_uri(uri_host: &str, uri_port: u16, uri_path: &str) -> Result<Uri> {
    let authority_host = format_authority_host(uri_host);
    let normalized = if uri_port == 443 {
        format!("https://{authority_host}{uri_path}")
    } else {
        format!("https://{authority_host}:{uri_port}{uri_path}")
    };
    normalized
        .parse()
        .with_context(|| format!("invalid normalized MASQUE connect_uri '{normalized}'"))
}

// ---- HTTP/2 (TCP + TLS RFC 9297 Capsules) MASQUE Session ----

async fn connect_masque_h2(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
) -> Result<(
    H2SendStream<Bytes>,
    H2RecvStream,
    Option<h2::PingPong>,
    AbortOnDrop,
)> {
    let label = format!("masque '{}' H2", cfg.tag);
    let tls_stream = target
        .h2_security
        .dial_and_wrap_with_resolver(
            &target.server,
            &cfg.dial_opts,
            cfg.dial_opts.connect_timeout,
            &label,
        )
        .await?;

    let (_, h2_conn_win, h2_stream_win) = h3_connection_memory_budget(cfg.masque_connections);
    let (send_req, mut h2_conn) = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        h2::client::Builder::new()
            .initial_window_size(h2_stream_win)
            .initial_connection_window_size(h2_conn_win)
            .max_frame_size(32_768)
            .enable_push(false)
            .handshake(tls_stream),
    )
    .await
    .context("masque H2 handshake timeout")?
    .context("masque H2 handshake failed")?;

    let mut ping_pong = h2_conn.ping_pong();

    // Guard aborts H2 driver task immediately if CONNECT handshake fails or times out.
    let driver_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = h2_conn.await;
    }));

    let mut ready_req = tokio::time::timeout(cfg.dial_opts.connect_timeout, send_req.ready())
        .await
        .context("masque H2 ready timeout")?
        .context("masque H2 ready failed")?;

    let is_cf_h2 = cfg.protocol == DEFAULT_CF_MASQUE_PROTO;
    if !is_cf_h2 && !ready_req.is_extended_connect_protocol_enabled() {
        // RFC 8441 §3: a sender MUST NOT send `:protocol` before receiving the server's
        // `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`. Because HTTP/2 frames are ordered on TCP,
        // one PING round-trip guarantees initial server SETTINGS have already been applied.
        if let Some(pp) = ping_pong.as_mut() {
            tokio::time::timeout(cfg.dial_opts.connect_timeout, pp.ping(h2::Ping::opaque()))
                .await
                .context("masque H2 SETTINGS sync PING timeout")?
                .context("masque H2 SETTINGS sync PING failed")?;
        }
        if !ready_req.is_extended_connect_protocol_enabled() {
            bail!(
                "masque '{}' H2 server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 8441)",
                cfg.tag
            );
        }
    }
    let has_custom_ua = cfg
        .extra_headers
        .iter()
        .any(|(k, _)| k == http::header::USER_AGENT);
    let mut req_builder = if is_cf_h2 {
        // Cloudflare WARP H2 mode (`usque` / `connectip/client_h2.go`):
        // authority-form CONNECT with `cf-connect-proto: cf-connect-ip`, `pq-enabled: false`
        let authority = format!("{}:{}", format_authority_host(&cfg.uri_host), cfg.uri_port);
        let uri = Uri::builder()
            .authority(authority.as_str())
            .build()
            .with_context(|| format!("invalid MASQUE H2 authority '{authority}'"))?;
        Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("cf-connect-proto", DEFAULT_CF_MASQUE_PROTO)
            .header("pq-enabled", "false")
    } else {
        // Standard RFC 9484 Extended CONNECT over HTTP/2 using normalized lowercase scheme & bracketed IPv6
        let uri = build_normalized_masque_h2_uri(&cfg.uri_host, cfg.uri_port, &cfg.uri_path)?;
        Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(h2::ext::Protocol::from(cfg.protocol.as_str()))
            .header("capsule-protocol", "?1")
    };
    if !has_custom_ua {
        req_builder = req_builder.header("user-agent", "");
    }

    if let Some(auth) = &cfg.auth_header {
        req_builder = req_builder.header("authorization", auth.as_str());
    }
    for (name, val) in &cfg.extra_headers {
        req_builder = req_builder.header(name, val);
    }

    let req = req_builder.body(())?;
    let (resp_fut, send_stream) = ready_req
        .send_request(req, false)
        .context("masque H2 send CONNECT failed")?;
    let resp = tokio::time::timeout(cfg.dial_opts.connect_timeout, resp_fut)
        .await
        .context("masque H2 CONNECT response timeout")?
        .context("masque H2 CONNECT response failed")?;
    if !resp.status().is_success() {
        bail!(
            "masque '{}' H2 CONNECT rejected with HTTP {}",
            cfg.tag,
            resp.status().as_u16()
        );
    }

    log::info!("masque '{}' (H2) connected to {}", cfg.tag, target.server);
    Ok((send_stream, resp.into_body(), ping_pong, driver_guard))
}

#[allow(clippy::too_many_arguments)]
async fn run_masque_h2_session(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    seen_epoch: u32,
    connected_ok: &mut bool,
    pending_first: &mut Option<Vec<u8>>,
    rx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    inbound_disp: &L3Dispatcher,
    member_health: Option<&AtomicBool>,
) -> Result<MasqueSessionOutcome> {
    let (mut h2_send, mut h2_recv, ping_pong, _driver_guard) = tokio::select! {
        res = connect_masque_h2(cfg, target) => res?,
        _ = wait_for_network_change(cfg, seen_epoch) => {
            return Ok(MasqueSessionOutcome::NetworkChanged);
        }
    };
    *connected_ok = true;
    let health_guard = HealthGuard::new(member_health);
    health_guard.mark_healthy();
    // Standard RFC 9484 CONNECT-IP carries Context ID = 0x00 inside Type-0 DATAGRAM capsules;
    // Cloudflare WARP H2 (`cf-connect-ip`) omits Context ID and wraps raw IP packets directly.
    let with_context_id = cfg.protocol != DEFAULT_CF_MASQUE_PROTO;
    let first_pkt = pending_first.take();

    // Run upload, download, and periodic H2 PING keepalive concurrently so waiting for send
    // flow-control never blocks releasing receive window capacity and blackholed idle H2
    // tunnels fail fast into supervisor reconnect.
    let upload_fut = async move {
        if let Some(mut first) = first_pkt {
            write_h2_datagram_capsule(&mut h2_send, &mut first, with_context_id).await?;
        }
        while let Some(mut pkt) = rx_from_stack.recv().await {
            write_h2_datagram_capsule(&mut h2_send, &mut pkt, with_context_id).await?;
        }
        let _ = h2_send.send_data(Bytes::new(), true);
        Ok::<MasqueSessionOutcome, anyhow::Error>(MasqueSessionOutcome::Shutdown)
    };

    let download_fut = async move {
        let mut recv_buf = BytesMut::with_capacity(8192);
        while let Some(chunk_res) = h2_recv.data().await {
            let chunk = chunk_res.context("masque H2 data read failed")?;
            let len = chunk.len();
            if len > 0 {
                let _ = h2_recv.flow_control().release_capacity(len);
                recv_buf.extend_from_slice(&chunk);
                while try_pop_capsule_in_place(&mut recv_buf, |ctype, payload| {
                    if ctype == CAPSULE_DATAGRAM
                        && let Some(ip_pkt) =
                            decode_h2_datagram_capsule_payload(payload, with_context_id)
                    {
                        inbound_disp.dispatch(ip_pkt);
                    }
                })? {}
            }
        }
        bail!("masque H2 response stream closed")
    };

    let keepalive_fut = async move {
        if cfg.keepalive.is_zero() {
            std::future::pending::<Result<MasqueSessionOutcome>>().await
        } else if let Some(mut pp) = ping_pong {
            let mut interval = tokio::time::interval(cfg.keepalive);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let pong_timeout = cfg.dial_opts.connect_timeout;
            loop {
                interval.tick().await;
                match tokio::time::timeout(pong_timeout, pp.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => bail!("masque H2 PING failed: {e}"),
                    Err(_) => bail!("masque H2 PONG timeout after {pong_timeout:?}"),
                }
            }
        } else {
            std::future::pending::<Result<MasqueSessionOutcome>>().await
        }
    };

    tokio::select! {
        _ = wait_for_network_change(cfg, seen_epoch) => {
            Ok(MasqueSessionOutcome::NetworkChanged)
        }
        res = upload_fut => res,
        res = download_fut => res,
        res = keepalive_fut => res,
    }
}

async fn write_h2_datagram_capsule(
    send: &mut H2SendStream<Bytes>,
    pkt: &mut [u8],
    with_context_id: bool,
) -> Result<()> {
    if decrement_ip_ttl_in_place(pkt).is_err() {
        return Ok(());
    }
    let frame = encode_h2_datagram_capsule(pkt, with_context_id);
    let mut rem = Bytes::from(frame);
    while !rem.is_empty() {
        send.reserve_capacity(rem.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow::anyhow!("masque H2 send stream closed"))?
            .context("masque H2 poll_capacity failed")?;
        if cap == 0 {
            continue;
        }
        let n = cap.min(rem.len());
        let chunk = rem.split_to(n);
        send.send_data(chunk, false)
            .context("masque H2 send_data failed")?;
    }
    Ok(())
}

fn encode_h2_datagram_capsule(ip_pkt: &[u8], with_context_id: bool) -> Vec<u8> {
    let payload_len = ip_pkt.len() + usize::from(with_context_id);
    let mut out = Vec::with_capacity(11 + payload_len);
    push_quic_varint(&mut out, CAPSULE_DATAGRAM);
    push_quic_varint(&mut out, payload_len as u64);
    if with_context_id {
        out.push(0x00); // RFC 9484 §6 Context ID = 0
    }
    out.extend_from_slice(ip_pkt);
    out
}

fn decode_h2_datagram_capsule_payload(payload: &[u8], with_context_id: bool) -> Option<Vec<u8>> {
    let ip = if with_context_id {
        let (ctx_id, n) = decode_quic_varint(payload)?;
        if ctx_id != 0 {
            return None;
        }
        &payload[n..]
    } else {
        payload
    };
    (ip.len() <= MAX_INBOUND_IP_PACKET_BYTES && is_plausible_ip_packet(ip))
        .then(|| awgm_proto::take_l3_pkt_buf(ip))
}

/// Pops one complete RFC 9297 Capsule `(type, payload)` from `buf` in place without allocating an
/// intermediate payload `Vec`, returning `Ok(false)` if more bytes are needed. Resets oversized
/// `BytesMut` capacity once drained.
fn try_pop_capsule_in_place<F>(buf: &mut BytesMut, mut on_capsule: F) -> Result<bool>
where
    F: FnMut(u64, &[u8]),
{
    let Some((ctype, n1)) = decode_quic_varint(buf) else {
        return Ok(false);
    };
    let Some((plen_u64, n2)) = decode_quic_varint(&buf[n1..]) else {
        return Ok(false);
    };
    if plen_u64 > MAX_CAPSULE_PAYLOAD as u64 {
        bail!("MASQUE capsule payload too large ({plen_u64} > {MAX_CAPSULE_PAYLOAD})");
    }
    let plen = plen_u64 as usize;
    let total = n1 + n2 + plen;
    if buf.len() < total {
        return Ok(false);
    }
    on_capsule(ctype, &buf[n1 + n2..total]);
    buf.advance(total);
    if buf.is_empty() && buf.try_reclaim(16_385) {
        *buf = BytesMut::new();
    }
    Ok(true)
}

#[cfg(test)]
fn try_pop_capsule(buf: &mut BytesMut) -> Result<Option<(u64, Vec<u8>)>> {
    let mut out = None;
    if try_pop_capsule_in_place(buf, |ctype, payload| {
        out = Some((ctype, payload.to_vec()));
    })? {
        Ok(out)
    } else {
        Ok(None)
    }
}

fn is_plausible_ip_packet(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 => pkt.len() >= 20,
        6 => pkt.len() >= 40,
        _ => false,
    }
}

// ---- QUIC Varint + HTTP/3 SETTINGS & QPACK Helpers ----

pub(crate) fn push_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub(crate) fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

pub(crate) async fn read_quic_varint_async<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<u64> {
    let mut b0 = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(recv, &mut b0)
        .await
        .context("unexpected EOF reading H3 varint")?;
    let len = 1usize << (b0[0] >> 6);
    let mut val = u64::from(b0[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(recv, &mut rest[..len - 1])
            .await
            .context("unexpected EOF reading H3 varint continuation")?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct H3ServerSettings {
    pub(crate) enable_connect_protocol: bool,
    pub(crate) h3_datagram: bool,
}

pub(crate) fn parse_h3_server_settings(payload: &[u8]) -> Result<H3ServerSettings> {
    let mut out = H3ServerSettings::default();
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some((id, n1)) = decode_quic_varint(&payload[pos..]) else {
            bail!("truncated H3 SETTINGS identifier");
        };
        pos += n1;
        let Some((val, n2)) = decode_quic_varint(&payload[pos..]) else {
            bail!("truncated H3 SETTINGS value");
        };
        pos += n2;
        match id {
            0x00 | 0x02..=0x05 => {
                bail!("masque H3 server sent reserved HTTP/2 SETTINGS identifier 0x{id:x}");
            }
            H3_SETTING_ENABLE_CONNECT_PROTOCOL => {
                if val > 1 {
                    bail!("masque H3 invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value {val}");
                }
                out.enable_connect_protocol = val == 1;
            }
            H3_SETTING_H3_DATAGRAM | H3_SETTING_H3_DATAGRAM_DRAFT00 => {
                if val > 1 {
                    bail!("masque H3 invalid SETTINGS_H3_DATAGRAM value {val}");
                }
                if val == 1 {
                    out.h3_datagram = true;
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

async fn await_h3_server_settings(
    conn: &Connection,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Result<H3ServerSettings> {
    const MAX_INITIAL_UNI_STREAMS: usize = 16;
    let (res_tx, mut res_rx) =
        mpsc::channel::<Option<Result<H3ServerSettings>>>(MAX_INITIAL_UNI_STREAMS);
    let mut accepted = 0usize;
    let mut non_control_done = 0usize;

    loop {
        if non_control_done >= MAX_INITIAL_UNI_STREAMS {
            bail!(
                "masque H3 server did not open control stream within {MAX_INITIAL_UNI_STREAMS} unidirectional streams"
            );
        }
        tokio::select! {
            msg = res_rx.recv() => match msg {
                Some(Some(res)) => return res,
                Some(None) => {
                    non_control_done += 1;
                }
                None => {
                    bail!("masque H3 server did not open control stream");
                }
            },
            uni_res = conn.accept_uni(), if accepted < MAX_INITIAL_UNI_STREAMS => {
                let mut uni = uni_res
                    .context("masque H3 connection closed before server SETTINGS")?;
                accepted += 1;
                let tx = res_tx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    // RFC 9114 §6.2: tolerate unidirectional streams closed/reset before stream type header.
                    let Ok(stype) = read_quic_varint_async(&mut uni).await else {
                        let _ = tx.send(None).await;
                        return;
                    };
                    if stype == H3_STREAM_TYPE_CONTROL {
                        let parsed = async {
                            let ftype = read_quic_varint_async(&mut uni)
                                .await
                                .context("masque H3 failed reading control frame type")?;
                            let flen = read_quic_varint_async(&mut uni)
                                .await
                                .context("masque H3 failed reading control frame length")?;
                            if ftype != H3_FRAME_SETTINGS {
                                bail!(
                                    "masque H3 server control stream first frame is 0x{ftype:x}, expected SETTINGS (0x04)"
                                );
                            }
                            if flen > 16_384 {
                                bail!("masque H3 server SETTINGS frame too large ({flen})");
                            }
                            let mut body = vec![0u8; flen as usize];
                            tokio::io::AsyncReadExt::read_exact(&mut uni, &mut body)
                                .await
                                .context("masque H3 server SETTINGS frame truncated")?;
                            parse_h3_server_settings(&body)
                        }
                        .await;
                        let keep_draining = parsed.is_ok();
                        let _ = tx.send(Some(parsed)).await;
                        if keep_draining {
                            // Keep the server control stream open & draining for the connection lifetime (RFC 9114 §6.2.1).
                            let mut sink = [0u8; 512];
                            while let Ok(Some(_)) = uni.read(&mut sink).await {}
                        }
                    } else {
                        let _ = tx.send(None).await;
                        // Drain QPACK encoder/decoder or GREASE unidirectional streams without blocking control setup.
                        let mut sink = [0u8; 512];
                        while let Ok(Some(_)) = uni.read(&mut sink).await {}
                    }
                }));
            }
            _ = conn.closed(), if accepted >= MAX_INITIAL_UNI_STREAMS => {
                bail!("masque H3 connection closed before server SETTINGS");
            }
        }
    }
}

fn build_h3_masque_settings() -> Vec<u8> {
    let mut payload = Vec::with_capacity(24);
    for (k, v) in [
        (H3_SETTING_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (H3_SETTING_QPACK_BLOCKED_STREAMS, 0u64),
        (H3_SETTING_ENABLE_CONNECT_PROTOCOL, 1u64),
        (H3_SETTING_H3_DATAGRAM, 1u64),
        (H3_SETTING_H3_DATAGRAM_DRAFT00, 1u64),
    ] {
        push_quic_varint(&mut payload, k);
        push_quic_varint(&mut payload, v);
    }
    let mut out = Vec::with_capacity(payload.len() + 8);
    push_quic_varint(&mut out, H3_STREAM_TYPE_CONTROL);
    push_quic_varint(&mut out, H3_FRAME_SETTINGS);
    push_quic_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

fn qpack_push_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

pub(crate) fn qpack_push_literal_header(out: &mut Vec<u8>, name_lower: &str, value: &str) {
    // RFC 9204 §4.5.6: Literal Field Line With Literal Name (`001NHxxx`, N=0, H=0, 3-bit prefix)
    qpack_push_prefixed_int(out, 0x20, 3, name_lower.len());
    out.extend_from_slice(name_lower.as_bytes());
    // Uncompressed string value (`0xxxxxxx`, H=0, 7-bit prefix)
    qpack_push_prefixed_int(out, 0x00, 7, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn build_h3_connect_ip_headers(cfg: &MasqueInnerConfig) -> Zeroizing<Vec<u8>> {
    let mut qpack = Zeroizing::new(Vec::with_capacity(192));
    // QPACK Encoded Field Section Prefix: Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);

    // :method = CONNECT (static table index 15 -> 1100_1111 = 0xcf)
    qpack.push(0xc0 | 15);
    // :scheme = https (static table index 23 -> 1101_0111 = 0xd7)
    qpack.push(0xc0 | 23);
    // :authority
    let host_fmt = format_authority_host(&cfg.uri_host);
    let authority = if cfg.uri_port == 443 {
        host_fmt
    } else {
        format!("{host_fmt}:{}", cfg.uri_port)
    };
    qpack_push_literal_header(&mut qpack, ":authority", &authority);
    // :path
    if cfg.uri_path == "/" {
        qpack.push(0xc0 | 1); // static index 1 = `:path: /`
    } else {
        qpack_push_literal_header(&mut qpack, ":path", &cfg.uri_path);
    }
    // :protocol = cf-connect-ip / connect-ip
    qpack_push_literal_header(&mut qpack, ":protocol", &cfg.protocol);
    // capsule-protocol: ?1 (RFC 9297 §3.4)
    qpack_push_literal_header(&mut qpack, "capsule-protocol", "?1");
    // user-agent: "" (matching usque), unless explicitly provided in extra_headers
    if !cfg
        .extra_headers
        .iter()
        .any(|(k, _)| k == http::header::USER_AGENT)
    {
        qpack_push_literal_header(&mut qpack, "user-agent", "");
    }

    if let Some(auth) = &cfg.auth_header {
        qpack_push_literal_header(&mut qpack, "authorization", auth.as_str());
    }
    for (k, v) in &cfg.extra_headers {
        if let Ok(vs) = v.to_str() {
            qpack_push_literal_header(&mut qpack, k.as_str(), vs);
        }
    }

    let mut frame = Zeroizing::new(Vec::with_capacity(qpack.len() + 8));
    push_quic_varint(&mut frame, H3_FRAME_HEADERS);
    push_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

pub(crate) async fn read_h3_response_status<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<u16> {
    const MAX_H3_RESPONSE_FRAMES: usize = 32;
    let mut interim_count = 0usize;
    let mut total_frames = 0usize;
    loop {
        let ftype = read_quic_varint_async(recv).await?;
        let flen = read_quic_varint_async(recv).await?;
        total_frames += 1;
        if total_frames > MAX_H3_RESPONSE_FRAMES {
            bail!("masque H3 too many frames before response HEADERS");
        }
        if matches!(
            ftype,
            0x00 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d
        ) {
            bail!("masque H3 unexpected frame type 0x{ftype:x} before response HEADERS");
        }
        if flen > 32_768 {
            bail!("masque H3 response frame too large ({flen})");
        }
        let mut body = vec![0u8; flen as usize];
        tokio::io::AsyncReadExt::read_exact(recv, &mut body)
            .await
            .context("masque H3 response frame truncated")?;
        if ftype == H3_FRAME_HEADERS {
            let status = decode_qpack_status(&body)?;
            if (100..=199).contains(&status) {
                interim_count += 1;
                if interim_count > 8 {
                    bail!("masque H3 too many 1xx interim HEADERS frames");
                }
                continue;
            }
            return Ok(status);
        }
    }
}

fn qpack_read_prefixed_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize> {
    if *pos >= data.len() {
        bail!("unexpected EOF in QPACK integer");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let first = u64::from(data[*pos] & mask);
    *pos += 1;
    if first < u64::from(mask) {
        return Ok(first as usize);
    }
    let mut val = first;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 21 {
            bail!("truncated or overflowing QPACK integer");
        }
        let b = data[*pos];
        *pos += 1;
        val = val
            .checked_add(u64::from(b & 0x7f) << shift)
            .ok_or_else(|| anyhow::anyhow!("QPACK integer overflow"))?;
        if (b & 0x80) == 0 {
            return usize::try_from(val).map_err(|_| anyhow::anyhow!("QPACK integer overflow"));
        }
        shift += 7;
    }
}

fn qpack_read_string(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<Vec<u8>> {
    if *pos >= data.len() {
        bail!("unexpected EOF in QPACK string");
    }
    let huffman = (data[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_read_prefixed_int(data, pos, prefix_bits)?;
    if *pos + len > data.len() {
        bail!("truncated QPACK string");
    }
    let raw = &data[*pos..*pos + len];
    *pos += len;
    if huffman {
        hpack_huffman_decode(raw)
    } else {
        Ok(raw.to_vec())
    }
}

/// Decodes `:status` from a QPACK encoded header block (static table entries + literal `:status`).
fn decode_qpack_status(block: &[u8]) -> Result<u16> {
    if block.len() < 2 {
        bail!("short QPACK header block");
    }
    let mut pos = 0usize;
    let ric = qpack_read_prefixed_int(block, &mut pos, 8)?;
    if ric != 0 {
        bail!("unexpected non-zero QPACK Required Insert Count ({ric})");
    }
    let _delta_base = qpack_read_prefixed_int(block, &mut pos, 7)?;

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line (`1Txxxxxx`)
            let is_static = (b & 0x40) != 0;
            if !is_static {
                bail!("unexpected QPACK dynamic indexed reference with ric=0");
            }
            let idx = qpack_read_prefixed_int(block, &mut pos, 6)?;
            if let Some(code) = qpack_static_status(idx) {
                return Ok(code);
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference (`01NTxxxx`)
            let is_static = (b & 0x10) != 0;
            if !is_static {
                bail!("unexpected QPACK dynamic name reference with ric=0");
            }
            let idx = qpack_read_prefixed_int(block, &mut pos, 4)?;
            let val = qpack_read_string(block, &mut pos, 7)?;
            if matches!(idx, 24..=28 | 63..=71) {
                let s = std::str::from_utf8(&val).context("non-UTF8 :status")?;
                return s.parse::<u16>().context("invalid :status code");
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name (`001NHxxx`)
            let name = qpack_read_string(block, &mut pos, 3)?;
            let val = qpack_read_string(block, &mut pos, 7)?;
            if name.eq_ignore_ascii_case(b":status") {
                let s = std::str::from_utf8(&val).context("non-UTF8 :status")?;
                return s.parse::<u16>().context("invalid :status code");
            }
        } else {
            bail!("unsupported QPACK field line prefix 0x{b:02x}");
        }
    }
    bail!("missing :status in HTTP/3 response headers")
}

fn qpack_static_status(idx: usize) -> Option<u16> {
    match idx {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

/// Full RFC 7541 Appendix B Huffman decoder shared with `naive`.
fn hpack_huffman_decode(src: &[u8]) -> Result<Vec<u8>> {
    crate::naive::hpack_huff_decode_bytes(src)
        .ok_or_else(|| anyhow::anyhow!("invalid HPACK/QPACK Huffman string"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_stack::build_ipv4_udp_packet;
    use rustls::pki_types::PrivateKeyDer;

    #[test]
    fn h3_datagram_and_h2_capsule_roundtrip() {
        let ip = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 16, 0, 2),
            12345,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"dns-query",
            1,
        )
        .unwrap();

        // H3 datagram encode/decode with qsid = 1
        let dg = encode_h3_ip_datagram(1, &ip);
        assert_eq!(decode_h3_ip_datagram(&dg, 1).unwrap(), ip);
        assert!(decode_h3_ip_datagram(&dg, 2).is_none());

        // H2 streaming capsule decode with fragmented chunks + unknown control capsule skip
        let mut stream = Vec::new();
        // Unknown control capsule type 0x01, len 3
        push_quic_varint(&mut stream, 0x01);
        push_quic_varint(&mut stream, 3);
        stream.extend_from_slice(b"abc");
        // DATAGRAM capsule type 0x00 (Cloudflare raw mode, no Context ID)
        stream.extend_from_slice(&encode_h2_datagram_capsule(&ip, false));

        let mut acc = BytesMut::new();
        let mut extracted = Vec::new();
        for chunk in stream.chunks(7) {
            acc.extend_from_slice(chunk);
            while let Some((ctype, payload)) = try_pop_capsule(&mut acc).unwrap() {
                if ctype == CAPSULE_DATAGRAM
                    && let Some(pkt) = decode_h2_datagram_capsule_payload(&payload, false)
                {
                    extracted.push(pkt);
                }
            }
        }
        assert!(acc.is_empty());
        assert_eq!(extracted, vec![ip.clone()]);

        // Regression test (H2): Standard RFC 9484 CONNECT-IP over H2 prepends Context ID = 0x00
        let mut rfc_cap = BytesMut::from(&encode_h2_datagram_capsule(&ip, true)[..]);
        let (ctype, payload) = try_pop_capsule(&mut rfc_cap).unwrap().unwrap();
        assert_eq!(ctype, CAPSULE_DATAGRAM);
        assert_eq!(payload[0], 0x00);
        assert_eq!(
            decode_h2_datagram_capsule_payload(&payload, true).unwrap(),
            ip
        );
        // Non-zero Context ID must be ignored
        let mut bad_ctx = payload.clone();
        bad_ctx[0] = 0x05;
        assert!(decode_h2_datagram_capsule_payload(&bad_ctx, true).is_none());

        // Regression test (L15): mixed-case Https:// and IPv6 literal authority bracketing
        let (h6, p6, path6) = parse_https_uri("Https://[2001:db8::1]:8443/masque").unwrap();
        assert_eq!(h6, "2001:db8::1");
        assert_eq!(p6, 8443);
        assert_eq!(path6, "/masque");
        assert_eq!(format_authority_host(&h6), "[2001:db8::1]");
        let norm_uri = build_normalized_masque_h2_uri(&h6, p6, &path6).unwrap();
        assert_eq!(norm_uri.scheme_str(), Some("https"));
        assert_eq!(norm_uri.to_string(), "https://[2001:db8::1]:8443/masque");
        let norm_default = build_normalized_masque_h2_uri(&h6, 443, "/").unwrap();
        assert_eq!(norm_default.to_string(), "https://[2001:db8::1]/");

        // Regression test (L1): query-without-slash, #fragment stripping, and control/whitespace rejection
        let (hq, pq, pathq) = parse_https_uri("https://masque.example.com?token=abc#frag").unwrap();
        assert_eq!(hq, "masque.example.com");
        assert_eq!(pq, 443);
        assert_eq!(pathq, "/?token=abc");
        let (hf, pf, pathf) =
            parse_https_uri("https://masque.example.com:8443/ip#section").unwrap();
        assert_eq!(hf, "masque.example.com");
        assert_eq!(pf, 8443);
        assert_eq!(pathf, "/ip");
        assert!(parse_https_uri("https://masque.example.com/ip\r\nx: 1").is_err());
        assert!(parse_https_uri("https://masque.example.com/has space").is_err());
    }

    #[test]
    fn h3_server_settings_parser_handles_rfc_draft_grease_and_errors() {
        // RFC 9220 + RFC 9297 + GREASE unknown setting
        let mut p = Vec::new();
        for (k, v) in [
            (0x1f * 3 + 0x21, 99u64), // GREASE
            (H3_SETTING_ENABLE_CONNECT_PROTOCOL, 1),
            (H3_SETTING_H3_DATAGRAM, 1),
        ] {
            push_quic_varint(&mut p, k);
            push_quic_varint(&mut p, v);
        }
        let s = parse_h3_server_settings(&p).unwrap();
        assert!(s.enable_connect_protocol);
        assert!(s.h3_datagram);

        // Legacy draft H3_DATAGRAM (0x276) without ENABLE_CONNECT_PROTOCOL
        let mut draft = Vec::new();
        push_quic_varint(&mut draft, H3_SETTING_H3_DATAGRAM_DRAFT00);
        push_quic_varint(&mut draft, 1);
        let sd = parse_h3_server_settings(&draft).unwrap();
        assert!(sd.h3_datagram);
        assert!(!sd.enable_connect_protocol);

        // Truncated pair must error
        let mut bad = Vec::new();
        push_quic_varint(&mut bad, H3_SETTING_H3_DATAGRAM);
        assert!(parse_h3_server_settings(&bad).is_err());
    }

    #[tokio::test]
    async fn h3_response_status_skips_1xx_interim_headers() {
        // Frame 1: HEADERS with :status 103 Early Hints (static idx 24 -> 0xc0 | 24 = 0xd8)
        let mut stream = Vec::new();
        let hdr_103 = [0x00u8, 0x00, 0xc0 | 24];
        push_quic_varint(&mut stream, H3_FRAME_HEADERS);
        push_quic_varint(&mut stream, hdr_103.len() as u64);
        stream.extend_from_slice(&hdr_103);

        // Frame 2: Unknown extension frame (type 0x21, len 2)
        push_quic_varint(&mut stream, 0x21);
        push_quic_varint(&mut stream, 2);
        stream.extend_from_slice(&[0xaa, 0xbb]);

        // Frame 3: Final HEADERS with :status 200 OK (static idx 25 -> 0xc0 | 25 = 0xd9)
        let hdr_200 = [0x00u8, 0x00, 0xc0 | 25];
        push_quic_varint(&mut stream, H3_FRAME_HEADERS);
        push_quic_varint(&mut stream, hdr_200.len() as u64);
        stream.extend_from_slice(&hdr_200);

        let mut cursor = stream.as_slice();
        let status = read_h3_response_status(&mut cursor).await.unwrap();
        assert_eq!(status, 200);
    }

    #[test]
    fn qpack_status_decodes_static_and_literal() {
        // Static 200: RIC=0, DB=0, 0xc0 | 25 = 0xd9
        assert_eq!(decode_qpack_status(&[0x00, 0x00, 0xd9]).unwrap(), 200);
        // Literal :status 200 via name ref idx 25 (0x50 | 15, 10)
        assert_eq!(
            decode_qpack_status(&[0x00, 0x00, 0x5f, 10, 3, b'2', b'0', b'0']).unwrap(),
            200
        );
    }

    #[tokio::test]
    async fn masque_h2_end_to_end_mtls_and_udp_capsule_echo() {
        use tokio::net::TcpListener;

        // Generate server & client ECDSA P-256 keys (pure Rust, zero openssl/rcgen deps)
        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 11;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();

        let mut cli_scalar = [0u8; 32];
        cli_scalar[31] = 22;
        let cli_sk = P256SigningKey::from_bytes((&cli_scalar).into()).unwrap();
        let expected_cli_point: [u8; 65] = cli_sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let cli_b64 = base64::engine::general_purpose::STANDARD.encode(cli_scalar);

        #[derive(Debug)]
        struct TestPinnedP256ClientVerifier {
            expected_point: [u8; 65],
            cert_verified: Arc<std::sync::atomic::AtomicBool>,
            sig_verified: Arc<std::sync::atomic::AtomicBool>,
        }

        impl rustls::server::danger::ClientCertVerifier for TestPinnedP256ClientVerifier {
            fn offer_client_auth(&self) -> bool {
                true
            }

            fn client_auth_mandatory(&self) -> bool {
                true
            }

            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                &[]
            }

            fn verify_client_cert(
                &self,
                end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error>
            {
                let spki =
                    awgm_crypto::tls::extract_x509_spki_der(end_entity.as_ref()).map_err(|_| {
                        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                    })?;
                let point = awgm_crypto::tls::parse_ec_p256_spki_der(spki).map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                })?;
                if point != self.expected_point {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::ApplicationVerificationFailure,
                    ));
                }
                self.cert_verified
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(rustls::server::danger::ClientCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let provider = awgm_crypto::tls::pure_rust_provider();
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &provider.signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let provider = awgm_crypto::tls::pure_rust_provider();
                let res = rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &provider.signature_verification_algorithms,
                )?;
                self.sig_verified
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(res)
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                awgm_crypto::tls::pure_rust_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let mtls_cert_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mtls_sig_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_verifier = Arc::new(TestPinnedP256ClientVerifier {
            expected_point: expected_cli_point,
            cert_verified: Arc::clone(&mtls_cert_ok),
            sig_verified: Arc::clone(&mtls_sig_ok),
        });

        // Build server TLS config using rustls-rustcrypto with PKCS#8 DER for `srv_sk`
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        // Extract SPKI PEM from server cert to verify real SPKI pinning
        let spki_pem = {
            let pt = srv_sk.verifying_key().to_encoded_point(false);
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = Vec::new();
            body.extend_from_slice(&alg);
            body.push(0x03);
            body.push((pt.as_bytes().len() + 1) as u8);
            body.push(0x00);
            body.extend_from_slice(pt.as_bytes());
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(seq)
            )
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut h2_srv = h2::server::handshake(tls).await.unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            assert_eq!(
                req.uri().authority().unwrap().as_str(),
                "cloudflareaccess.com:443"
            );
            assert_eq!(
                req.headers().get("cf-connect-proto").unwrap(),
                "cf-connect-ip"
            );
            assert_eq!(req.headers().get("pq-enabled").unwrap(), "false");

            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut recv = req.into_body();
            let mut buf = BytesMut::new();

            // Keep driving H2 connection while echoing one UDP IP packet
            let srv_driver = tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });

            while let Some(Ok(chunk)) = recv.data().await {
                let _ = recv.flow_control().release_capacity(chunk.len());
                buf.extend_from_slice(&chunk);
                if let Some((CAPSULE_DATAGRAM, ip)) = try_pop_capsule(&mut buf).unwrap() {
                    assert_eq!(ip[8], 63, "TTL must be decremented from 64 to 63");
                    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                    let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                    let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                    let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                    assert_eq!(&ip[28..20 + udp_len], b"PING-MASQUE-H2");

                    let reply = build_ipv4_udp_packet(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        b"PONG-MASQUE-H2",
                        9,
                    )
                    .unwrap();
                    let cap = encode_h2_datagram_capsule(&reply, false);
                    send.send_data(Bytes::from(cap), false).await_or_send_ok();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            srv_driver.abort();
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "warp-h2-test",
                "endpoint_h2_v4": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "private_key": cli_b64,
                "endpoint_pub_key": spki_pem,
                "ipv4": "172.16.0.2"
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-MASQUE-H2", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE H2 echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-MASQUE-H2");
        assert_eq!(from, target);
        srv_task.await.unwrap();
        assert!(
            mtls_cert_ok.load(std::sync::atomic::Ordering::SeqCst),
            "server must verify client mTLS P-256 self-signed certificate"
        );
        assert!(
            mtls_sig_ok.load(std::sync::atomic::Ordering::SeqCst),
            "server must verify client TLS 1.3 CertificateVerify signature"
        );
    }

    #[tokio::test]
    async fn masque_h2_rfc9484_extended_connect_and_context_id_echo() {
        use tokio::net::TcpListener;

        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 33;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            // Simulate non-zero RTT delay before server sends SETTINGS_ENABLE_CONNECT_PROTOCOL=1
            tokio::time::sleep(Duration::from_millis(25)).await;
            let mut h2_srv = h2::server::Builder::new()
                .enable_connect_protocol()
                .handshake(tls)
                .await
                .unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            assert_eq!(req.uri().scheme_str(), Some("https"));
            assert_eq!(req.uri().path(), "/masque/ip");
            let proto = req
                .extensions()
                .get::<h2::ext::Protocol>()
                .expect("RFC 9484 Extended CONNECT must carry :protocol");
            assert_eq!(proto.as_str(), "connect-ip");
            assert_eq!(req.headers().get("capsule-protocol").unwrap(), "?1");

            let resp = http::Response::builder()
                .status(200)
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut recv = req.into_body();
            let mut buf = BytesMut::new();
            let srv_driver = tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });

            while let Some(Ok(chunk)) = recv.data().await {
                let _ = recv.flow_control().release_capacity(chunk.len());
                buf.extend_from_slice(&chunk);
                if let Some((CAPSULE_DATAGRAM, payload)) = try_pop_capsule(&mut buf).unwrap() {
                    // RFC 9484 H2 capsule MUST carry leading Context ID = 0x00
                    assert_eq!(
                        payload[0], 0x00,
                        "RFC 9484 capsule must start with context ID 0"
                    );
                    let ip = &payload[1..];
                    assert_eq!(ip[8], 63);
                    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                    let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                    let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                    let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                    assert_eq!(&ip[28..20 + udp_len], b"PING-RFC9484");

                    let reply = build_ipv4_udp_packet(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        b"PONG-RFC9484",
                        12,
                    )
                    .unwrap();
                    let cap = encode_h2_datagram_capsule(&reply, true);
                    send.send_data(Bytes::from(cap), false).await_or_send_ok();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            srv_driver.abort();
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "rfc9484-h2-test",
                "server": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "connect_uri": "Https://masque.example.test/masque/ip",
                "tls": { "enabled": true, "insecure": true },
                "address": ["10.99.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-RFC9484", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("RFC 9484 H2 echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-RFC9484");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn masque_network_change_notification_has_no_lost_wakeups() {
        let cfg_json = r#"{"endpoints":[{"type":"masque","tag":"m-wan","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        // 1. Trigger BEFORE awaiting wait_for_network_change -> returns immediately with new epoch
        ob.on_network_change();
        let ep1 = tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_network_change(&ob.cfg, 0),
        )
        .await
        .expect("pre-triggered network change must not be lost");
        assert_eq!(ep1, 1);

        // 2. Trigger WHILE awaiting -> wakes immediately
        let cfg_arc = Arc::clone(&ob.cfg);
        let waiter = tokio::spawn(async move { wait_for_network_change(&cfg_arc, ep1).await });
        tokio::task::yield_now().await;
        ob.on_network_change();
        let ep2 = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("concurrent network change must wake waiter")
            .unwrap();
        assert_eq!(ep2, 2);
    }

    #[test]
    fn masque_swap_endpoint_switches_transport_sni_and_wakes_supervisor() {
        let cfg_json = r#"{"endpoints":[{"type":"masque","tag":"warp-m","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        assert_eq!(ob.kind(), "MASQUE-H3");

        // Reject missing port, bad host chars, invalid SNI, or invalid transport without mutating epoch
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "evil\nlog:443".into(),
                ..Default::default()
            })
            .is_err()
        );
        for bad_bracket in ["]:443", "]]:8443", "foo[bar]:443", "example.com]:443"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: bad_bracket.into(),
                    ..Default::default()
                })
                .is_err(),
                "expected malformed bracketed endpoint '{bad_bracket}' to be rejected"
            );
        }
        for bad_sni in ["yandex.ru:443", "bad..host", "пример.рф", "foo?bar"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:443".into(),
                    sni: Some(bad_sni.into()),
                    ..Default::default()
                })
                .is_err(),
                "expected SNI '{bad_sni}' to be rejected"
            );
        }
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:443".into(),
                transport: Some("h9".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(ob.cfg.net_epoch.load(Ordering::Acquire), 0);

        // Detour-backed MASQUE-H2 rejects swap to HTTP/3
        let detour_ob = MasqueOutbound::from_endpoint(
            &awgm_proto::Config::from_json_str(
                r#"{"endpoints":[{"type":"masque","tag":"warp-detour","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h2"}]}"#,
            )
            .unwrap()
            .endpoints[0],
            DialOptions {
                detour: Some(crate::direct::DetourTarget {
                    tag: "direct".into(),
                    registry: Arc::new(StdRwLock::new(std::collections::HashMap::new())),
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            detour_ob
                .swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:443".into(),
                    transport: Some("h3".into()),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            detour_ob
                .swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:8443".into(),
                    transport: Some("h2".into()),
                    sni: Some("yandex.ru".into()),
                    ..Default::default()
                })
                .is_ok()
        );

        // Hot-swap H3 -> H2 with new IP, port, and spoofed SNI
        let res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:8443".into(),
                sni: Some("yandex.ru".into()),
                transport: Some("http2".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.tag, "warp-m");
        assert_eq!(res.kind, "MASQUE-H2");
        assert_eq!(res.endpoint, "162.159.198.2:8443");
        assert_eq!(res.sni.as_deref(), Some("yandex.ru"));
        assert_eq!(res.transport.as_deref(), Some("h2"));
        assert_eq!(ob.kind(), "MASQUE-H2");
        assert_eq!(ob.cfg.net_epoch.load(Ordering::Acquire), 1);

        let cur = ob.cfg.current_target();
        assert_eq!(cur.server.to_string(), "162.159.198.2:8443");
        assert_eq!(cur.sni, "yandex.ru");
        assert!(cur.use_h2);
    }

    #[tokio::test]
    async fn masque_h2_live_swap_endpoint_switches_server_without_dropping_stack() {
        use tokio::net::TcpListener;

        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 44;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let spawn_h2_echo = |listener: TcpListener,
                             acceptor: tokio_rustls::TlsAcceptor,
                             expected_sni: &'static str,
                             expected_ping: &'static [u8],
                             reply_pong: &'static [u8]| {
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                assert_eq!(tls.get_ref().1.server_name(), Some(expected_sni));
                let mut h2_srv = h2::server::Builder::new()
                    .enable_connect_protocol()
                    .handshake(tls)
                    .await
                    .unwrap();
                let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                let resp = http::Response::builder()
                    .status(200)
                    .header("capsule-protocol", "?1")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                let mut recv = req.into_body();
                let mut buf = BytesMut::new();
                let srv_driver =
                    tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });
                while let Some(Ok(chunk)) = recv.data().await {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    buf.extend_from_slice(&chunk);
                    if let Some((CAPSULE_DATAGRAM, payload)) = try_pop_capsule(&mut buf).unwrap() {
                        let ip = &payload[1..];
                        let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                        let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                        let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                        let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                        let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                        assert_eq!(&ip[28..20 + udp_len], expected_ping);
                        let reply = build_ipv4_udp_packet(
                            dst_ip, dst_port, src_ip, src_port, reply_pong, 12,
                        )
                        .unwrap();
                        let cap = encode_h2_datagram_capsule(&reply, true);
                        send.send_data(Bytes::from(cap), false).await_or_send_ok();
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
                srv_driver.abort();
            })
        };

        let srv_a = spawn_h2_echo(
            listener_a,
            acceptor.clone(),
            "alpha.example.test",
            b"PING-M-A",
            b"PONG-M-A",
        );
        let srv_b = spawn_h2_echo(
            listener_b,
            acceptor,
            "beta.example.test",
            b"PING-M-B",
            b"PONG-M-B",
        );

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "masque-live-swap",
                "server": "127.0.0.1",
                "server_port": addr_a.port(),
                "transport": "h2",
                "connect_uri": "https://alpha.example.test/masque/ip",
                "tls": { "enabled": true, "server_name": "alpha.example.test", "insecure": true },
                "address": ["10.97.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-M-A", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE server A echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-M-A");
        srv_a.await.unwrap();

        // Live hot-swap to server B with a different SNI on the SAME VirtualIpStack UDP socket!
        let swapped = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: addr_b.to_string(),
                sni: Some("beta.example.test".into()),
                transport: Some("h2".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(swapped.sni.as_deref(), Some("beta.example.test"));

        tokio::time::sleep(Duration::from_millis(80)).await;
        udp.send_to(b"PING-M-B", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE server B echo after live swap timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-M-B");
        srv_b.await.unwrap();
    }

    #[test]
    fn builds_valid_pmtud_icmp_for_oversized_h3_packets() {
        let mut v4 = vec![0u8; 60];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&60u16.to_be_bytes());
        v4[8] = 64;
        v4[9] = 6; // TCP
        v4[12..16].copy_from_slice(&[172, 16, 0, 2]);
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let icmp4 = build_pmtud_icmp_for_oversized(&v4, 1220).unwrap();
        assert_eq!(icmp4[0], 0x45);
        assert_eq!(icmp4[9], 1);
        assert_eq!(&icmp4[12..16], &[1, 1, 1, 1]);
        assert_eq!(&icmp4[16..20], &[172, 16, 0, 2]);
        assert_eq!(icmp4[20], 3); // Dest Unreachable
        assert_eq!(icmp4[21], 4); // Frag Needed
        assert_eq!(u16::from_be_bytes([icmp4[26], icmp4[27]]), 1220);
        assert_eq!(ip_checksum_ones_complement(&icmp4[..20]), 0);
        assert_eq!(ip_checksum_ones_complement(&icmp4[20..]), 0);
    }

    #[test]
    fn from_endpoint_clamps_keepalive_and_h2_initial_packet_size_mtu() {
        let mut ep = EndpointConfig {
            tag: "masque-clamp".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            transport: Some("h2".to_string()),
            keepalive: Some("18446744073709551615s".to_string()),
            initial_packet_size: Some(1280),
            mtu: Some(1408),
            ..EndpointConfig::default()
        };
        let ob = MasqueOutbound::from_endpoint(&ep, DialOptions::default()).unwrap();
        assert_eq!(ob.cfg.keepalive, Duration::from_secs(3600));
        // Even when starting on H2, no detour means live swap to H3 is allowed, so MTU is clamped.
        assert_eq!(ob.cfg.mtu, 1200);

        // Sub-second non-zero keepalive must clamp up to 1s (never 0 or panic on interval).
        ep.keepalive = Some("10ms".to_string());
        let ob_min = MasqueOutbound::from_endpoint(&ep, DialOptions::default()).unwrap();
        assert_eq!(ob_min.cfg.keepalive, Duration::from_secs(1));

        // Explicit 0s disables keepalive.
        ep.keepalive = Some("0s".to_string());
        let ob_zero = MasqueOutbound::from_endpoint(&ep, DialOptions::default()).unwrap();
        assert!(ob_zero.cfg.keepalive.is_zero());

        // Empty tls.ech.config_path must fail instead of falling back to dynamic DNS ECH lookup.
        let tmp_dir = std::env::temp_dir();
        let empty_ech_path = tmp_dir.join(format!("awgm_empty_ech_{}.txt", std::process::id()));
        std::fs::write(&empty_ech_path, "   \n\t  ").unwrap();
        let mut ep_ech = ep.clone();
        ep_ech.tls = Some(TlsConfig {
            enabled: true,
            ech: Some(awgm_proto::config::EchConfig {
                enabled: true,
                config_path: Some(empty_ech_path.to_string_lossy().into_owned()),
                ..awgm_proto::config::EchConfig::default()
            }),
            ..TlsConfig::default()
        });
        let err = MasqueOutbound::from_endpoint(&ep_ech, DialOptions::default())
            .err()
            .expect("empty tls.ech.config_path must fail");
        assert!(err.to_string().contains("is empty"));
        let _ = std::fs::remove_file(&empty_ech_path);

        // Corrupt non-empty tls.certificate_path must fail even when inline tls.certificate is valid.
        let bad_ca_path = tmp_dir.join(format!("awgm_bad_ca_{}.pem", std::process::id()));
        std::fs::write(&bad_ca_path, "not a pem certificate").unwrap();
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 33;
        let sk = P256SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let cert_der = awgm_crypto::tls::generate_self_signed_p256_cert(&sk).unwrap();
        let good_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(cert_der.as_ref())
        );
        let mut ep_ca = ep;
        ep_ca.tls = Some(TlsConfig {
            enabled: true,
            certificate: awgm_proto::config::StringOrVec(vec![good_pem]),
            certificate_path: Some(bad_ca_path.to_string_lossy().into_owned()),
            ..TlsConfig::default()
        });
        let err = MasqueOutbound::from_endpoint(&ep_ca, DialOptions::default())
            .err()
            .expect("corrupt tls.certificate_path must fail even with valid inline cert");
        assert!(err.to_string().contains("no usable X.509 CA certificates"));

        // PEM-framed invalid DER in tls.certificate_path must also fail alongside valid inline cert.
        std::fs::write(
            &bad_ca_path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = MasqueOutbound::from_endpoint(&ep_ca, DialOptions::default())
            .err()
            .expect("PEM-framed invalid DER in tls.certificate_path must fail");
        assert!(err.to_string().contains("no usable X.509 CA certificates"));
        let _ = std::fs::remove_file(&bad_ca_path);
    }

    #[test]
    fn masque_flow_router_pins_5tuple_icmp_and_bounded_v4_v6_fragments() {
        let mut router = MasqueFlowRouter::with_seed(0x1234_5678_9abc_def0);
        let t0 = Instant::now();

        // 1. Same IPv4 TCP/UDP 5-tuple stays pinned across packets; different ports spread
        let udp_a1 = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 16, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            b"pkt1",
            1,
        )
        .unwrap();
        let udp_a2 = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 16, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            b"pkt2-longer",
            2,
        )
        .unwrap();
        let slot_a1 = router.route_packet(&udp_a1, 4, t0).unwrap();
        let slot_a2 = router.route_packet(&udp_a2, 4, t0).unwrap();
        assert_eq!(slot_a1, slot_a2);

        let mut seen_slots = std::collections::HashSet::new();
        for sport in 40_000u16..40_064u16 {
            let p = build_ipv4_udp_packet(
                Ipv4Addr::new(172, 16, 0, 2),
                sport,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                b"spread",
                sport,
            )
            .unwrap();
            seen_slots.insert(router.route_packet(&p, 4, t0).unwrap());
        }
        assert_eq!(
            seen_slots.len(),
            4,
            "flows should distribute across all 4 slots"
        );

        // 2. ICMPv4 Echo ID pinning
        let build_icmp4 = |echo_id: u16, seq: u16| -> Vec<u8> {
            let mut p = vec![0u8; 28];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&28u16.to_be_bytes());
            p[8] = 64;
            p[9] = 1; // ICMP
            p[12..16].copy_from_slice(&[172, 16, 0, 2]);
            p[16..20].copy_from_slice(&[8, 8, 8, 8]);
            p[20] = 8; // Echo Request
            p[24..26].copy_from_slice(&echo_id.to_be_bytes());
            p[26..28].copy_from_slice(&seq.to_be_bytes());
            p
        };
        assert_eq!(
            router.route_packet(&build_icmp4(0x4242, 1), 8, t0),
            router.route_packet(&build_icmp4(0x4242, 2), 8, t0)
        );

        // 3. IPv4 fragment affinity, orphan drop, last-fragment cleanup, and 60s TTL expiry
        let mut v4_frag0 = udp_a1.clone();
        v4_frag0[4..6].copy_from_slice(&0x7777u16.to_be_bytes());
        v4_frag0[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, off=0
        let mut v4_frag1 = v4_frag0.clone();
        v4_frag1[6..8].copy_from_slice(&0x2001u16.to_be_bytes()); // MF=1, off=1 (8 bytes)
        let mut v4_frag2 = v4_frag0.clone();
        v4_frag2[6..8].copy_from_slice(&0x0002u16.to_be_bytes()); // MF=0, off=2 (last)

        // Orphan non-initial fragment before initial fragment -> dropped (None)
        assert_eq!(router.route_packet(&v4_frag1, 4, t0), None);
        let fslot = router.route_packet(&v4_frag0, 4, t0).unwrap();
        assert_eq!(fslot, slot_a1);
        assert_eq!(router.route_packet(&v4_frag1, 4, t0), Some(fslot));
        assert_eq!(router.route_packet(&v4_frag2, 4, t0), Some(fslot));
        // Entry cleaned up after final fragment (MF=0)
        assert_eq!(router.route_packet(&v4_frag1, 4, t0), None);

        // TTL expiry (> 60s)
        let fslot_ttl = router.route_packet(&v4_frag0, 4, t0).unwrap();
        assert_eq!(
            router.route_packet(&v4_frag1, 4, t0 + Duration::from_secs(30)),
            Some(fslot_ttl)
        );
        assert_eq!(
            router.route_packet(&v4_frag1, 4, t0 + Duration::from_secs(61)),
            None
        );

        // 4. IPv6 fragment header affinity & orphan drop
        let build_v6_frag = |id: u32, off_units: u16, more: bool, sport: u16| -> Vec<u8> {
            let mut p = vec![0u8; 40 + 8 + 8];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&16u16.to_be_bytes());
            p[6] = 44; // Fragment Header
            p[7] = 64;
            p[8..24].copy_from_slice(&[0xfd, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            p[24..40].copy_from_slice(&[
                0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ]);
            p[40] = 17; // Next Header: UDP
            let off_m = (off_units << 3) | u16::from(more);
            p[42..44].copy_from_slice(&off_m.to_be_bytes());
            p[44..48].copy_from_slice(&id.to_be_bytes());
            p[48..50].copy_from_slice(&sport.to_be_bytes());
            p[50..52].copy_from_slice(&443u16.to_be_bytes());
            p
        };
        let v6_f0 = build_v6_frag(0xdead_beef, 0, true, 51234);
        let v6_f1 = build_v6_frag(0xdead_beef, 1, false, 0);
        assert_eq!(router.route_packet(&v6_f1, 4, t0), None);
        let v6_slot = router.route_packet(&v6_f0, 4, t0).unwrap();
        assert_eq!(router.route_packet(&v6_f1, 4, t0), Some(v6_slot));
        assert_eq!(router.route_packet(&v6_f1, 4, t0), None);

        // 5. Fragment table strictly bounded to FRAG_TABLE_MAX_ENTRIES (1024)
        for id in 0u16..1500u16 {
            let mut f = v4_frag0.clone();
            f[4..6].copy_from_slice(&id.to_be_bytes());
            let _ = router.route_packet(&f, 4, t0);
        }
        assert!(router.frags.len() <= FRAG_TABLE_MAX_ENTRIES);
        assert!(router.frag_order.len() <= FRAG_TABLE_MAX_ENTRIES * 2);
    }

    #[test]
    fn masque_connections_memory_budget_and_validation() {
        let (dg1, cw1, sw1) = h3_connection_memory_budget(1);
        assert_eq!(dg1, MASQUE_H3_TOTAL_DG_BUF_BYTES);
        assert_eq!(cw1, MASQUE_H3_TOTAL_CONN_RECV_WIN);
        assert_eq!(sw1, MASQUE_H3_TOTAL_STREAM_RECV_WIN);

        let (dg4, cw4, sw4) = h3_connection_memory_budget(4);
        assert_eq!(dg4, MASQUE_H3_TOTAL_DG_BUF_BYTES / 5);
        assert_eq!(cw4, MASQUE_H3_TOTAL_CONN_RECV_WIN / 5);
        assert_eq!(sw4, MASQUE_H3_TOTAL_STREAM_RECV_WIN / 5);

        // Clamped at minimums for max connections (8 -> divisor 9)
        let (dg8, cw8, sw8) = h3_connection_memory_budget(8);
        assert!(dg8 >= MASQUE_H3_MIN_DG_BUF_BYTES);
        assert!(cw8 >= MASQUE_H3_MIN_RECV_WIN * 2);
        assert!(sw8 >= MASQUE_H3_MIN_RECV_WIN);

        // Direct from_endpoint validation rejects 0 and 9
        let mut ep = EndpointConfig {
            tag: "m-conn".to_string(),
            endpoint_type: "masque".to_string(),
            server: Some("162.159.198.1".to_string()),
            server_port: Some(443),
            masque_connections: Some(0),
            ..EndpointConfig::default()
        };
        assert!(MasqueOutbound::from_endpoint(&ep, DialOptions::default()).is_err());
        ep.masque_connections = Some(9);
        assert!(MasqueOutbound::from_endpoint(&ep, DialOptions::default()).is_err());
        ep.masque_connections = Some(4);
        let ob = MasqueOutbound::from_endpoint(&ep, DialOptions::default()).unwrap();
        assert_eq!(ob.cfg.masque_connections, 4);
    }

    #[tokio::test]
    async fn masque_h2_parallel_multiplexing_roundtrips_across_two_sessions() {
        use tokio::net::TcpListener;

        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 55;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_conns = Arc::new(AtomicU32::new(0));
        let accepted_c = Arc::clone(&accepted_conns);

        let srv_task = tokio::spawn(async move {
            let mut conn_tasks = Vec::new();
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                accepted_c.fetch_add(1, Ordering::AcqRel);
                let acc = acceptor.clone();
                conn_tasks.push(tokio::spawn(async move {
                    let tls = acc.accept(tcp).await.unwrap();
                    let mut h2_srv = h2::server::Builder::new()
                        .enable_connect_protocol()
                        .handshake(tls)
                        .await
                        .unwrap();
                    let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                    let resp = http::Response::builder()
                        .status(200)
                        .header("capsule-protocol", "?1")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    let mut recv = req.into_body();
                    let srv_driver =
                        tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });
                    let mut buf = BytesMut::new();
                    while let Some(Ok(chunk)) = recv.data().await {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        buf.extend_from_slice(&chunk);
                        while let Some((CAPSULE_DATAGRAM, payload)) =
                            try_pop_capsule(&mut buf).unwrap()
                        {
                            let ip = &payload[1..];
                            let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                            let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                            let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                            let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                            let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                            let msg = &ip[28..20 + udp_len];
                            let reply =
                                build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, msg, 19)
                                    .unwrap();
                            let cap = encode_h2_datagram_capsule(&reply, true);
                            send.send_data(Bytes::from(cap), false).await_or_send_ok();
                        }
                    }
                    srv_driver.abort();
                }));
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
            for h in conn_tasks {
                h.abort();
            }
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "masque-multi-h2",
                "server": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "masque_connections": 2,
                "connect_uri": "https://multi.example.test/masque/ip",
                "tls": { "enabled": true, "insecure": true },
                "address": ["10.98.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-MULTI-1", &target).await.unwrap();
        let mut out = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("multi-MASQUE reply 1 timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PING-MULTI-1");

        // Wait briefly for both parallel H2 connections to complete handshake
        tokio::time::timeout(Duration::from_secs(3), async {
            while accepted_conns.load(Ordering::Acquire) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both parallel MASQUE sessions must establish");
        assert_eq!(accepted_conns.load(Ordering::Acquire), 2);

        // Second flow (different destination port) also roundtrips cleanly
        let target2 = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353));
        udp.send_to(b"PING-MULTI-2", &target2).await.unwrap();
        let (n2, from2) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("multi-MASQUE reply 2 timed out")
            .unwrap();
        assert_eq!(&out[..n2], b"PING-MULTI-2");
        assert_eq!(from2, target2);

        drop(udp);
        drop(ob);
        srv_task.await.unwrap();
    }

    #[test]
    fn flow_router_fragment_failover_sticks_to_dispatched_slot_after_recovery() {
        let mut router = MasqueFlowRouter::new();
        let now = Instant::now();
        let mut frag0 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            b"frag-part-0",
            0x4321,
        )
        .unwrap();
        // Set MF=1, offset=0
        frag0[6] = 0x20;
        frag0[7] = 0x00;

        // Discover preferred slot when all members are healthy
        let mut probe_router = MasqueFlowRouter::with_seed(router.seed);
        let preferred = probe_router.route_packet(&frag0, 3, now).unwrap();

        // Dispatch frag0 while `preferred` is unhealthy -> fails over to `chosen != preferred`
        let chosen = router
            .route_packet_with_health(&frag0, 3, now, |idx| idx != preferred)
            .unwrap();
        assert_ne!(chosen, preferred);

        // Now `preferred` recovers before frag1 arrives -> frag1 MUST stay pinned to `chosen`
        let mut frag1 = frag0.clone();
        frag1[6] = 0x00;
        frag1[7] = 0x04; // MF=0, offset=4 (32 bytes)
        let follow = router
            .route_packet_with_health(&frag1, 3, now, |_| true)
            .unwrap();
        assert_eq!(follow, chosen);
    }

    #[tokio::test]
    async fn parallel_masque_worker_automatically_reconnects_after_single_member_drop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 57;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let cert_der = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert_der],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls));

        let accepted_conns = Arc::new(AtomicU32::new(0));
        let accepted_srv = Arc::clone(&accepted_conns);
        let srv_task = tokio::spawn(async move {
            let mut conn_tasks = Vec::new();
            for conn_num in 0..3 {
                let Ok(Ok((tcp, _))) =
                    tokio::time::timeout(Duration::from_secs(6), listener.accept()).await
                else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::AcqRel);
                let acc = acceptor.clone();
                conn_tasks.push(tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut h2_srv) = h2::server::Builder::new()
                        .enable_connect_protocol()
                        .handshake(tls)
                        .await
                    else {
                        return;
                    };
                    let Some(Ok((req, mut respond))) = h2_srv.accept().await else {
                        return;
                    };
                    let resp = http::Response::builder()
                        .status(200)
                        .header("capsule-protocol", "?1")
                        .body(())
                        .unwrap();
                    let Ok(mut send) = respond.send_response(resp, false) else {
                        return;
                    };
                    // Drop the very first connection immediately after handshake while sibling stays healthy!
                    if conn_num == 0 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        drop(send);
                        drop(req);
                        drop(h2_srv);
                        return;
                    }
                    let mut recv = req.into_body();
                    let srv_driver =
                        tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });
                    let mut buf = BytesMut::new();
                    while let Some(Ok(chunk)) = recv.data().await {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        buf.extend_from_slice(&chunk);
                        while let Some((CAPSULE_DATAGRAM, payload)) =
                            try_pop_capsule(&mut buf).unwrap()
                        {
                            let ip = &payload[1..];
                            let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                            let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                            let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                            let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                            let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                            let msg = &ip[28..20 + udp_len];
                            let reply =
                                build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, msg, 19)
                                    .unwrap();
                            let cap = encode_h2_datagram_capsule(&reply, true);
                            let _ = send.send_data(Bytes::from(cap), false);
                        }
                    }
                    srv_driver.abort();
                }));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            for h in conn_tasks {
                h.abort();
            }
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "masque-reheal-h2",
                "server": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "masque_connections": 2,
                "connect_uri": "https://reheal.example.test/masque/ip",
                "tls": { "enabled": true, "insecure": true },
                "address": ["10.98.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"WAKE-REHEAL", &target).await.unwrap();

        // Worker #0 drops after 80ms while worker #1 stays healthy; worker #0 MUST self-heal
        // after its 1s backoff without needing any new packets routed to it (accept count -> 3).
        tokio::time::timeout(Duration::from_secs(5), async {
            while accepted_conns.load(Ordering::Acquire) < 3 {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("dropped parallel MASQUE worker must automatically reconnect");
        assert_eq!(accepted_conns.load(Ordering::Acquire), 3);

        drop(udp);
        drop(ob);
        srv_task.await.unwrap();
    }

    #[test]
    fn masque_l4_default_sni_uses_domain_host_and_keeps_cf_sni_for_ip_literal() {
        let domain_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "h3-domain-l4",
                "server": "proxy.example.com",
                "server_port": 443,
                "masque_mode": "l4"
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&domain_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        assert_eq!(ob.inner_cfg().current_target().sni, "proxy.example.com");

        let ip_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "cf-ip-l4",
                "endpoint_v4": "162.159.198.1",
                "endpoint_port": 443,
                "masque_mode": "l4"
            }]
        })
        .to_string();
        let cfg_ip = awgm_proto::Config::from_json_str(&ip_json).unwrap();
        let ob_ip =
            MasqueOutbound::from_endpoint(&cfg_ip.endpoints[0], DialOptions::default()).unwrap();
        assert_eq!(
            ob_ip.inner_cfg().current_target().sni,
            DEFAULT_CF_MASQUE_SNI
        );

        let explicit_sni_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "h3-custom-sni-l4",
                "server": "proxy.example.com",
                "server_port": 443,
                "sni": "edge.example.net",
                "masque_mode": "l4"
            }]
        })
        .to_string();
        let cfg_sni = awgm_proto::Config::from_json_str(&explicit_sni_json).unwrap();
        let ob_sni =
            MasqueOutbound::from_endpoint(&cfg_sni.endpoints[0], DialOptions::default()).unwrap();
        assert_eq!(ob_sni.inner_cfg().current_target().sni, "edge.example.net");
    }

    #[test]
    fn flow_router_same_instant_duplicate_frags_stay_bounded() {
        let mut router = MasqueFlowRouter::with_seed(42);
        let now = Instant::now();
        let key = FragKey::V4 {
            src: [10, 0, 0, 2],
            dst: [1, 1, 1, 1],
            proto: 17,
            id: 0x1234,
        };
        for i in 0..(FRAG_TABLE_MAX_ENTRIES * 5) {
            router.record_frag(key, i % 4, now);
            assert!(
                router.frag_order.len() <= FRAG_TABLE_MAX_ENTRIES * 2 + 1,
                "frag_order grew past bound at iter {i}: {}",
                router.frag_order.len()
            );
        }
        assert_eq!(router.frags.len(), 1);
        assert!(router.frag_order.len() <= FRAG_TABLE_MAX_ENTRIES * 2 + 1);
        assert_eq!(
            router.lookup_frag(key, false, now),
            Some((FRAG_TABLE_MAX_ENTRIES * 5 - 1) % 4)
        );
    }

    #[test]
    fn encode_h3_ip_datagram_slab_reclaims_in_place_and_does_not_pin_jumbo_buffers() {
        let qsid = 0x123u64;
        let mut prefix = Vec::with_capacity(9);
        push_quic_varint(&mut prefix, qsid);
        prefix.push(0x00);

        let mut slab = BytesMut::with_capacity(MASQUE_H3_SEND_SLAB_BYTES);
        let pkt = vec![0x45u8; 1280];

        // 1. Wire-equivalent to encode_h3_ip_datagram.
        let f0 = encode_h3_ip_datagram_slab(&prefix, &pkt, &mut slab);
        assert_eq!(f0.as_ref(), encode_h3_ip_datagram(qsid, &pkt).as_slice());

        // 2. Keeping in-flight slices live while crossing slab boundary must not corrupt earlier slices.
        let mut live = vec![f0];
        for i in 1u8..=60u8 {
            let mut p = vec![0x45u8; 1280];
            p[1] = i;
            live.push(encode_h3_ip_datagram_slab(&prefix, &p, &mut slab));
        }
        for (idx, b) in live.iter().enumerate().skip(1) {
            assert_eq!(b[prefix.len() + 1], idx as u8);
        }
        drop(live);

        // 3. After dropping all live slices, wrapping past capacity reclaims the slab bounded to MASQUE_H3_SEND_SLAB_BYTES.
        for _ in 0..80 {
            let f = encode_h3_ip_datagram_slab(&prefix, &pkt, &mut slab);
            assert_eq!(f.len(), prefix.len() + pkt.len());
        }
        assert!(slab.capacity() <= MASQUE_H3_SEND_SLAB_BYTES);

        // 4. Jumbo frame (> MASQUE_H3_SEND_SLAB_BYTES) uses a one-off allocation and leaves slab untouched & bounded.
        let cap_before = slab.capacity();
        let jumbo = vec![0x60u8; MASQUE_H3_SEND_SLAB_BYTES + 1024];
        let jf = encode_h3_ip_datagram_slab(&prefix, &jumbo, &mut slab);
        assert_eq!(jf.len(), prefix.len() + jumbo.len());
        assert_eq!(&jf[..prefix.len()], prefix.as_slice());
        assert_eq!(slab.capacity(), cap_before);
        drop(jf);
        let after = encode_h3_ip_datagram_slab(&prefix, &pkt, &mut slab);
        assert_eq!(after.len(), prefix.len() + pkt.len());
        assert!(slab.capacity() <= MASQUE_H3_SEND_SLAB_BYTES);
    }

    #[test]
    fn try_pop_capsule_in_place_resets_oversized_empty_buffer() {
        let mut buf = BytesMut::new();
        let payload = vec![0x45u8; 32_768];
        let mut hdr = Vec::new();
        push_quic_varint(&mut hdr, CAPSULE_DATAGRAM);
        push_quic_varint(&mut hdr, payload.len() as u64);
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(&payload);

        let mut got = Vec::new();
        assert!(
            try_pop_capsule_in_place(&mut buf, |ctype, p| {
                assert_eq!(ctype, CAPSULE_DATAGRAM);
                got.extend_from_slice(p);
            })
            .unwrap()
        );
        assert_eq!(got, payload);
        assert!(buf.is_empty());
        assert!(
            !buf.try_reclaim(16_385),
            "drained oversized BytesMut must release its backing allocation (not hide it behind advance())"
        );
    }

    trait SendDataHelper {
        fn await_or_send_ok(self);
    }
    impl SendDataHelper for Result<(), h2::Error> {
        fn await_or_send_ok(self) {
            self.unwrap();
        }
    }
}
