use std::net::Ipv4Addr;

pub const TCPF_FIN: u8 = 0x01;
pub const TCPF_SYN: u8 = 0x02;
pub const TCPF_RST: u8 = 0x04;
pub const TCPF_PSH: u8 = 0x08;
pub const TCPF_ACK: u8 = 0x10;

pub const RBUF_SIZE: usize = 4096;

/// RFC 1071 Internet checksum.
pub fn inet_csum(data: &[u8], init: u32) -> u16 {
    let mut sum = init;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_sum(src: u32, dst: u32, proto: u8, l4_len: usize) -> u32 {
    (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + u32::from(proto) + (l4_len as u32)
}

fn write_ip_hdr(out: &mut [u8], src: u32, dst: u32, id: u16, proto: u8, total: usize) {
    out[..20].fill(0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[4..6].copy_from_slice(&id.to_be_bytes());
    out[6] = 0x40; // DF
    out[8] = 64; // TTL
    out[9] = proto;
    out[12..16].copy_from_slice(&src.to_be_bytes());
    out[16..20].copy_from_slice(&dst.to_be_bytes());
    let csum = inet_csum(&out[..20], 0);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// Build an IPv4 + ICMPv4 Echo Request packet into `out` and return its length.
pub fn build_icmp_echo(
    out: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> usize {
    let total = 20 + 8 + payload.len();
    debug_assert!(out.len() >= total);
    let ic = &mut out[20..total];
    ic[0] = 8; // Echo Request
    ic[1] = 0;
    ic[2] = 0;
    ic[3] = 0;
    ic[4..6].copy_from_slice(&ident.to_be_bytes());
    ic[6..8].copy_from_slice(&seq.to_be_bytes());
    ic[8..].copy_from_slice(payload);
    let csum = inet_csum(ic, 0);
    ic[2..4].copy_from_slice(&csum.to_be_bytes());
    write_ip_hdr(out, u32::from(src), u32::from(dst), ip_id, 1, total);
    total
}

/// Build an IPv4 + ICMPv4 Echo Reply packet (used in mock responders / unit tests).
pub fn build_icmp_echo_reply(
    out: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> usize {
    let total = 20 + 8 + payload.len();
    debug_assert!(out.len() >= total);
    let ic = &mut out[20..total];
    ic[0] = 0; // Echo Reply
    ic[1] = 0;
    ic[2] = 0;
    ic[3] = 0;
    ic[4..6].copy_from_slice(&ident.to_be_bytes());
    ic[6..8].copy_from_slice(&seq.to_be_bytes());
    ic[8..].copy_from_slice(payload);
    let csum = inet_csum(ic, 0);
    ic[2..4].copy_from_slice(&csum.to_be_bytes());
    write_ip_hdr(out, u32::from(src), u32::from(dst), ip_id, 1, total);
    total
}

/// Build an IPv4 + TCP segment into `out` and return its length.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    out: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: u16,
    data: &[u8],
) -> usize {
    let hl = if mss != 0 { 24 } else { 20 };
    let l4 = hl + data.len();
    let total = 20 + l4;
    debug_assert!(out.len() >= total);
    let t = &mut out[20..total];
    t[..hl].fill(0);
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    let ack_val = if (flags & TCPF_ACK) != 0 { ack } else { 0 };
    t[8..12].copy_from_slice(&ack_val.to_be_bytes());
    t[12] = ((hl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&65535u16.to_be_bytes());
    if mss != 0 {
        t[20] = 2;
        t[21] = 4;
        t[22..24].copy_from_slice(&mss.to_be_bytes());
    }
    if !data.is_empty() {
        t[hl..l4].copy_from_slice(data);
    }
    let src_u = u32::from(src);
    let dst_u = u32::from(dst);
    let csum = inet_csum(t, pseudo_sum(src_u, dst_u, 6, l4));
    t[16..18].copy_from_slice(&csum.to_be_bytes());
    write_ip_hdr(out, src_u, dst_u, ip_id, 6, total);
    total
}

#[derive(Debug, Clone, Copy)]
pub struct PktInfo<'a> {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub icmp_type: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub data: &'a [u8],
}

/// Parse and checksum-verify an IPv4 + ICMPv4/TCP packet (matches `pkt_parse` in `netpkt.c`).
pub fn parse_ipv4_packet(pkt: &[u8]) -> Option<PktInfo<'_>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let tot = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if ihl < 20 || tot < ihl || tot > pkt.len() {
        return None;
    }
    if inet_csum(&pkt[..ihl], 0) != 0 {
        return None;
    }
    // Reject fragmented IPv4 packets.
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
        return None;
    }
    let proto = pkt[9];
    let src_u = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst_u = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let src = Ipv4Addr::from(src_u);
    let dst = Ipv4Addr::from(dst_u);
    let l4 = &pkt[ihl..tot];

    if proto == 1 {
        if l4.len() < 8 || inet_csum(l4, 0) != 0 {
            return None;
        }
        return Some(PktInfo {
            proto,
            src,
            dst,
            icmp_type: l4[0],
            icmp_id: u16::from_be_bytes([l4[4], l4[5]]),
            icmp_seq: u16::from_be_bytes([l4[6], l4[7]]),
            sport: 0,
            dport: 0,
            seq: 0,
            ack: 0,
            flags: 0,
            data: &l4[8..],
        });
    }
    if proto == 6 {
        if l4.len() < 20 {
            return None;
        }
        if inet_csum(l4, pseudo_sum(src_u, dst_u, 6, l4.len())) != 0 {
            return None;
        }
        let off = usize::from(l4[12] >> 4) * 4;
        if off < 20 || off > l4.len() {
            return None;
        }
        return Some(PktInfo {
            proto,
            src,
            dst,
            icmp_type: 0,
            icmp_id: 0,
            icmp_seq: 0,
            sport: u16::from_be_bytes([l4[0], l4[1]]),
            dport: u16::from_be_bytes([l4[2], l4[3]]),
            seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
            ack: u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
            flags: l4[13],
            data: &l4[off..],
        });
    }
    None
}

/// Out-of-order TCP payload reassembler bounded to `RBUF_SIZE = 4096` bytes
/// (allocated lazily ONLY when a candidate enters `CS_PROBE`, saving RAM on handshake/ping slots).
pub struct TcpReassembler {
    base_seq: u32,
    buf: Box<[u8]>,
    mark: Box<[u8]>,
    contig: usize,
    fin_seen: bool,
    fin_off: usize,
}

impl TcpReassembler {
    pub fn new(base_seq: u32) -> Self {
        Self {
            base_seq,
            buf: vec![0u8; RBUF_SIZE].into_boxed_slice(),
            mark: vec![0u8; RBUF_SIZE / 8].into_boxed_slice(),
            contig: 0,
            fin_seen: false,
            fin_off: 0,
        }
    }

    /// Record an incoming TCP segment and advance `contig`.
    /// Uses unsigned sequence offsets relative to `base_seq` matching `c-core/warpscout/src/main.c:850-862`
    /// so pre-window and out-of-window segments (including spurious FINs) are ignored.
    pub fn push(&mut self, seq: u32, data: &[u8], fin: bool) {
        let off = seq.wrapping_sub(self.base_seq);
        if off < RBUF_SIZE as u32 {
            let start = off as usize;
            let take = data.len().min(RBUF_SIZE - start);
            for (i, &b) in data[..take].iter().enumerate() {
                let idx = start + i;
                self.buf[idx] = b;
                self.mark[idx >> 3] |= 1u8 << (idx & 7);
            }
            while self.contig < RBUF_SIZE
                && (self.mark[self.contig >> 3] & (1u8 << (self.contig & 7))) != 0
            {
                self.contig += 1;
            }
        }

        if fin && off <= RBUF_SIZE as u32 && data.len() <= RBUF_SIZE - (off as usize) {
            self.fin_seen = true;
            self.fin_off = (off as usize) + data.len();
        }
    }

    pub fn ack_seq(&self) -> u32 {
        let extra = u32::from(self.fin_seen && self.contig >= self.fin_off);
        self.base_seq
            .wrapping_add(self.contig as u32)
            .wrapping_add(extra)
    }

    pub fn contiguous(&self) -> &[u8] {
        &self.buf[..self.contig]
    }

    pub fn is_complete(&self) -> bool {
        (self.fin_seen && self.contig >= self.fin_off) || self.contig >= RBUF_SIZE
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceFields {
    pub colo: String,
    pub loc: String,
    pub warp: String,
}

impl TraceFields {
    pub fn has_all(&self) -> bool {
        !self.colo.is_empty() && !self.loc.is_empty() && !self.warp.is_empty()
    }
}

fn extract_alnum_bytes(val: &[u8], max_len: usize) -> Option<String> {
    let trimmed = val.strip_suffix(b"\r").unwrap_or(val);
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if !trimmed.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    String::from_utf8(trimmed.to_vec()).ok()
}

/// Parse HTTP/1.x `/cdn-cgi/trace` response body matching `parse_trace` in `c-core/warpscout/src/main.c`.
/// Operates directly on raw bytes (never failing on unrelated non-UTF-8 bytes), accepts only
/// `\n`-terminated lines (preventing mid-line truncation on `RBUF_SIZE` or timeout), and
/// accepts only ASCII alphanumeric values (`colo`/`loc` <= 7 chars, `warp` <= 15 chars).
pub fn parse_cf_trace_http(raw: &[u8]) -> Option<TraceFields> {
    if raw.len() < 12 || !raw.starts_with(b"HTTP/1.") {
        return None;
    }
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body = &raw[sep + 4..];
    let mut out = TraceFields::default();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_nl) = body[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let line = &body[pos..pos + rel_nl];
        pos += rel_nl + 1;
        if let Some(v) = line.strip_prefix(b"colo=") {
            if let Some(s) = extract_alnum_bytes(v, 7) {
                out.colo = s;
            }
        } else if let Some(v) = line.strip_prefix(b"loc=") {
            if let Some(s) = extract_alnum_bytes(v, 7) {
                out.loc = s;
            }
        } else if let Some(v) = line.strip_prefix(b"warp=")
            && let Some(s) = extract_alnum_bytes(v, 15)
        {
            out.warp = s;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_parser_handles_non_utf8_and_skips_unterminated_lines() {
        // Exact regression from c-core/warpscout/tests/test_main.c (`test_trace_alphabet`)
        let raw = b"HTTP/1.1 200 OK\r\n\r\ncolo=FR\xc3\nloc=D\"E\nwarp=off\n";
        let parsed = parse_cf_trace_http(raw).unwrap();
        assert_eq!(parsed.colo, "");
        assert_eq!(parsed.loc, "");
        assert_eq!(parsed.warp, "off");

        // Unterminated trailing line (e.g. cut off at RBUF_SIZE or mid-segment) must NOT be accepted
        let truncated = b"HTTP/1.1 200 OK\r\n\r\nloc=DE\ncolo=FR";
        let parsed_trunc = parse_cf_trace_http(truncated).unwrap();
        assert_eq!(parsed_trunc.loc, "DE");
        assert_eq!(parsed_trunc.colo, "");
    }

    #[test]
    fn reassembler_rejects_pre_window_and_out_of_window_fins_and_handles_wraparound() {
        // Exact regression from c-core/warpscout/tests/test_main.c (`test_trace_fin`)
        let base = 10_000u32;
        let mut r = TcpReassembler::new(base);
        r.push(base.wrapping_sub(16), &[b'x'; 16], true);
        assert!(!r.is_complete());
        assert_eq!(r.ack_seq(), base);

        // Far-future out-of-window FIN must be ignored
        r.push(base.wrapping_add(1_000_000), &[], true);
        assert!(!r.is_complete());
        assert_eq!(r.ack_seq(), base);

        // u32::MAX wraparound out-of-order reassembly
        let wrap_base = u32::MAX - 3;
        let mut rw = TcpReassembler::new(wrap_base);
        rw.push(wrap_base.wrapping_add(5), b"world", true);
        assert!(!rw.is_complete());
        rw.push(wrap_base, b"hello", false);
        assert!(rw.is_complete());
        assert_eq!(rw.contiguous(), b"helloworld");
        assert_eq!(rw.ack_seq(), wrap_base.wrapping_add(11));
    }

    #[test]
    fn ipv4_parser_rejects_fragmented_packets_and_bad_checksums() {
        let mut pkt = [0u8; 64];
        let n = build_icmp_echo(
            &mut pkt,
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1,
            42,
            1,
            b"ping",
        );
        assert!(parse_ipv4_packet(&pkt[..n]).is_some());

        // Set MF flag (bit 13 = 0x2000) and recompute IPv4 header checksum
        let mut frag = pkt;
        frag[6] |= 0x20;
        frag[10] = 0;
        frag[11] = 0;
        let csum = inet_csum(&frag[..20], 0);
        frag[10..12].copy_from_slice(&csum.to_be_bytes());
        assert!(parse_ipv4_packet(&frag[..n]).is_none());
    }
}
