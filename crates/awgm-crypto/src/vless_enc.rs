use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use ml_kem::kem::{Decapsulate, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

type Ctr = ctr::Ctr128BE<aes::Aes256>;

const MAX_NONCE: [u8; 12] = [0xff; 12];
const PFS_LEN: usize = 18 + 1184 + 32 + 16;

fn derive(ctx: &[u8], key: &[u8]) -> [u8; 32] {
    // SAFETY: blake3 only reads the context through `as_bytes`; the peer derives
    // from the same raw bytes, which are not UTF-8 in general.
    let ctx = unsafe { std::str::from_utf8_unchecked(ctx) };
    blake3::derive_key(ctx, key)
}

fn new_ctr(key: &[u8], iv: &[u8]) -> Ctr {
    let k = blake3::derive_key("VLESS", key);
    Ctr::new(
        &k.into(),
        aes::cipher::generic_array::GenericArray::from_slice(iv),
    )
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

enum Cipher {
    Gcm(Box<Aes256Gcm>),
    Cha(Box<ChaCha20Poly1305>),
}

struct Aead {
    cipher: Cipher,
    nonce: [u8; 12],
}

impl Aead {
    fn new(ctx: &[u8], key: &[u8], aes: bool) -> Self {
        let k = derive(ctx, key);
        let cipher = if aes {
            Cipher::Gcm(Box::new(Aes256Gcm::new(&k.into())))
        } else {
            Cipher::Cha(Box::new(ChaCha20Poly1305::new(&k.into())))
        };
        Self {
            cipher,
            nonce: [0; 12],
        }
    }

    fn next(&mut self, nonce: Option<[u8; 12]>) -> [u8; 12] {
        nonce.unwrap_or_else(|| {
            for b in self.nonce.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
            self.nonce
        })
    }

    fn seal(&mut self, buf: &mut Vec<u8>, aad: &[u8]) {
        let n = self.next(None);
        let n = aes_gcm::Nonce::from_slice(&n);
        let _ = match &self.cipher {
            Cipher::Gcm(c) => c.encrypt_in_place(n, aad, buf),
            Cipher::Cha(c) => c.encrypt_in_place(n, aad, buf),
        };
    }

    fn open(&mut self, nonce: Option<[u8; 12]>, buf: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.next(nonce);
        let n = aes_gcm::Nonce::from_slice(&n);
        match &self.cipher {
            Cipher::Gcm(c) => c.decrypt_in_place(n, aad, buf),
            Cipher::Cha(c) => c.decrypt_in_place(n, aad, buf),
        }
        .map_err(|_| other("cipher: message authentication failed"))
    }
}

fn header(len: usize) -> [u8; 5] {
    [23, 3, 3, (len >> 8) as u8, len as u8]
}

fn header_len(h: &[u8]) -> usize {
    if h[..3] == [23, 3, 3] {
        (h[3] as usize) << 8 | h[4] as usize
    } else {
        0
    }
}

fn decode_header(h: &[u8]) -> Result<usize, String> {
    let l = header_len(h);
    if !(17..=16640).contains(&l) {
        let bytes: Vec<String> = h[..5].iter().map(u8::to_string).collect();
        return Err(format!("invalid header: [{}]", bytes.join(" ")));
    }
    Ok(l)
}

#[cfg(target_arch = "x86_64")]
fn has_aes() -> bool {
    std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3")
}

#[cfg(target_arch = "aarch64")]
fn has_aes() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn has_aes() -> bool {
    false
}

enum Key {
    X(PublicKey),
    M(Box<EncapsulationKey<MlKem768Params>>),
}

#[derive(Default)]
struct Ticket {
    expire: Option<Instant>,
    pfs: Vec<u8>,
    ticket: Vec<u8>,
}

pub struct Client {
    keys: Vec<(Key, Vec<u8>, [u8; 32])>,
    relays_len: usize,
    xor: u8,
    zero_rtt: bool,
    lens: Vec<[i64; 3]>,
    gaps: Vec<[i64; 3]>,
    ticket: Mutex<Ticket>,
}

fn atoi(s: &str) -> Result<i64, String> {
    s.parse()
        .map_err(|_| format!("strconv.Atoi: parsing {s:?}: invalid syntax"))
}

type Padding = (Vec<[i64; 3]>, Vec<[i64; 3]>);

fn parse_padding(padding: &str) -> Result<Padding, String> {
    let (mut lens, mut gaps) = (Vec::new(), Vec::new());
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[..3].iter().any(|p| p.is_empty()) {
            return Err(format!("invalid padding lenth/gap parameter: {s}"));
        }
        let y = [atoi(x[0])?, atoi(x[1])?, atoi(x[2])?];
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".to_string());
    }
    Ok((lens, gaps))
}

fn rand_between(a: i64, b: i64) -> i64 {
    if a == b {
        return a;
    }
    let (lo, hi) = if a > b { (b, a) } else { (a, b) };
    lo + (OsRng.next_u64() % (hi - lo) as u64) as i64
}

fn create_padding(lens: &[[i64; 3]], gaps: &[[i64; 3]]) -> (usize, Vec<usize>, Vec<Duration>) {
    let default = ([[100, 111, 1111], [50, 0, 3333]], [[75, 0, 111]]);
    let (lens, gaps) = if lens.is_empty() {
        (&default.0[..], &default.1[..])
    } else {
        (lens, gaps)
    };
    let pick = |y: &[i64; 3]| {
        if y[0] >= rand_between(0, 100) {
            rand_between(y[1], y[2]).max(0) as usize
        } else {
            0
        }
    };
    let lens: Vec<usize> = lens.iter().map(pick).collect();
    let gaps = gaps
        .iter()
        .map(|y| Duration::from_millis(pick(y) as u64))
        .collect();
    (lens.iter().sum(), lens, gaps)
}

impl Client {
    pub fn parse(encryption: &str) -> Result<Option<Arc<Self>>, String> {
        if encryption.is_empty() || encryption == "none" {
            return Ok(None);
        }
        let s: Vec<&str> = encryption.split('.').collect();
        if s.len() < 4 || s[0] != "mlkem768x25519plus" {
            return Err(format!("unsupported encryption: {encryption}"));
        }
        let xor = match s[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            m => return Err(format!("unknown encryption mode: {m}")),
        };
        let zero_rtt = match s[2] {
            "1rtt" => false,
            "0rtt" => true,
            r => return Err(format!("unknown encryption rtt: {r}")),
        };
        let mut padding = Vec::new();
        let mut keys = Vec::new();
        for r in &s[3..] {
            if r.len() < 20 {
                padding.push(*r);
                continue;
            }
            let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(r)
                .unwrap_or_default();
            if b.len() != 32 && b.len() != 1184 {
                return Err(format!("invalid encryption key: {r}"));
            }
            keys.push(b);
        }
        if keys.is_empty() {
            return Err("empty nfsPKeysBytes".to_string());
        }
        let mut relays_len = 0;
        let keys = keys
            .into_iter()
            .map(|raw| {
                let key = match <[u8; 32]>::try_from(raw.as_slice()) {
                    Ok(x) => {
                        relays_len += 32 + 32;
                        Key::X(PublicKey::from(x))
                    }
                    Err(_) => {
                        relays_len += 1088 + 32;
                        let ek: &ml_kem::Encoded<EncapsulationKey<MlKem768Params>> = raw
                            .as_slice()
                            .try_into()
                            .map_err(|_| "mlkem: invalid encapsulation key".to_string())?;
                        Key::M(Box::new(EncapsulationKey::from_bytes(ek)))
                    }
                };
                let hash = *blake3::hash(&raw).as_bytes();
                Ok((key, raw, hash))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let (lens, gaps) = parse_padding(&padding.join("."))?;
        Ok(Some(Arc::new(Self {
            keys,
            relays_len: relays_len - 32,
            xor,
            zero_rtt,
            lens,
            gaps,
            ticket: Mutex::new(Ticket::default()),
        })))
    }

    fn ticket(&self) -> std::sync::MutexGuard<'_, Ticket> {
        self.ticket.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        mut conn: S,
    ) -> io::Result<EncStream<S>> {
        let aes = has_aes();
        let ivr = 16 + self.relays_len;
        let (plen, mut lens, gaps) = create_padding(&self.lens, &self.gaps);
        let mut hello = vec![0u8; ivr + PFS_LEN + plen];
        OsRng.fill_bytes(&mut hello[..16]);
        let iv = hello[..16].to_vec();
        let mut off = 16;
        let mut nfs_key = Vec::new();
        let mut last: Option<Ctr> = None;
        for (j, (key, raw, _)) in self.keys.iter().enumerate() {
            let index = match key {
                Key::X(pk) => {
                    let eph = StaticSecret::random_from_rng(OsRng);
                    hello[off..off + 32].copy_from_slice(PublicKey::from(&eph).as_bytes());
                    let ss = eph.diffie_hellman(pk);
                    if !ss.was_contributory() {
                        return Err(other(
                            "crypto/ecdh: bad X25519 remote ECDH input: low order point",
                        ));
                    }
                    nfs_key = ss.to_bytes().to_vec();
                    32
                }
                Key::M(ek) => {
                    let (ct, ss) = ek
                        .encapsulate(&mut OsRng)
                        .map_err(|_| other("mlkem: encapsulation failed"))?;
                    hello[off..off + 1088].copy_from_slice(&ct);
                    nfs_key = ss.to_vec();
                    1088
                }
            };
            if self.xor > 0 {
                new_ctr(raw, &iv).apply_keystream(&mut hello[off..off + index]);
            }
            if let Some(c) = &mut last {
                c.apply_keystream(&mut hello[off..off + 32]);
            }
            let Some((_, _, next)) = self.keys.get(j + 1) else {
                break;
            };
            let mut c = new_ctr(&nfs_key, &iv);
            hello[off + index..off + index + 32].copy_from_slice(next);
            c.apply_keystream(&mut hello[off + index..off + index + 32]);
            last = Some(c);
            off += index + 32;
        }
        let mut nfs = Aead::new(&iv, &nfs_key, aes);

        if self.zero_rtt {
            let t = self.ticket();
            if t.expire.is_some_and(|e| Instant::now() < e) {
                let united = [t.pfs.as_slice(), &nfs_key].concat();
                let mut len = vec![0, 32];
                nfs.seal(&mut len, &[]);
                let mut ticket = t.ticket.clone();
                nfs.seal(&mut ticket, &[]);
                drop(t);
                hello.truncate(ivr);
                hello.extend_from_slice(&len);
                hello.extend_from_slice(&ticket);
                let aead = Aead::new(&ticket, &united, aes);
                let xor =
                    (self.xor == 2).then(|| Xor::new(new_ctr(&united, &iv), None, hello.len(), 16));
                let mut s = EncStream::new(conn, aes, united, aead, None, xor);
                s.pre = Some(hello);
                s.client = Some(Arc::clone(self));
                return Ok(s);
            }
        }

        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let xs = StaticSecret::random_from_rng(OsRng);
        let mut pfs_pub = ek.as_bytes().to_vec();
        pfs_pub.extend_from_slice(PublicKey::from(&xs).as_bytes());
        let mut len = ((PFS_LEN - 18) as u16).to_be_bytes().to_vec();
        nfs.seal(&mut len, &[]);
        let mut sealed = pfs_pub.clone();
        nfs.seal(&mut sealed, &[]);
        hello[ivr..ivr + 18].copy_from_slice(&len);
        hello[ivr + 18..ivr + PFS_LEN].copy_from_slice(&sealed);
        let p0 = ivr + PFS_LEN;
        let mut len = ((plen - 18) as u16).to_be_bytes().to_vec();
        nfs.seal(&mut len, &[]);
        let mut pad = vec![0u8; plen - 18 - 16];
        nfs.seal(&mut pad, &[]);
        hello[p0..p0 + 18].copy_from_slice(&len);
        hello[p0 + 18..].copy_from_slice(&pad);

        lens[0] += p0;
        let mut rest = hello.as_slice();
        for (i, l) in lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&rest[..*l]).await?;
                conn.flush().await?;
                rest = &rest[*l..];
            }
            if let Some(g) = gaps.get(i).filter(|g| !g.is_zero()) {
                tokio::time::sleep(*g).await;
            }
        }

        let mut peer_pfs = vec![0u8; 1088 + 32 + 16];
        conn.read_exact(&mut peer_pfs).await?;
        nfs.open(Some(MAX_NONCE), &mut peer_pfs, &[])?;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&peer_pfs[..1088])
            .map_err(|_| other("mlkem: invalid ciphertext"))?;
        let mk = dk
            .decapsulate(&ct)
            .map_err(|_| other("mlkem: decapsulation failed"))?;
        let peer_x: [u8; 32] = peer_pfs[1088..1120]
            .try_into()
            .map_err(|_| other("short peer key"))?;
        let xss = xs.diffie_hellman(&PublicKey::from(peer_x));
        if !xss.was_contributory() {
            return Err(other(
                "crypto/ecdh: bad X25519 remote ECDH input: low order point",
            ));
        }
        let pfs = [mk.as_slice(), xss.as_bytes()].concat();
        let united = [pfs.as_slice(), &nfs_key].concat();
        let aead = Aead::new(&pfs_pub, &united, aes);
        let mut peer = Aead::new(&peer_pfs, &united, aes);

        let mut ticket = vec![0u8; 32];
        conn.read_exact(&mut ticket).await?;
        peer.open(None, &mut ticket, &[])?;
        let seconds = u16::from_be_bytes([ticket[0], ticket[1]]);
        if self.zero_rtt && seconds > 0 {
            let mut t = self.ticket();
            t.expire = Some(Instant::now() + Duration::from_secs(seconds.into()));
            t.pfs = pfs;
            t.ticket = ticket.clone();
        }

        let mut len = vec![0u8; 18];
        conn.read_exact(&mut len).await?;
        peer.open(None, &mut len, &[])?;
        let length = u16::from_be_bytes([len[0], len[1]]) as usize;
        let xor = (self.xor == 2).then(|| {
            Xor::new(
                new_ctr(&united, &iv),
                Some(new_ctr(&united, &ticket)),
                0,
                length,
            )
        });
        let mut s = EncStream::new(conn, aes, united, aead, Some(peer), xor);
        s.padding = Some(length);
        Ok(s)
    }
}

struct Xor {
    out: Ctr,
    peer: Option<Ctr>,
    out_skip: usize,
    out_hdr: Vec<u8>,
    in_skip: usize,
    in_hdr: Vec<u8>,
}

impl Xor {
    fn new(out: Ctr, peer: Option<Ctr>, out_skip: usize, in_skip: usize) -> Self {
        Self {
            out,
            peer,
            out_skip,
            out_hdr: Vec::with_capacity(5),
            in_skip,
            in_hdr: Vec::with_capacity(5),
        }
    }

    fn mask(&mut self, b: &mut [u8]) {
        let mut i = 0;
        loop {
            let rest = b.len() - i;
            if rest <= self.out_skip {
                self.out_skip -= rest;
                return;
            }
            i += self.out_skip;
            self.out_skip = 0;
            let need = 5 - self.out_hdr.len();
            if b.len() - i < need {
                self.out_hdr.extend_from_slice(&b[i..]);
                self.out.apply_keystream(&mut b[i..]);
                return;
            }
            self.out_hdr.extend_from_slice(&b[i..i + need]);
            self.out_skip = header_len(&self.out_hdr);
            self.out_hdr.clear();
            self.out.apply_keystream(&mut b[i..i + need]);
            i += need;
        }
    }

    fn unmask(&mut self, b: &mut [u8]) -> usize {
        let mut i = 0;
        loop {
            let rest = b.len() - i;
            if rest <= self.in_skip {
                self.in_skip -= rest;
                return b.len();
            }
            i += self.in_skip;
            self.in_skip = 0;
            let Some(peer) = &mut self.peer else {
                return i;
            };
            let need = 5 - self.in_hdr.len();
            if b.len() - i < need {
                peer.apply_keystream(&mut b[i..]);
                self.in_hdr.extend_from_slice(&b[i..]);
                return b.len();
            }
            peer.apply_keystream(&mut b[i..i + need]);
            self.in_hdr.extend_from_slice(&b[i..i + need]);
            self.in_skip = header_len(&self.in_hdr);
            self.in_hdr.clear();
            i += need;
        }
    }
}

pub struct EncStream<S> {
    inner: S,
    aes: bool,
    united: Vec<u8>,
    aead: Aead,
    peer: Option<Aead>,
    pre: Option<Vec<u8>>,
    padding: Option<usize>,
    xor: Option<Xor>,
    client: Option<Arc<Client>>,
    rbuf: Vec<u8>,
    clean: usize,
    plain: Vec<u8>,
    ppos: usize,
    wbuf: Vec<u8>,
    wpos: usize,
    read_direct: bool,
    write_direct: bool,
}

impl<S> EncStream<S> {
    fn new(
        inner: S,
        aes: bool,
        united: Vec<u8>,
        aead: Aead,
        peer: Option<Aead>,
        xor: Option<Xor>,
    ) -> Self {
        Self {
            inner,
            aes,
            united,
            aead,
            peer,
            pre: None,
            padding: None,
            xor,
            client: None,
            rbuf: Vec::new(),
            clean: 0,
            plain: Vec::new(),
            ppos: 0,
            wbuf: Vec::new(),
            wpos: 0,
            read_direct: false,
            write_direct: false,
        }
    }

    fn unmask(&mut self) {
        match &mut self.xor {
            Some(x) => self.clean += x.unmask(&mut self.rbuf[self.clean..]),
            None => self.clean = self.rbuf.len(),
        }
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        self.clean -= n;
        self.rbuf.drain(..n).collect()
    }

    fn parse(&mut self) -> io::Result<bool> {
        let avail = self.clean;
        if self.peer.is_none() {
            if avail < 16 {
                return Ok(false);
            }
            let random = self.take(16);
            self.peer = Some(Aead::new(&random, &self.united, self.aes));
            if let Some(x) = &mut self.xor {
                x.peer = Some(new_ctr(&self.united, &random));
            }
            self.unmask();
            return Ok(true);
        }
        if let Some(l) = self.padding {
            if avail < l {
                return Ok(false);
            }
            let mut pad = self.take(l);
            if let Some(peer) = &mut self.peer {
                peer.open(None, &mut pad, &[])?;
            }
            self.padding = None;
            return Ok(true);
        }
        if avail < 5 {
            return Ok(false);
        }
        let l = match decode_header(&self.rbuf[..5]) {
            Ok(l) => l,
            Err(e) => {
                if let Some(c) = self.client.take() {
                    let mut t = c.ticket();
                    if self.united.starts_with(&t.pfs) {
                        t.expire = Some(Instant::now());
                    }
                    return Err(other("new handshake needed"));
                }
                return Err(other(e));
            }
        };
        self.client = None;
        if avail < 5 + l {
            return Ok(false);
        }
        let record = self.take(5 + l);
        let Some(peer) = &mut self.peer else {
            return Ok(false);
        };
        let rotate = (peer.nonce == MAX_NONCE).then(|| Aead::new(&record, &self.united, self.aes));
        let mut data = record[5..].to_vec();
        let res = peer.open(None, &mut data, &record[..5]);
        if let Some(a) = rotate {
            self.peer = Some(a);
        }
        res?;
        self.plain = data;
        self.ppos = 0;
        Ok(true)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EncStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.ppos < this.plain.len() {
                let n = buf.remaining().min(this.plain.len() - this.ppos);
                buf.put_slice(&this.plain[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_direct {
                if this.clean > 0 {
                    let n = buf.remaining().min(this.clean);
                    let b = this.take(n);
                    buf.put_slice(&b);
                    return Poll::Ready(Ok(()));
                }
                let start = buf.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
                if let Some(x) = &mut this.xor {
                    x.unmask(&mut buf.filled_mut()[start..]);
                }
                return Poll::Ready(Ok(()));
            }
            if this.parse()? {
                continue;
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                if this.rbuf.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.rbuf.extend_from_slice(rb.filled());
            this.unmask();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EncStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_direct {
            let mut out = buf.to_vec();
            if let Some(x) = &mut this.xor {
                x.mask(&mut out);
            }
            this.wbuf = out;
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(buf.len()));
        }
        let n = buf.len().min(8192);
        let mut record = header(n + 16).to_vec();
        let rotate = this.aead.nonce == MAX_NONCE;
        let mut data = buf[..n].to_vec();
        this.aead.seal(&mut data, &record);
        record.extend_from_slice(&data);
        if rotate {
            this.aead = Aead::new(&record, &this.united, this.aes);
        }
        let mut out = this.pre.take().unwrap_or_default();
        out.extend_from_slice(&record);
        if let Some(x) = &mut this.xor {
            x.mask(&mut out);
        }
        this.wbuf = out;
        this.wpos = 0;
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> crate::vision::DirectIo for EncStream<S> {
    fn set_batch_read(&mut self, _: bool) {}
    fn enable_read_direct(&mut self) {
        self.read_direct = true;
    }
    fn enable_write_direct(&mut self) {
        self.write_direct = true;
    }
    fn is_read_direct(&self) -> bool {
        self.read_direct
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pat(n: usize, mul: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(mul).wrapping_add(7))
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn aead_matches_the_reference_for_binary_contexts() {
        let want = [
            (
                16,
                true,
                "43fbe037ecc42811aa1fe31d356c9f13e501492721bbe6b3adf160",
                "fd5257bec842e4d25244dcdace6d9e48fa6472fd1529",
            ),
            (
                16,
                false,
                "62ddb40588bb2a02c24346bb4da9af2f88a7c81488d3cedc8aee3b",
                "be535a096f4098546de371bd617700a00b3623cdb1fb",
            ),
            (
                1216,
                true,
                "72d2692a5b9dc01410c5b3173e3f5c924a88796af2f180f87764ab",
                "110c6dbdc21d96d1305db94e2d7fde25180977beb5e7",
            ),
            (
                1216,
                false,
                "98ca2d3cbdd6c5d581f7efcc8be15eb8dff8fa1b4f9e5a2fc45024",
                "43c13d5bbd6a0840e73a433350a7c570462ddf92890b",
            ),
            (
                2049,
                true,
                "04772ff7e1989d4ea0ca74b8e71452c3e0965464f72f4a78f51849",
                "3fbd22e56b3cadebbf3553616b3366af5d4d66364b2b",
            ),
            (
                2049,
                false,
                "4c4d2c89bc958acfa569b856b236c8502e7e868bd3619d60336cfc",
                "1878a5a33730b36a8f3fd2a2523ee757fd58a50f7b84",
            ),
        ];
        let key = pat(96, 3);
        for (n, aes, first, second) in want {
            let mut a = Aead::new(&pat(n, 5), &key, aes);
            let mut b = b"hello vless".to_vec();
            a.seal(&mut b, &[23, 3, 3, 0, 27]);
            assert_eq!(hex(&b), first, "{n} {aes}");
            let mut b = b"second".to_vec();
            a.seal(&mut b, &[]);
            assert_eq!(hex(&b), second, "{n} {aes}");
            let mut o = Aead::new(&pat(n, 5), &key, aes);
            let mut c = hex_bytes(first);
            o.open(None, &mut c, &[23, 3, 3, 0, 27]).unwrap();
            assert_eq!(c, b"hello vless");
        }
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ctr_matches_the_reference() {
        let mut b = [0u8; 40];
        new_ctr(&pat(32, 9), &pat(16, 11)).apply_keystream(&mut b);
        assert_eq!(
            hex(&b),
            "c4e3b24ea4283ace29264d31883a869f375fc0decc8523031d86b35aafc39196b5710a81e23f56b6"
        );
    }

    #[test]
    fn nonce_counts_big_endian_and_carries() {
        let mut a = Aead::new(b"x", b"k", false);
        assert_eq!(a.next(None)[11], 1);
        a.nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff];
        assert_eq!(a.next(None), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(a.next(Some(MAX_NONCE)), MAX_NONCE);
        assert_eq!(a.nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
    }

    const KEY: &str = "yxMvCENUgclMPYjCWKjgaxLlMHPc1cMgbr5nPa8qnB0";

    #[test]
    fn parse_errors_match_the_reference() {
        let cases = [
            (
                "aes-128-gcm".to_string(),
                "unsupported encryption: aes-128-gcm",
            ),
            (
                "mlkem768x25519plus.bogus.0rtt.x".into(),
                "unknown encryption mode: bogus",
            ),
            (
                "mlkem768x25519plus.native.2rtt.x".into(),
                "unknown encryption rtt: 2rtt",
            ),
            (
                "mlkem768x25519plus.native.0rtt.c2hvcnRrZXlzaG9ydGtleXNob3J0a2V5".into(),
                "invalid encryption key: c2hvcnRrZXlzaG9ydGtleXNob3J0a2V5",
            ),
            (
                format!("mlkem768x25519plus.native.0rtt.10-5-5.{KEY}"),
                "first padding length must not be smaller than 35",
            ),
            (
                format!("mlkem768x25519plus.native.0rtt.100-a-5.{KEY}"),
                "strconv.Atoi: parsing \"a\": invalid syntax",
            ),
            (
                format!("mlkem768x25519plus.native.0rtt.100-5.{KEY}"),
                "invalid padding lenth/gap parameter: 100-5",
            ),
            (
                format!(
                    "mlkem768x25519plus.native.0rtt.100-40000-40000.1-2-3.100-30000-30000.{KEY}"
                ),
                "total padding length must not be larger than 65553",
            ),
            (
                "mlkem768x25519plus.native.0rtt".into(),
                "unsupported encryption: mlkem768x25519plus.native.0rtt",
            ),
            (
                "mlkem768x25519plus.native.1rtt.short".into(),
                "empty nfsPKeysBytes",
            ),
        ];
        for (s, want) in cases {
            assert_eq!(Client::parse(&s).err().as_deref(), Some(want), "{s}");
        }
        assert!(Client::parse("").unwrap().is_none());
        assert!(Client::parse("none").unwrap().is_none());
        let c = Client::parse(&format!(
            "mlkem768x25519plus.random.0rtt.100-500-900.50-10-20.{KEY}"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            (c.xor, c.zero_rtt, c.lens.len(), c.gaps.len(), c.relays_len),
            (2, true, 1, 1, 32)
        );
    }

    #[test]
    fn header_errors_read_like_go() {
        assert_eq!(
            decode_header(&[23, 3, 3, 0, 5]),
            Err("invalid header: [23 3 3 0 5]".to_string())
        );
        assert_eq!(decode_header(&[23, 3, 3, 0x41, 0]), Ok(16640));
        assert!(decode_header(&[23, 3, 3, 0x41, 1]).is_err());
        assert!(decode_header(&[22, 3, 3, 0, 40]).is_err());
    }

    #[test]
    fn xor_masks_headers_only_and_round_trips() {
        let key = pat(32, 1);
        let mut stream = Vec::new();
        for n in [20usize, 17, 300] {
            stream.extend_from_slice(&header(n));
            stream.extend(pat(n, 3));
        }
        let mut masked = stream.clone();
        let mut out = Xor::new(new_ctr(&key, &[1; 16]), None, 0, 0);
        let (a, b) = masked.split_at_mut(3);
        out.mask(a);
        out.mask(b);
        assert_ne!(masked[..5], stream[..5]);
        assert_eq!(masked[5..25], stream[5..25]);
        let mut back = masked.clone();
        let mut inn = Xor::new(new_ctr(&key, &[9; 16]), Some(new_ctr(&key, &[1; 16])), 0, 0);
        for chunk in back.chunks_mut(7) {
            assert_eq!(inn.unmask(chunk), chunk.len());
        }
        assert_eq!(back, stream);
    }

    #[tokio::test]
    async fn direct_mode_masks_record_headers_and_drains_buffered_bytes_first() {
        use crate::vision::DirectIo;
        let key = pat(32, 1);
        let (a, mut b) = tokio::io::duplex(4096);
        let xor = Xor::new(new_ctr(&key, &[1; 16]), Some(new_ctr(&key, &[2; 16])), 0, 0);
        let aead = Aead::new(b"c", b"k", false);
        let peer = Aead::new(b"p", b"k", false);
        let mut s = EncStream::new(a, false, key.clone(), aead, Some(peer), Some(xor));
        s.rbuf = b"left".to_vec();
        s.clean = 4;
        s.enable_write_direct();
        s.enable_read_direct();
        let mut rec = header(20).to_vec();
        rec.extend(pat(20, 3));
        s.write_all(&rec).await.unwrap();
        let mut raw = vec![0u8; 25];
        b.read_exact(&mut raw).await.unwrap();
        assert_ne!(raw[..5], rec[..5]);
        new_ctr(&key, &[1; 16]).apply_keystream(&mut raw[..5]);
        assert_eq!(raw, rec);
        let mut masked = rec.clone();
        new_ctr(&key, &[2; 16]).apply_keystream(&mut masked[..5]);
        b.write_all(&masked).await.unwrap();
        let mut got = vec![0u8; 29];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..4], b"left");
        assert_eq!(got[4..], rec[..]);
    }
}
