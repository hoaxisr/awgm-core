use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const EK_LEN: usize = 1184;
const MLKEM_POLY_BYTES: usize = 1152;
const MLKEM_Q: u16 = 3329;
const CT_LEN: usize = 1088;
const X_LEN: usize = 32;

#[derive(Debug)]
pub struct X25519MlKem768;

pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// FIPS 203 §7.2 encapsulation key modulus check: every 12-bit coefficient in the
/// 1152-byte encoded vector `t_hat` must be strictly less than `q = 3329`.
fn validate_mlkem768_ek(ek: &[u8]) -> Result<(), Error> {
    if ek.len() != EK_LEN {
        return Err(invalid());
    }
    let (chunks, _) = ek[..MLKEM_POLY_BYTES].as_chunks::<3>();
    for c in chunks {
        let a = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
        let b = (u16::from(c[1]) >> 4) | (u16::from(c[2]) << 4);
        if a >= MLKEM_Q || b >= MLKEM_Q {
            return Err(invalid());
        }
    }
    Ok(())
}

fn x25519(secret: &StaticSecret, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let peer: [u8; X_LEN] = peer.try_into().map_err(|_| invalid())?;
    let ss = secret.diffie_hellman(&PublicKey::from(peer));
    if !ss.was_contributory() {
        return Err(invalid());
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let x = StaticSecret::random_from_rng(OsRng);
        let x_pub = PublicKey::from(&x).to_bytes();
        let mut pub_key = Vec::with_capacity(EK_LEN + X_LEN);
        pub_key.extend_from_slice(&ek.as_bytes());
        pub_key.extend_from_slice(&x_pub);
        Ok(Box::new(Active {
            dk: Box::new(dk),
            x,
            pub_key,
        }))
    }

    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client.len() != EK_LEN + X_LEN {
            return Err(invalid());
        }
        validate_mlkem768_ek(&client[..EK_LEN])?;
        let ek_bytes = client[..EK_LEN].try_into().map_err(|_| invalid())?;
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(ek_bytes);
        let (ct, mut kem_ss) = ek.encapsulate(&mut OsRng).map_err(|_| invalid())?;
        let mut secret = Zeroizing::new(Vec::with_capacity(kem_ss.len() + X_LEN));
        secret.extend_from_slice(kem_ss.as_slice());
        kem_ss.as_mut_slice().zeroize();
        let x = StaticSecret::random_from_rng(OsRng);
        let x_ss = x25519(&x, &client[EK_LEN..])?;
        secret.extend_from_slice(&*x_ss);
        let mut pub_key = Vec::with_capacity(CT_LEN + X_LEN);
        pub_key.extend_from_slice(&ct);
        pub_key.extend_from_slice(PublicKey::from(&x).as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    dk: Box<DecapsulationKey<MlKem768Params>>,
    x: StaticSecret,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        if server.len() != CT_LEN + X_LEN {
            return Err(invalid());
        }
        let ct =
            ml_kem::Ciphertext::<MlKem768>::try_from(&server[..CT_LEN]).map_err(|_| invalid())?;
        let mut kem_ss = self.dk.decapsulate(&ct).map_err(|_| invalid())?;
        let mut secret = Zeroizing::new(Vec::with_capacity(kem_ss.len() + X_LEN));
        secret.extend_from_slice(kem_ss.as_slice());
        kem_ss.as_mut_slice().zeroize();
        let x_ss = x25519(&self.x, &server[CT_LEN..])?;
        secret.extend_from_slice(&*x_ss);
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.pub_key[EK_LEN..]))
    }

    fn complete_hybrid_component(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        let x_ss = x25519(&self.x, server)?;
        Ok(SharedSecret::from(&x_ss[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PEM: &str = include_str!("testdata/anchor.pem");

    fn server(provider: rustls::crypto::CryptoProvider) -> tokio_rustls::TlsAcceptor {
        let cert = crate::tls::parse_pem_certificates(PEM).unwrap().remove(0);
        let mut sec1 = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&[0u8; 31]);
        sec1.push(11);
        sec1.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert],
                rustls::pki_types::PrivateKeyDer::Sec1(sec1.into()),
            )
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    }

    async fn negotiated(provider: rustls::crypto::CryptoProvider) -> NamedGroup {
        let acceptor = server(provider);
        let (c, s) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(async move {
            let mut tls = acceptor.accept(s).await.unwrap();
            tls.write_all(b"ok").await.unwrap();
            tls.flush().await.unwrap();
        });
        let cfg =
            crate::tls::build_tls_client_config_with_ca(&[], false, &[PEM.to_string()]).unwrap();
        let name = rustls::pki_types::ServerName::try_from("anchor.test").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, c)
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        srv.await.unwrap();
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
    }

    #[tokio::test]
    async fn a_pq_server_agrees_on_the_hybrid_group() {
        assert_eq!(
            negotiated((*crate::tls::crypto_provider()).clone()).await,
            NamedGroup::X25519MLKEM768
        );
    }

    #[tokio::test]
    async fn a_classic_server_uses_the_x25519_share_without_a_retry() {
        assert_eq!(
            negotiated(rustls_rustcrypto::provider()).await,
            NamedGroup::X25519
        );
    }

    fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut p = 5 + 4 + 2 + 32;
        p += 1 + hello[p] as usize;
        p += 2 + u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 1 + hello[p] as usize;
        let end = p + 2 + u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 2;
        let mut out = Vec::new();
        while p < end {
            let t = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let n = u16::from_be_bytes([hello[p + 2], hello[p + 3]]) as usize;
            out.push((t, hello[p + 4..p + 4 + n].to_vec()));
            p += 4 + n;
        }
        out
    }

    async fn hello(cfg: Arc<rustls::ClientConfig>) -> Vec<u8> {
        let (c, mut s) = tokio::io::duplex(1 << 16);
        let name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        tokio::spawn(async move {
            let _ = tokio_rustls::TlsConnector::from(cfg).connect(name, c).await;
        });
        let mut hello = Vec::new();
        while hello.len() < 5 || hello.len() < 5 + u16::from_be_bytes([hello[3], hello[4]]) as usize
        {
            let mut b = [0u8; 4096];
            let n = s.read(&mut b).await.unwrap();
            hello.extend_from_slice(&b[..n]);
        }
        hello
    }

    #[tokio::test]
    async fn a_tls12_only_hello_leaves_the_hybrid_group_out() {
        let cfg = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let ext = extensions(&hello(Arc::new(cfg)).await);
        let groups = &ext.iter().find(|(k, _)| *k == 0x000a).unwrap().1;
        assert_eq!(&groups[2..4], &[0x00, 0x1d]);
    }

    #[tokio::test]
    async fn the_hello_offers_the_hybrid_share_and_its_x25519_half() {
        let hello = hello(crate::tls::build_tls_client_config(&[], false).unwrap()).await;
        let ext = extensions(&hello);
        let get = |t: u16| ext.iter().find(|(k, _)| *k == t).unwrap().1.clone();
        let groups = get(0x000a);
        assert_eq!(&groups[2..6], &[0x11, 0xec, 0x00, 0x1d]);
        let shares = get(0x0033);
        assert_eq!(&shares[2..6], &[0x11, 0xec, 0x04, 0xc0]);
        let hybrid = &shares[6..6 + 1216];
        assert_eq!(&shares[6 + 1216..6 + 1216 + 4], &[0x00, 0x1d, 0x00, 0x20]);
        assert_eq!(&shares[6 + 1216 + 4..], &hybrid[EK_LEN..]);
        assert_eq!(shares.len(), 6 + 1216 + 4 + 32);
    }

    #[test]
    fn malformed_and_low_order_shares_are_refused() {
        let kx = X25519MlKem768.start().unwrap();
        let client = kx.pub_key().to_vec();
        assert_eq!(client.len(), EK_LEN + X_LEN);
        assert!(X25519MlKem768.start_and_complete(&client[1..]).is_err());
        let mut zero_x = client.clone();
        zero_x[EK_LEN..].fill(0);
        assert!(X25519MlKem768.start_and_complete(&zero_x).is_err());

        // FIPS 203 §7.2: non-canonical 12-bit polynomial coefficients >= 3329 must be rejected
        // (both low coefficient `a` and high coefficient `b` in a 3-byte triplet).
        let mut bad_ek_a = client.clone();
        bad_ek_a[0] = 0x01; // 0x0d01 = 3329 == q
        bad_ek_a[1] = (bad_ek_a[1] & 0xf0) | 0x0d;
        assert!(X25519MlKem768.start_and_complete(&bad_ek_a).is_err());

        let mut bad_ek_b = client.clone();
        bad_ek_b[1] = (bad_ek_b[1] & 0x0f) | 0x10; // (0x0d0 << 4) | 0x1 = 3329 == q
        bad_ek_b[2] = 0xd0;
        assert!(X25519MlKem768.start_and_complete(&bad_ek_b).is_err());

        let mut ff_ek = client.clone();
        ff_ek[..MLKEM_POLY_BYTES].fill(0xff);
        assert!(X25519MlKem768.start_and_complete(&ff_ek).is_err());

        let done = X25519MlKem768.start_and_complete(&client).unwrap();
        assert_eq!(done.pub_key.len(), CT_LEN + X_LEN);
        let server_secret = done.secret.secret_bytes().to_vec();
        assert_eq!(server_secret.len(), 64);
        assert!(
            X25519MlKem768
                .start()
                .unwrap()
                .complete(&done.pub_key[1..])
                .is_err()
        );
        let mut low = done.pub_key.clone();
        low[CT_LEN..].fill(0);
        assert!(X25519MlKem768.start().unwrap().complete(&low).is_err());
        assert_eq!(
            kx.complete(&done.pub_key).unwrap().secret_bytes(),
            &server_secret[..]
        );
    }

    #[test]
    fn both_sides_follow_the_spec_layout() {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let x = StaticSecret::random_from_rng(OsRng);
        let mut client = ek.as_bytes().to_vec();
        client.extend_from_slice(PublicKey::from(&x).as_bytes());
        let done = X25519MlKem768.start_and_complete(&client).unwrap();
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&done.pub_key[..CT_LEN]).unwrap();
        let peer: [u8; 32] = done.pub_key[CT_LEN..].try_into().unwrap();
        let mut want = dk.decapsulate(&ct).unwrap().to_vec();
        want.extend_from_slice(x.diffie_hellman(&PublicKey::from(peer)).as_bytes());
        assert_eq!(done.secret.secret_bytes(), &want[..]);

        let kx = X25519MlKem768.start().unwrap();
        let ek_bytes = kx.pub_key()[..EK_LEN].try_into().unwrap();
        let (ct, kem_ss) = EncapsulationKey::<MlKem768Params>::from_bytes(ek_bytes)
            .encapsulate(&mut OsRng)
            .unwrap();
        let sx = StaticSecret::random_from_rng(OsRng);
        let cx: [u8; 32] = kx.pub_key()[EK_LEN..].try_into().unwrap();
        let mut server = ct.to_vec();
        server.extend_from_slice(PublicKey::from(&sx).as_bytes());
        let mut want = kem_ss.to_vec();
        want.extend_from_slice(sx.diffie_hellman(&PublicKey::from(cx)).as_bytes());
        assert_eq!(kx.complete(&server).unwrap().secret_bytes(), &want[..]);
    }
}
