use anyhow::{ensure, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const ALPN: &[u8] = b"phantom/0";
pub const MAX: usize = 16 * 1024;
pub const HELLO: u8 = 0;
pub const MSG: u8 = 1;
pub const ACK: u8 = 2;

pub struct Frame { pub kind: u8, pub seq: u64, pub body: Zeroizing<Vec<u8>> }

pub async fn write<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, seq: u64, body: &[u8]) -> Result<()> {
    ensure!(body.len() <= MAX, "message trop long");
    w.write_u8(kind).await?;
    w.write_u64(seq).await?;
    w.write_u32(body.len() as u32).await?;
    w.write_all(body).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame> {
    let kind = r.read_u8().await?;
    let seq = r.read_u64().await?;
    let len = r.read_u32().await? as usize;
    ensure!(kind <= ACK && len <= MAX, "trame invalide");
    let mut body = Zeroizing::new(vec![0; len]);
    r.read_exact(&mut body).await?;
    Ok(Frame { kind, seq, body })
}

/// Bloque l'injection de séquences de terminal par le correspondant.
pub fn sanitize(b: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(b).chars().map(|c| if (c.is_control() && c != '\t') || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { '?' } else { c }).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn donnees_aleatoires() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
        for i in 0..200_000 {
            let mut v: Vec<u8> = (0..rnd() % 64).map(|_| rnd() as u8).collect();
            if i % 2 == 0 && v.len() > 13 {
                v[0] %= 3;
                v[9..13].copy_from_slice(&((rnd() % 60) as u32).to_be_bytes());
            }
            if let Ok(f) = read(&mut &v[..]).await {
                assert!(f.kind <= ACK && f.body.len() <= MAX);
            }
            assert!(!sanitize(&v).chars().any(|c| c.is_control() && c != '\t'));
        }
    }
    #[tokio::test]
    async fn trames() {
        let mut v = Vec::new();
        write(&mut v, MSG, 7, b"salut").await.unwrap();
        let f = read(&mut &v[..]).await.unwrap();
        assert_eq!((f.kind, f.seq, &f.body[..]), (MSG, 7, &b"salut"[..]));
        assert!(read(&mut &v[..v.len() - 1]).await.is_err());
        v[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(read(&mut &v[..]).await.is_err());
        assert_eq!(&*sanitize(b"\x1b[2J"), "?[2J");
        assert_eq!(&*sanitize("\u{202e}".as_bytes()), "?");
    }
    #[tokio::test]
    async fn identite_authentifiee_en_local() {
        use iroh::{endpoint::presets, Endpoint, EndpointAddr};
        let a = Endpoint::builder(presets::Minimal).alpns(vec![ALPN.to_vec()]).bind().await.unwrap();
        let b = Endpoint::bind(presets::Minimal).await.unwrap();
        let port = a.bound_sockets().iter().find(|s| s.is_ipv4()).unwrap().port();
        let addr = EndpointAddr::new(a.id()).with_ip_addr(([127, 0, 0, 1], port).into());
        let (x, y) = tokio::join!(async { a.accept().await.unwrap().await.unwrap() }, b.connect(addr, ALPN));
        assert_eq!(x.remote_id(), b.id());
        assert_eq!(y.unwrap().remote_id(), a.id());
    }
}
