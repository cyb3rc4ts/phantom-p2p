mod protocol;
mod vault;
use anyhow::{Context, Result};
use iroh::{endpoint::{presets, Connection, RecvStream, SendStream}, Endpoint, EndpointAddr, EndpointId, SecretKey};
use protocol::*;
use std::{collections::HashSet, time::Duration};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, Split};
use zeroize::Zeroizing;

/// Interdit les core dumps (Linux). Retourne true seulement si le noyau a accepté.
fn harden() -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        let z = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        return libc::setrlimit(libc::RLIMIT_CORE, &z) == 0 && libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0;
    }
    #[allow(unreachable_code)]
    false
}

async fn open(ep: &Endpoint, peer: EndpointAddr) -> Result<(Connection, SendStream, RecvStream)> {
    if ep.id().to_string() < peer.id.to_string() {
        let mut warned = false;
        let conn = loop {
            match ep.connect(peer.clone(), ALPN).await {
                Ok(c) => break c,
                Err(e) if !warned => { println!("En attente du correspondant ({e})"); warned = true }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        let (mut tx, mut rx) = conn.open_bi().await?;
        write(&mut tx, HELLO, 0, b"").await?;
        read(&mut rx).await.ok().filter(|f| f.kind == HELLO).context("refusé : le correspondant a-t-il collé le bon identifiant ?")?;
        return Ok((conn, tx, rx));
    }
    loop {
        let incoming = ep.accept().await.context("point d'accès fermé")?;
        let Ok(conn) = incoming.await else { continue };
        if conn.remote_id() != peer.id {
            println!("! connexion d'un identifiant inattendu, refusée");
            conn.close(1u32.into(), b"refus");
            continue;
        }
        let Ok((mut tx, mut rx)) = conn.accept_bi().await else { continue };
        if !matches!(read(&mut rx).await, Ok(f) if f.kind == HELLO) { continue }
        write(&mut tx, HELLO, 0, b"").await?;
        return Ok((conn, tx, rx));
    }
}

fn ask(q: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(q)?))
}

/// Ouvre ou crée l'identité. None : le code de destruction a été saisi.
fn identity() -> Result<Option<SecretKey>> {
    let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME")).context("dossier personnel introuvable")?;
    let path = std::path::Path::new(&base).join(".phantom").join("identity");
    if !path.try_exists()? {
        println!("Création du compte. Aucun code n'est récupérable.");
        loop {
            let code = ask("Code d'ouverture (8 caractères min.) : ")?;
            let code2 = ask("Confirmez : ")?;
            let destroy = ask("Code de DESTRUCTION (différent, efface tout, irréversible) : ")?;
            let destroy2 = ask("Confirmez : ")?;
            if code != code2 || destroy != destroy2 { println!("Les saisies diffèrent."); continue }
            let key = SecretKey::generate();
            match vault::create(&path, &code, &destroy, &Zeroizing::new(key.to_bytes())) {
                Ok(()) => return Ok(Some(key)),
                Err(e) => println!("{e}"),
            }
        }
    }
    loop {
        match vault::unlock(&path, &ask("Code : ")?)? {
            vault::Unlock::Key(k) => return Ok(Some(SecretKey::from_bytes(&k))),
            vault::Unlock::Destroyed => return Ok(None),
            vault::Unlock::Wrong => println!("Code incorrect."),
        }
    }
}

#[tokio::main]
async fn main() {
    let hardened = harden();
    let opened = match identity() {
        Ok(Some(key)) => run(key, hardened).await,
        Ok(None) => { println!("Données PHANTOM détruites."); Ok(()) }
        Err(e) => Err(e),
    };
    let code = match opened { Ok(()) => 0, Err(e) => { eprintln!("Erreur : {e:#}"); 1 } };
    std::process::exit(code) // la lecture de stdin bloquerait l'arrêt du runtime
}

type Session = (Endpoint, Connection, SendStream, RecvStream);

async fn setup<I: AsyncBufRead + Unpin>(input: &mut Split<I>, key: SecretKey, hardened: bool) -> Result<Session> {
    let ep = Endpoint::builder(presets::N0).secret_key(key).alpns(vec![ALPN.to_vec()]).bind().await?;
    tokio::time::timeout(Duration::from_secs(30), ep.online())
        .await.context("réseau injoignable après 30 s (pare-feu, connexion ?)")?;
    println!("PHANTOM 0.1 | protection anti core dump : {}", if hardened { "active" } else { "INDISPONIBLE" });
    println!("Votre identifiant (permanent, lié à vos codes) :\n{}\n", ep.id());
    println!("Collez l'identifiant du correspondant, reçu par un canal de confiance :");
    let peer = loop {
        let line = input.next_segment().await?.context("aucune saisie")?;
        match String::from_utf8_lossy(&line).trim().parse::<EndpointId>() {
            Ok(id) if id != ep.id() => break id,
            Ok(_) => println!("C'est votre propre identifiant, collez celui du correspondant :"),
            Err(_) => println!("Identifiant invalide, recommencez :"),
        }
    };
    println!("Connexion… (Ctrl+C pour annuler)");
    let (conn, tx, rx) = open(&ep, peer.into()).await?;
    Ok((ep, conn, tx, rx))
}

async fn run(key: SecretKey, hardened: bool) -> Result<()> {
    let mut stop = std::pin::pin!(tokio::signal::ctrl_c());
    let mut input = BufReader::new(tokio::io::stdin()).split(b'\n');
    let (ep, conn, tx, rx) = tokio::select! {
        r = setup(&mut input, key, hardened) => r?,
        _ = &mut stop => return Ok(()),
    };
    println!("Connecté. Correspondant authentifié, canal QUIC/TLS 1.3. /quit pour quitter.");
    let (unconfirmed, mut tx) = chat(input, rx, tx, stop, |l| println!("{l}")).await;
    if unconfirmed > 0 { println!("! {unconfirmed} message(s) sans confirmation") }
    // laisser partir les dernières confirmations avant de fermer
    if tx.finish().is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(2), tx.stopped()).await;
    }
    conn.close(0u32.into(), b"fin");
    ep.close().await;
    Ok(())
}

/// Traite une trame reçue. Retourne false si la connexion ne permet plus d'écrire.
async fn handle<W: AsyncWrite + Unpin>(f: Frame, tx: &mut W, pending: &mut HashSet<u64>, out: &mut impl FnMut(String)) -> bool {
    if f.kind == MSG {
        out(format!("< {}", sanitize(&f.body).as_str()));
        return write(tx, ACK, f.seq, b"").await.is_ok();
    }
    if f.kind == ACK && pending.remove(&f.seq) { out(format!("  (#{} livré)", f.seq)) }
    true
}

async fn chat<I, R, W>(mut input: Split<I>, mut rx: R, mut tx: W, stop: impl Future, mut out: impl FnMut(String)) -> (usize, W)
where I: AsyncBufRead + Unpin, R: AsyncRead + Unpin + Send + 'static, W: AsyncWrite + Unpin {
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok(f) = read(&mut rx).await {
            if in_tx.send(f).await.is_err() { break }
        }
    });
    let mut stop = std::pin::pin!(stop);
    let (mut seq, mut pending) = (0u64, HashSet::new());
    loop {
        tokio::select! {
            _ = &mut stop => break,
            // 8 envois non confirmés au plus : le canal de 16 trames ne sature jamais (évite l’interblocage)
            line = input.next_segment(), if pending.len() < 8 => {
                let Ok(Some(line)) = line else { break };
                let line = Zeroizing::new(line);
                let text = line.strip_suffix(b"\r").unwrap_or(&line);
                if text.trim_ascii() == b"/quit" { break }
                if text.trim_ascii().is_empty() { continue }
                if text.len() > MAX { out("! message trop long, non envoyé".into()); continue }
                seq += 1;
                pending.insert(seq);
                if write(&mut tx, MSG, seq, text).await.is_err() { out("Connexion perdue.".into()); break }
                out(format!("  (#{seq} envoyé, en attente de confirmation)"));
            }
            f = in_rx.recv() => {
                let Some(f) = f else { out("Correspondant parti ou connexion perdue.".into()); break };
                if !handle(f, &mut tx, &mut pending, &mut out).await { break }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while !pending.is_empty() {
            let Some(f) = in_rx.recv().await else { break };
            if !handle(f, &mut tx, &mut pending, &mut out).await { break }
        }
    }).await;
    (pending.len(), tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn local() -> (Endpoint, EndpointAddr) {
        let ep = Endpoint::builder(presets::Minimal).alpns(vec![ALPN.to_vec()]).bind().await.unwrap();
        let port = ep.bound_sockets().iter().find(|s| s.is_ipv4()).unwrap().port();
        let addr = EndpointAddr::new(ep.id()).with_ip_addr(([127, 0, 0, 1], port).into());
        (ep, addr)
    }
    #[tokio::test]
    async fn poignee_de_main_des_deux_cotes() {
        let ((a, aa), (b, ba)) = (local().await, local().await);
        let (x, y) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(open(&a, ba), open(&b, aa)) }).await.unwrap();
        assert!(x.is_ok() && y.is_ok());
    }

    #[tokio::test]
    async fn discussion_complete() {
        let (a, b) = tokio::io::duplex(1024);
        let ((ar, aw), (br, bw)) = (tokio::io::split(a), tokio::io::split(b));
        let (_clavier_b, muet) = tokio::io::duplex(8);
        let entree_a = BufReader::new(&b"bonjour\r\n\n\xff\tx\n /quit \nignore\n"[..]).split(b'\n');
        let mut recu = Vec::new();
        let (na, nb) = tokio::join!(
            async { let (n, mut w) = chat(entree_a, ar, aw, std::future::pending::<()>(), |_| {}).await; tokio::io::AsyncWriteExt::shutdown(&mut w).await.unwrap(); n },
            async { chat(BufReader::new(muet).split(b'\n'), br, bw, std::future::pending::<()>(), |l| recu.push(l)).await.0 },
        );
        assert_eq!((na, nb), (0, 0));
        assert_eq!(&recu[..2], ["< bonjour", "< \u{fffd}\tx"]);
    }

    #[tokio::test]
    async fn envois_massifs_simultanes() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use tokio::io::AsyncReadExt;
        static N: AtomicUsize = AtomicUsize::new(0);
        let (a, b) = tokio::io::duplex(1024);
        let ((ar, aw), (br, bw)) = (tokio::io::split(a), tokio::io::split(b));
        let data = format!("{}\n", "x".repeat(10_000)).repeat(200).into_bytes();
        let ((_ka, ma), (_kb, mb)) = (tokio::io::duplex(8), tokio::io::duplex(8));
        let fini = || async { while N.load(SeqCst) < 800 { tokio::time::sleep(Duration::from_millis(5)).await } };
        let compte = |l: String| if l.starts_with('<') || l.contains("livré") { N.fetch_add(1, SeqCst); };
        let r = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(
            chat(BufReader::new(data.as_slice().chain(ma)).split(b'\n'), ar, aw, fini(), compte),
            chat(BufReader::new(data.as_slice().chain(mb)).split(b'\n'), br, bw, fini(), compte),
        ) }).await;
        assert!(r.is_ok(), "blocage après {} événements sur 800", N.load(SeqCst));
    }
}
