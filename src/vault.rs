//! Identité chiffrée sur disque, avec code de destruction.
use anyhow::{anyhow, ensure, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305};
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

// "PH02" (4) | sel (16) | vérificateur du code de destruction (32) | nonce (12) | clé chiffrée (48)
const LEN: usize = 112;

pub enum Unlock { Key(Zeroizing<[u8; 32]>), Destroyed, Wrong }

fn derive(code: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0; 32]);
    // 128 Mio, 3 passes : chaque essai d'un attaquant coûte cher
    let params = Params::new(128 * 1024, 3, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(code.as_bytes(), salt, &mut *k).map_err(|e| anyhow!("{e}"))?;
    Ok(k)
}

pub fn create(path: &Path, code: &str, destroy: &str, secret: &[u8; 32]) -> Result<()> {
    ensure!(code.chars().count() >= 8 && destroy.chars().count() >= 8, "8 caractères minimum par code");
    ensure!(code != destroy, "les deux codes doivent être différents");
    let mut rnd = [0u8; 28];
    getrandom::fill(&mut rnd)?;
    let (salt, nonce) = rnd.split_at(16);
    let sealed = ChaCha20Poly1305::new((&*derive(code, salt)?).into())
        .encrypt(nonce.into(), &secret[..]).map_err(|_| anyhow!("chiffrement impossible"))?;
    let data = [&b"PH02"[..], salt, &derive(destroy, salt)?[..], nonce, &sealed].concat();
    if let Some(dir) = path.parent() {
        let mut d = fs::DirBuilder::new();
        d.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut d, 0o700);
        d.create(dir)?;
    }
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(&data)?;
    f.sync_all()?;
    Ok(())
}

pub fn unlock(path: &Path, code: &str) -> Result<Unlock> {
    let data = fs::read(path)?;
    ensure!(data.len() == LEN && data.starts_with(b"PH02"), "fichier d'identité endommagé ou d'ancienne version : supprimez-le (identité perdue)");
    let data = &data[4..];
    let key = derive(code, &data[..16])?;
    if key[..] == data[16..48] {
        wipe(path)?;
        return Ok(Unlock::Destroyed);
    }
    let Ok(plain) = ChaCha20Poly1305::new((&*key).into()).decrypt(data[48..60].into(), &data[60..]) else {
        return Ok(Unlock::Wrong);
    };
    let plain = Zeroizing::new(plain);
    Ok(Unlock::Key(Zeroizing::new(plain[..].try_into()?)))
}

/// Écrase avec des octets aléatoires, force l'écriture, puis supprime.
fn wipe(path: &Path) -> Result<()> {
    let mut noise = vec![0; fs::metadata(path)?.len() as usize];
    getrandom::fill(&mut noise)?;
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.write_all(&noise)?;
    f.sync_all()?;
    drop(f);
    fs::remove_file(path)?;
    // ne supprime le dossier que s'il est vide
    if let Some(dir) = path.parent() { let _ = fs::remove_dir(dir); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes_et_destruction() {
        let dir = std::env::temp_dir().join(format!("phantom-test-{}", std::process::id()));
        let (p, copie) = (dir.join("identity"), dir.with_extension("lien"));
        assert!(create(&p, "meme-code", "meme-code", &[7; 32]).is_err());
        create(&p, "ouverture-1", "destruction-1", &[7; 32]).unwrap();
        assert!(matches!(unlock(&p, "mauvais-code").unwrap(), Unlock::Wrong));
        assert!(matches!(unlock(&p, "ouverture-1").unwrap(), Unlock::Key(k) if *k == [7; 32]));
        let avant = fs::read(&p).unwrap();
        fs::hard_link(&p, &copie).unwrap(); // permet de voir le contenu écrasé
        assert!(matches!(unlock(&p, "destruction-1").unwrap(), Unlock::Destroyed));
        assert!(!p.exists() && fs::read(&copie).unwrap() != avant);
        fs::remove_file(copie).unwrap();
    }
}
