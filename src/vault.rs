//! Ansible Vault 1.1 (`AES256`) encryption and decryption.
//!
//! The format matches `ansible-vault` (see `VaultAES256` in ansible-core):
//! PBKDF2-HMAC-SHA256(password, salt, 10000) derives 80 bytes: a 32-byte AES
//! key, a 32-byte HMAC key and the 16-byte counter IV. The ciphertext is
//! AES-256-CTR over the PKCS#7-padded plaintext, authenticated with
//! HMAC-SHA256. The stored payload is the hex encoding of
//! `hex(salt)\nhex(hmac)\nhex(ciphertext)`.

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const HEADER: &str = "$ANSIBLE_VAULT;1.1;AES256";
const ITERATIONS: u32 = 10_000;
const SALT_LEN: usize = 32;

pub fn is_vault(text: &str) -> bool {
    header(text).is_some()
}

fn valid_vault_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

/// The vault id from a header such as `$ANSIBLE_VAULT;1.2;AES256;dev`, if any.
pub fn vault_id(text: &str) -> Option<String> {
    let header = text.lines().next()?.trim();
    let mut parts = header.split(';');
    if parts.next()? != "$ANSIBLE_VAULT" {
        return None;
    }
    let version = parts.next()?;
    if version != "1.1" && version != "1.2" {
        return None;
    }
    if parts.next()? != "AES256" {
        return None;
    }
    let id = parts.next()?;
    if parts.next().is_some() || !valid_vault_id(id) {
        return None;
    }
    Some(id.to_string())
}

/// The header line of a vault text.
pub fn header(text: &str) -> Option<&str> {
    let first = text.lines().next()?;
    first
        .trim_start()
        .starts_with("$ANSIBLE_VAULT;")
        .then_some(first.trim())
}

fn random_bytes(out: &mut [u8]) -> Result<(), String> {
    getrandom::fill(out).map_err(|e| format!("failed to generate random vault salt: {e}"))
}

fn derive(password: &str, salt: &[u8]) -> [u8; 80] {
    let mut out = [0u8; 80];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut out);
    out
}

fn pad(data: &[u8]) -> Vec<u8> {
    let n = 16 - data.len() % 16;
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(n as u8, n));
    out
}

fn unpad(data: &[u8]) -> Result<Vec<u8>, String> {
    let Some(&last) = data.last() else {
        return Err("empty vault payload".into());
    };
    let n = last as usize;
    if n == 0 || n > 16 || n > data.len() || !data[data.len() - n..].iter().all(|b| *b == last) {
        return Err("invalid vault padding (wrong password?)".into());
    }
    Ok(data[..data.len() - n].to_vec())
}

fn seal(plaintext: &str, password: &str, salt: &[u8]) -> Result<String, String> {
    let mut derived = derive(password, salt);
    let (key1, key2, iv) = (&derived[0..32], &derived[32..64], &derived[64..80]);
    let mut data = pad(plaintext.as_bytes());
    let mut cipher = Aes256Ctr::new_from_slices(key1, iv).map_err(|e| e.to_string())?;
    cipher.apply_keystream(&mut data);
    let mut mac = HmacSha256::new_from_slice(key2).map_err(|e| e.to_string())?;
    mac.update(&data);
    let tag = mac.finalize().into_bytes();
    // ansible-vault stores the hex of a hex-encoded, newline separated payload.
    let inner = format!(
        "{}\n{}\n{}",
        hex::encode(salt),
        hex::encode(tag),
        hex::encode(&data)
    );
    derived.fill(0);
    data.fill(0);
    let hex = hex::encode(inner);
    let mut out = String::from(HEADER);
    out.push('\n');
    for chunk in hex.as_bytes().chunks(80) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    Ok(out)
}

pub fn encrypt(plaintext: &str, password: &str) -> Result<String, String> {
    encrypt_with_id(plaintext, password, None)
}

/// Encrypts like `ansible-vault encrypt --vault-id <id>`, writing the id into the header.
pub fn encrypt_with_id(
    plaintext: &str,
    password: &str,
    id: Option<&str>,
) -> Result<String, String> {
    if let Some(id) = id
        && !valid_vault_id(id)
    {
        return Err("invalid vault id".into());
    }
    let mut salt = [0u8; SALT_LEN];
    random_bytes(&mut salt)?;
    let sealed = seal(plaintext, password, &salt)?;
    Ok(match id {
        Some("default") | None => sealed,
        Some(id) => sealed.replacen(
            HEADER,
            &format!("$ANSIBLE_VAULT;1.2;AES256;{id}"),
            1,
        ),
    })
}

pub fn header_error(text: &str) -> Option<String> {
    let header = header(text)?;
    let parts: Vec<&str> = header.split(';').collect();
    if parts.len() < 3
        || parts.len() > 4
        || parts[0] != "$ANSIBLE_VAULT"
        || (parts[1] != "1.1" && parts[1] != "1.2")
    {
        return Some(format!("unsupported vault header: {header}"));
    }
    if parts[2] != "AES256" {
        return Some("unsupported Ansible Vault cipher (expected AES256)".into());
    }
    if parts.len() == 4 && !valid_vault_id(parts[3]) {
        return Some("invalid vault id in header".into());
    }
    None
}

pub fn decrypt(text: &str, password: &str) -> Result<String, String> {
    if header(text).is_none() {
        return Err("not an Ansible Vault file".into());
    }
    if let Some(error) = header_error(text) {
        return Err(error);
    }
    let body: String = text
        .lines()
        .skip(1)
        .flat_map(|l| l.chars().filter(|c| !c.is_whitespace()))
        .collect();
    let inner = hex::decode(body.trim()).map_err(|e| format!("invalid vault body: {e}"))?;
    let inner = String::from_utf8(inner)
        .map_err(|_| "invalid vault body: expected hex text".to_string())?;
    let mut fields = inner.split_whitespace();
    let (Some(salt), Some(tag), Some(data)) = (fields.next(), fields.next(), fields.next()) else {
        return Err("vault payload is missing salt, HMAC or ciphertext".into());
    };
    let salt = hex::decode(salt).map_err(|e| format!("invalid vault salt: {e}"))?;
    if salt.len() != SALT_LEN {
        return Err("invalid vault salt length".into());
    }
    let tag = hex::decode(tag).map_err(|e| format!("invalid vault HMAC: {e}"))?;
    if tag.len() != 32 {
        return Err("invalid vault HMAC length".into());
    }
    let mut data = hex::decode(data).map_err(|e| format!("invalid vault ciphertext: {e}"))?;
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("vault ciphertext is truncated".into());
    }
    if fields.next().is_some() {
        return Err("vault payload has extra fields".into());
    }
    let mut derived = derive(password, &salt);
    let (key1, key2, iv) = (&derived[0..32], &derived[32..64], &derived[64..80]);
    let mut mac = HmacSha256::new_from_slice(key2).map_err(|e| e.to_string())?;
    mac.update(&data);
    if mac.verify_slice(&tag).is_err() {
        derived.fill(0);
        data.fill(0);
        return Err("HMAC mismatch: wrong password or corrupted vault".into());
    }
    let mut cipher = Aes256Ctr::new_from_slices(key1, iv).map_err(|e| e.to_string())?;
    cipher.apply_keystream(&mut data);
    derived.fill(0);
    let plain = match unpad(&data) {
        Ok(plain) => plain,
        Err(error) => {
            data.fill(0);
            return Err(error);
        }
    };
    data.fill(0);
    String::from_utf8(plain).map_err(|e| format!("vault plaintext is not UTF-8: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced by ansible-core 2.22.1:
    //   ansible-vault encrypt --vault-password-file pw plain.yml
    // with `pw` = "hunter2" and `plain.yml` = "secret: value\nlist:\n  - one\n  - two\n".
    const REAL_VAULT: &str = "$ANSIBLE_VAULT;1.1;AES256
36303563336563353064623234643261353262386161396436626133363764383535613631353537
3636313831636566353434306131643265613035376530330a653432616531626136336663366562
66303933323264623238303230323535646264656565663831616636626263383435663561616537
6566373332313230350a656333323531633861343465623833633932366436303030386133323536
34363538643864376665386366323439383862633638646466666664626166636539343337313937
6531343765656232343161623366323134616262316366396662";

    #[test]
    fn decrypts_a_real_ansible_vault_file() {
        assert_eq!(
            decrypt(REAL_VAULT, "hunter2").unwrap(),
            "secret: value\nlist:\n  - one\n  - two\n"
        );
    }

    #[test]
    fn encryption_matches_ansible_vault_for_a_fixed_salt() {
        // VaultAES256.encrypt(b"hello vault\n", VaultSecret(b"s3cret"), salt=[7; 32])
        // from ansible-core 2.22.1, as the hex body of the vault file.
        const EXPECTED: &str = "303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730370a646133616235346566666138376162303762633639323737366561636539633134383430643032393566366532353735333266393261396165653632396331300a3937623962303732663837393339613130383161636130373139366439363438";
        let salt = [7u8; 32];
        let ours = seal("hello vault\n", "s3cret", &salt).unwrap();
        assert!(ours.starts_with(HEADER));
        let body: String = ours.lines().skip(1).collect();
        assert_eq!(body, EXPECTED);
        assert_eq!(decrypt(&ours, "s3cret").unwrap(), "hello vault\n");
    }

    #[test]
    fn round_trip() {
        let plain = "secret: value\nlist:\n  - one\n  - two\n";
        let vault = encrypt(plain, "hunter2").unwrap();
        assert!(vault.starts_with(HEADER));
        assert!(is_vault(&vault));
        assert_eq!(decrypt(&vault, "hunter2").unwrap(), plain);
    }

    #[test]
    fn wrong_password_fails_the_hmac() {
        let vault = encrypt("x", "right").unwrap();
        assert!(decrypt(&vault, "wrong").is_err());
    }

    #[test]
    fn parses_vault_ids() {
        assert_eq!(
            vault_id("$ANSIBLE_VAULT;1.2;AES256;dev\n00").as_deref(),
            Some("dev")
        );
        assert_eq!(vault_id(HEADER), None);
        assert_eq!(vault_id("$ANSIBLE_VAULT;9.9;AES256;dev\n00"), None);
        assert_eq!(vault_id("$ANSIBLE_VAULT;1.2;AES256;bad id\n00"), None);
        assert_eq!(
            vault_id("$ANSIBLE_VAULT;1.2;AES256;dev:prod\n00").as_deref(),
            Some("dev:prod")
        );
        let encrypted = encrypt_with_id("x", "pw", Some("dev:prod")).unwrap();
        assert!(encrypted.starts_with("$ANSIBLE_VAULT;1.2;AES256;dev:prod"));
        assert_eq!(decrypt(&encrypted, "pw").unwrap(), "x");
        assert!(!is_vault("\n$ANSIBLE_VAULT;1.1;AES256\n00"));
    }

    #[test]
    fn rejects_malformed_vault_headers_and_payloads() {
        let vault = encrypt("x", "pw").unwrap();
        let bad_header = vault.replacen(HEADER, "$ANSIBLE_VAULT;9.9;AES256", 1);
        assert!(decrypt(&bad_header, "pw").is_err());
        let inner = format!(
            "{}\n{}\n{}",
            hex::encode([0u8; 31]),
            hex::encode([0u8; 32]),
            hex::encode([0u8; 16])
        );
        let bad_salt = format!("{HEADER}\n{}", hex::encode(inner));
        assert!(decrypt(&bad_salt, "pw").is_err());
        assert!(encrypt_with_id("x", "pw", Some("bad id")).is_err());
    }
}
