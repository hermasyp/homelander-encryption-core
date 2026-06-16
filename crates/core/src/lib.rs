use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub fn call_json(input: &str) -> String {
    match handle_call(input) {
        Ok(value) => json!({"ok": true, "data": value}).to_string(),
        Err(error) => json!({"ok": false, "error": error}).to_string(),
    }
}

fn handle_call(input: &str) -> Result<Value, String> {
    let value: Value = serde_json::from_str(input).map_err(|err| err.to_string())?;
    let op = value["op"].as_str().ok_or("missing op")?;
    match op {
        "generate_device_keys" => generate_device_keys(),
        "generate_ephemeral" => generate_ephemeral(),
        "derive_session_keys" => derive_session_keys(&value),
        "handshake_proof_canonical" => Ok(json!(handshake_proof_canonical(
            str_field(&value, "device_id")?,
            str_field(&value, "ephemeral_public_key")?,
            value["replace_session_id"].as_str().unwrap_or(""),
            i64_field(&value, "timestamp")?,
            str_field(&value, "nonce")?,
        ))),
        "canonical" => Ok(json!(canonical(
            str_field(&value, "method")?,
            str_field(&value, "path")?,
            value["query"].as_str().unwrap_or(""),
            str_field(&value, "timestamp")?,
            str_field(&value, "nonce")?,
            str_field(&value, "body")?.as_bytes(),
        ))),
        "aad" => Ok(json!(aad(
            str_field(&value, "method")?,
            str_field(&value, "path")?,
            value["query"].as_str().unwrap_or(""),
            str_field(&value, "timestamp")?,
            str_field(&value, "nonce")?,
            str_field(&value, "session_id")?,
        ))),
        "hmac_sign" => Ok(json!(hmac_sign(
            &b64_field(&value, "key")?,
            str_field(&value, "message")?,
        )?)),
        "ed25519_sign" => Ok(json!(ed25519_sign(
            &b64_field(&value, "private_key")?,
            str_field(&value, "message")?,
        )?)),
        "ed25519_verify" => Ok(json!(ed25519_verify(
            &b64_field(&value, "public_key")?,
            str_field(&value, "message")?,
            &b64_field(&value, "signature")?,
        )?)),
        "seal" => seal(&value),
        "open" => open(&value),
        _ => Err(format!("unknown op: {op}")),
    }
}

fn generate_device_keys() -> Result<Value, String> {
    let ecdh_private = StaticSecret::random_from_rng(OsRng);
    let ecdh_public = PublicKey::from(&ecdh_private);
    let sig_private = SigningKey::generate(&mut OsRng);
    let sig_public = sig_private.verifying_key();
    Ok(json!({
        "ecdh_private_key": b64(ecdh_private.to_bytes()),
        "ecdh_public_key": b64(ecdh_public.to_bytes()),
        "sig_private_key": b64(sig_private.to_bytes()),
        "sig_public_key": b64(sig_public.to_bytes()),
    }))
}

fn generate_ephemeral() -> Result<Value, String> {
    let private = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&private);
    Ok(json!({
        "private_key": b64(private.to_bytes()),
        "public_key": b64(public.to_bytes()),
    }))
}

fn derive_session_keys(value: &Value) -> Result<Value, String> {
    let static_private = x25519_private(&b64_field(value, "static_private_key")?)?;
    let peer_static_public = x25519_public(&b64_field(value, "peer_static_public_key")?)?;
    let ephemeral_private = x25519_private(&b64_field(value, "ephemeral_private_key")?)?;
    let peer_ephemeral_public = x25519_public(&b64_field(value, "peer_ephemeral_public_key")?)?;
    let s1 = static_private.diffie_hellman(&peer_static_public);
    let s2 = ephemeral_private.diffie_hellman(&peer_ephemeral_public);
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(s2.as_bytes());
    ikm[32..].copy_from_slice(s1.as_bytes());
    let salt = value["salt"].as_str().unwrap_or("uciam-mobile-v2").as_bytes();
    let info = value["info"].as_str().unwrap_or("keys").as_bytes();
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm).map_err(|_| "hkdf expand failed")?;
    Ok(json!({
        "s1": b64(s1.to_bytes()),
        "s2": b64(s2.to_bytes()),
        "shared_secret": b64(ikm),
        "hmac_key": b64(&okm[..32]),
        "aes_key": b64(&okm[32..]),
    }))
}

pub fn handshake_proof_canonical(
    device_id: &str,
    ephemeral_public_key: &str,
    replace_session_id: &str,
    timestamp: i64,
    nonce: &str,
) -> String {
    format!("handshake|{device_id}|{ephemeral_public_key}|{replace_session_id}|{timestamp}|{nonce}")
}

pub fn canonical(
    method: &str,
    path: &str,
    query: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = Sha256::digest(body);
    format!("{method}|{path}|{query}|{timestamp}|{nonce}|{}", hex_lower(&body_hash))
}

pub fn aad(method: &str, path: &str, query: &str, timestamp: &str, nonce: &str, session_id: &str) -> String {
    format!("{method}|{path}|{query}|{timestamp}|{nonce}|{session_id}")
}

fn hmac_sign(key: &[u8], message: &str) -> Result<String, String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).map_err(|err| err.to_string())?;
    mac.update(message.as_bytes());
    Ok(b64(mac.finalize().into_bytes()))
}

fn ed25519_sign(private_key: &[u8], message: &str) -> Result<String, String> {
    let key: [u8; 32] = private_key.try_into().map_err(|_| "ed25519 private key must be 32 bytes")?;
    let signing_key = SigningKey::from_bytes(&key);
    Ok(b64(signing_key.sign(message.as_bytes()).to_bytes()))
}

fn ed25519_verify(public_key: &[u8], message: &str, signature: &[u8]) -> Result<bool, String> {
    let pub_key: [u8; 32] = public_key.try_into().map_err(|_| "ed25519 public key must be 32 bytes")?;
    let sig: [u8; 64] = signature.try_into().map_err(|_| "ed25519 signature must be 64 bytes")?;
    let verifying_key = VerifyingKey::from_bytes(&pub_key).map_err(|err| err.to_string())?;
    let signature = Signature::from_bytes(&sig);
    Ok(verifying_key.verify(message.as_bytes(), &signature).is_ok())
}

fn seal(value: &Value) -> Result<Value, String> {
    let key = b64_field(value, "key")?;
    let plaintext = b64_field(value, "plaintext")?;
    let aad = str_field(value, "aad")?;
    let nonce = match value["nonce"].as_str() {
        Some(nonce) => b64_decode(nonce)?,
        None => {
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            nonce.to_vec()
        }
    };
    if nonce.len() != 12 {
        return Err("aes-gcm nonce must be 12 bytes".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|err| err.to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plaintext, aad: aad.as_bytes() })
        .map_err(|err| err.to_string())?;
    let mut data = nonce;
    data.extend_from_slice(&ciphertext);
    Ok(json!({"v": 1, "data": b64(data)}))
}

fn open(value: &Value) -> Result<Value, String> {
    let key = b64_field(value, "key")?;
    let aad = str_field(value, "aad")?;
    let data = b64_field(value, "data")?;
    if i64_field(value, "v")? != 1 {
        return Err("unsupported envelope version".to_string());
    }
    if data.len() < 28 {
        return Err("envelope too short".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|err| err.to_string())?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&data[..12]), Payload { msg: &data[12..], aad: aad.as_bytes() })
        .map_err(|err| err.to_string())?;
    Ok(json!({"plaintext": b64(plaintext)}))
}

fn x25519_private(raw: &[u8]) -> Result<StaticSecret, String> {
    let key: [u8; 32] = raw.try_into().map_err(|_| "x25519 private key must be 32 bytes")?;
    Ok(StaticSecret::from(key))
}

fn x25519_public(raw: &[u8]) -> Result<PublicKey, String> {
    let key: [u8; 32] = raw.try_into().map_err(|_| "x25519 public key must be 32 bytes")?;
    Ok(PublicKey::from(key))
}

fn str_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key].as_str().ok_or_else(|| format!("missing string field {key}"))
}

fn i64_field(value: &Value, key: &str) -> Result<i64, String> {
    value[key].as_i64().ok_or_else(|| format!("missing integer field {key}"))
}

fn b64_field(value: &Value, key: &str) -> Result<Vec<u8>, String> {
    b64_decode(str_field(value, key)?)
}

fn b64_decode(value: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(value).map_err(|err| err.to_string())
}

fn b64<T: AsRef<[u8]>>(value: T) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_round_trip() {
        let mobile = handle_call(r#"{"op":"generate_device_keys"}"#).unwrap();
        let server = handle_call(r#"{"op":"generate_device_keys"}"#).unwrap();
        let mobile_eph = handle_call(r#"{"op":"generate_ephemeral"}"#).unwrap();
        let server_eph = handle_call(r#"{"op":"generate_ephemeral"}"#).unwrap();

        let mobile_keys = handle_call(&json!({
            "op": "derive_session_keys",
            "static_private_key": mobile["ecdh_private_key"],
            "peer_static_public_key": server["ecdh_public_key"],
            "ephemeral_private_key": mobile_eph["private_key"],
            "peer_ephemeral_public_key": server_eph["public_key"],
        }).to_string()).unwrap();
        let server_keys = handle_call(&json!({
            "op": "derive_session_keys",
            "static_private_key": server["ecdh_private_key"],
            "peer_static_public_key": mobile["ecdh_public_key"],
            "ephemeral_private_key": server_eph["private_key"],
            "peer_ephemeral_public_key": mobile_eph["public_key"],
        }).to_string()).unwrap();
        assert_eq!(mobile_keys["hmac_key"], server_keys["hmac_key"]);
        assert_eq!(mobile_keys["aes_key"], server_keys["aes_key"]);

        let proof = handshake_proof_canonical("dev", "eph", "", 1, "nonce");
        let sig = handle_call(&json!({
            "op": "ed25519_sign",
            "private_key": mobile["sig_private_key"],
            "message": proof,
        }).to_string()).unwrap();
        let verified = handle_call(&json!({
            "op": "ed25519_verify",
            "public_key": mobile["sig_public_key"],
            "message": proof,
            "signature": sig,
        }).to_string()).unwrap();
        assert_eq!(verified, json!(true));
    }
}
