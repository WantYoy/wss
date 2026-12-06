use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, KeyIvInit};
use md5::{Digest as Md5Digest, Md5};

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

type DesCbcEnc = cbc::Encryptor<des::Des>;

/// Encodes arbitrary bytes using Bitcoin-style Base58 encoding.
pub fn b58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }

    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);

    for &byte in &data[leading_zeros..] {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut result = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        result.push(B58_ALPHABET[0] as char);
    }
    for &d in digits.iter().rev() {
        result.push(B58_ALPHABET[d as usize] as char);
    }
    result
}

/// Derives the 8-byte DES key/IV from the server `Req-Time` string.
pub fn time_key(req_time: &str) -> Result<[u8; 8]> {
    let bytes = req_time.as_bytes();
    let len = bytes.len();
    if len < 5 {
        bail!("Req-Time 长度不足 5 位: {req_time}");
    }

    let mut key = [b'0'; 8];
    for (slot, &digit_byte) in key[..5].iter_mut().zip(bytes[len - 5..].iter().rev()) {
        if !digit_byte.is_ascii_digit() {
            bail!("Req-Time 包含非数字字符: {req_time}");
        }
        let idx = (digit_byte - b'0') as usize;
        if idx >= len {
            bail!("索引越界: {idx}");
        }
        *slot = bytes[idx];
    }

    Ok(key)
}

/// Encrypts `plain_text` using DES-CBC with PKCS7 padding and `key` as both key and IV.
pub fn des_encrypt_cbc(plain_text: &[u8], key: &[u8; 8]) -> Result<Vec<u8>> {
    let encryptor = DesCbcEnc::new_from_slices(key, key)
        .map_err(|e| anyhow::anyhow!("初始化 DES-CBC 失败: {e}"))?;
    Ok(encryptor.encrypt_padded_vec_mut::<Pkcs7>(plain_text))
}

/// Computes the `A-code` request signature header.
pub fn calc_a_code(raw_body: &[u8], x_token: &str, req_time: &str, ua: &str) -> Result<String> {
    let payload: &[u8] = if raw_body.is_empty() || raw_body == b"{}" {
        ua.as_bytes()
    } else {
        raw_body
    };

    let mut md5_hasher = Md5::new();
    md5_hasher.update(payload);
    md5_hasher.update(x_token.as_bytes());
    let md5_hex = hex::encode(md5_hasher.finalize());

    let b58 = b58_encode(md5_hex.as_bytes());
    let key = time_key(req_time)?;
    let encrypted = des_encrypt_cbc(b58.as_bytes(), &key)?;

    Ok(BASE64_STANDARD.encode(encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_b58_encode_matches_go() {
        assert_eq!(b58_encode(&[]), "");
        assert_eq!(b58_encode(&[0, 0, 1, 2]), "115T");
    }

    #[test]
    fn test_time_key_matches_go() {
        assert_eq!(time_key("1732712345678").unwrap(), *b"43217000");
        assert!(time_key("1234").is_err());
        assert!(time_key("12a45").is_err());
    }

    #[test]
    fn test_calc_a_code_matches_go_vectors() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        let utf8_task_json = "{\"sender\":\"张三<&>\",\"remark\":\"测试\",\"isextension\":false,\"pwd\":\"123\",\"expire\":\"1\",\"recvs\":[\"social\",\"public\"],\"file_size\":1024,\"file_count\":1,\"notSaveTo\":false,\"trafficStatus\":0,\"task_traffic_limit\":\"\",\"downPreCountLimit\":0,\"notDownload\":false,\"notPreview\":false,\"fileDisplay\":0}";

        assert_eq!(
            calc_a_code(utf8_task_json.as_bytes(), "tok123", "1732712345678", ua).unwrap(),
            "zmaZVfYQodFBPavz5OTQfMJPBMxPfjlW0i5LA3FNztkXmJCXCqMD3DO6bMYnIKCf"
        );
        assert_eq!(
            calc_a_code(b"", "tok123", "1732712345678", ua).unwrap(),
            "yvA/qd/P0Uc10Iqm3FJyGEmYeaX+mlGnkQ7XFa53B2AT+KQOx+5796U1wAsA5U5+"
        );
        assert_eq!(
            calc_a_code(b"{}", "tok123", "1732712345678", ua).unwrap(),
            "yvA/qd/P0Uc10Iqm3FJyGEmYeaX+mlGnkQ7XFa53B2AT+KQOx+5796U1wAsA5U5+"
        );
    }
}
