use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use cbc::Decryptor;
use des::TdesEde3;
use md5::{Digest, Md5};
use rustls_pki_types::PrivateKeyDer;

pub(crate) fn read_certificates(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, crate::Error> {
    let bytes = std::fs::read(path)?;
    let certs = read_certificates_from_bytes(bytes)?;
    Ok(certs.into_iter().map(|x| x.into()).collect())
}

pub(crate) fn read_one_cert(
    path: &std::path::Path,
) -> Result<rustls::pki_types::CertificateDer<'static>, crate::Error> {
    let bytes = std::fs::read(path)?;
    let cert = read_one_certificate_from_bytes(bytes)?;
    Ok(cert.into())
}

pub(crate) fn read_private_key(
    path: &std::path::Path,
    password: Option<&str>,
) -> Result<PrivateKeyDer<'static>, crate::Error> {
    let bytes = std::fs::read(path)?;
    let key = match password {
        Some(x) => PrivateKey::decrypt_from_pem(bytes, x)?,
        None => PrivateKey::read_from_pem(bytes)?,
    };

    Ok(key.into_inner())
}

/// Error type used by the library that implements [`std::error::Error`]
#[derive(Debug)]
pub(crate) struct Error {
    details: ErrorDetails,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self.details {
            ErrorDetails::InvalidPem(err) => write!(f, "PEM error: {}", err),
            ErrorDetails::DecryptionError(err) => write!(f, "PKCS#8 error: {}", err),
            ErrorDetails::NoPrivateKey => {
                f.write_str("PEM file does not contain a supported private key")
            }
            ErrorDetails::MoreThanOnePrivateKey => {
                f.write_str("PEM file contains more than one supported private key")
            }
            ErrorDetails::MoreThanOneCertificate => {
                f.write_str("PEM file contains more than one certificate")
            }
            ErrorDetails::NoCertificate => f.write_str("PEM file does not contain a certificate"),
            ErrorDetails::MissingDekInfo => {
                f.write_str("encrypted PKCS#1 PEM is missing a DEK-Info header")
            }
            ErrorDetails::InvalidDekInfo => {
                f.write_str("invalid DEK-Info header in encrypted PKCS#1 PEM")
            }
            ErrorDetails::UnsupportedCipher(cipher) => {
                write!(f, "unsupported encrypted PKCS#1 PEM cipher '{cipher}'")
            }
            ErrorDetails::InvalidIvLength => {
                f.write_str("invalid initialization vector length in encrypted PEM")
            }
            ErrorDetails::PemDecryptionError => {
                f.write_str("failed to decrypt encrypted PKCS#1 private key")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Errors that can occur
#[derive(Debug)]
enum ErrorDetails {
    /// Invalid PEM file
    InvalidPem(pem::PemError),
    /// Bad PKCS #8 format or decryption failure
    DecryptionError(pkcs8::Error),
    /// PEM file does not contain a recognized private key format
    NoPrivateKey,
    /// PEM file contains more than one private key
    MoreThanOnePrivateKey,
    /// PEM file contains more than one certificate
    MoreThanOneCertificate,
    /// PEM file does not contain at least one certificate
    NoCertificate,
    /// Encrypted PKCS #1 PEM section without a `DEK-Info` header
    MissingDekInfo,
    /// Malformed `DEK-Info` header or hexadecimal initialization vector
    InvalidDekInfo,
    /// Cipher algorithm named by `DEK-Info` that this crate does not support
    UnsupportedCipher(String),
    /// Initialization vector length does not match the cipher or is too short for a salt
    InvalidIvLength,
    /// Bad password or corrupted ciphertext of an encrypted PKCS #1 key
    PemDecryptionError,
}

/// Read at least 1 certificate from a PEM file
fn read_certificates_from_bytes<B: AsRef<[u8]>>(bytes: B) -> Result<Vec<Vec<u8>>, Error> {
    let entries: Vec<pem::Pem> = pem::parse_many(bytes)?;

    let certs: Vec<Vec<u8>> = entries
        .into_iter()
        .filter_map(|x| {
            if x.tag() == "CERTIFICATE" {
                Some(x.contents().to_vec())
            } else {
                None
            }
        })
        .collect();

    if certs.is_empty() {
        return Err(ErrorDetails::NoCertificate.into());
    }

    Ok(certs)
}

/// Read a single certificate from the PEM file. If none or more than 1 is present, an error is
/// returned
fn read_one_certificate_from_bytes<B: AsRef<[u8]>>(bytes: B) -> Result<Vec<u8>, Error> {
    let mut certs = read_certificates_from_bytes(bytes)?.into_iter();

    let first = match certs.next() {
        Some(x) => x,
        None => return Err(ErrorDetails::NoCertificate.into()),
    };

    if certs.next().is_some() {
        return Err(ErrorDetails::MoreThanOneCertificate.into());
    }

    Ok(first)
}

/// Private key read from a plaintext or encrypted PEM file
struct PrivateKey(PrivateKeyDer<'static>);

impl PrivateKey {
    const ENCRYPTED_PRIVATE_KEY: &'static str = "ENCRYPTED PRIVATE KEY";
    const PRIVATE_KEY: &'static str = "PRIVATE KEY";
    const RSA_PRIVATE_KEY: &'static str = "RSA PRIVATE KEY";

    /// The underlying rustls type
    fn into_inner(self) -> PrivateKeyDer<'static> {
        self.0
    }

    /// Try to read a private key from a PEM file that may also contain certificate data. This method
    /// will extract plaintext private keys denoted by 'PRIVATE KEY' or 'RSA PRIVATE KEY' (PKCS #1)
    /// PEM sections.
    ///
    /// This method ensures that only 1 private key file is present in a possibly multi-section PEM file
    fn read_from_pem<B: AsRef<[u8]>>(bytes: B) -> Result<Self, Error> {
        let sections = pem::parse_many(bytes)?;

        let mut key: Option<Self> = None;

        for section in sections {
            match section.tag() {
                Self::PRIVATE_KEY => {
                    if key.is_some() {
                        return Err(ErrorDetails::MoreThanOnePrivateKey.into());
                    }
                    key = Some(Self(PrivateKeyDer::Pkcs8(
                        section.contents().to_vec().into(),
                    )))
                }
                Self::RSA_PRIVATE_KEY => {
                    if key.is_some() {
                        return Err(ErrorDetails::MoreThanOnePrivateKey.into());
                    }
                    key = Some(Self(PrivateKeyDer::Pkcs1(
                        section.contents().to_vec().into(),
                    )))
                }
                _ => {}
            }
        }

        match key.take() {
            None => Err(ErrorDetails::NoPrivateKey.into()),
            Some(k) => Ok(k),
        }
    }

    /// Try to decrypt a private key from a PEM file. This method expects the PEM to contain a section
    /// with 'ENCRYPTED PRIVATE KEY' with a PKCS #8 encrypted private key.
    ///
    /// This method ensures that only 1 private key file is present in a possibly multi-section PEM file
    /// Try to decrypt a private key from a PEM file with an encryption password.
    ///
    /// Supports PKCS #8 sections (`ENCRYPTED PRIVATE KEY`) and traditional encrypted PKCS #1
    /// sections (`RSA PRIVATE KEY` with `DEK-Info` headers).
    ///
    /// This method ensures that only 1 private key section is present in a possibly multi-section PEM file
    fn decrypt_from_pem<B: AsRef<[u8]>, S: AsRef<[u8]>>(
        bytes: B,
        password: S,
    ) -> Result<Self, Error> {
        let sections = pem::parse_many(bytes)?;

        let mut found: Option<&pem::Pem> = None;

        for section in &sections {
            let is_pkcs8 = section.tag() == Self::ENCRYPTED_PRIVATE_KEY;
            let is_encrypted_pkcs1 = section.tag() == Self::RSA_PRIVATE_KEY
                && (section.headers().get("DEK-Info").is_some()
                    || section.headers().get("Proc-Type").is_some());

            if is_pkcs8 || is_encrypted_pkcs1 {
                if found.is_some() {
                    return Err(ErrorDetails::MoreThanOnePrivateKey.into());
                }
                found = Some(section);
            }
        }

        let section = match found {
            None => return Err(ErrorDetails::NoPrivateKey.into()),
            Some(x) => x,
        };

        if section.tag() == Self::ENCRYPTED_PRIVATE_KEY {
            let parsed = pkcs8::EncryptedPrivateKeyInfoRef::try_from(section.contents())?;
            let document = parsed.decrypt(password.as_ref())?;
            let key = PrivateKeyDer::Pkcs8(document.to_bytes().to_vec().into());
            return Ok(Self(key));
        }

        let der = decrypt_encrypted_pkcs1(section, password.as_ref())?;
        Ok(Self(PrivateKeyDer::Pkcs1(der.into())))
    }
}

/// Decrypt a traditional encrypted PKCS #1 PEM section into PKCS #1 DER bytes.
fn decrypt_encrypted_pkcs1(section: &pem::Pem, password: &[u8]) -> Result<Vec<u8>, Error> {
    let dek_info = section
        .headers()
        .get("DEK-Info")
        .ok_or(ErrorDetails::MissingDekInfo)?;
    let (algorithm, iv_hex) = dek_info
        .split_once(',')
        .ok_or(ErrorDetails::InvalidDekInfo)?;
    let iv = hex::decode(iv_hex.trim()).map_err(|_| ErrorDetails::InvalidDekInfo)?;

    match algorithm.trim() {
        "AES-128-CBC" => decrypt_cbc::<Decryptor<Aes128>>(section.contents(), password, &iv, 16),
        "AES-192-CBC" => decrypt_cbc::<Decryptor<Aes192>>(section.contents(), password, &iv, 24),
        "AES-256-CBC" => decrypt_cbc::<Decryptor<Aes256>>(section.contents(), password, &iv, 32),
        "DES-EDE3-CBC" => decrypt_cbc::<Decryptor<TdesEde3>>(section.contents(), password, &iv, 24),
        other => Err(ErrorDetails::UnsupportedCipher(other.to_owned()).into()),
    }
}

/// Decrypt CBC ciphertext with a key derived from the password and OpenSSL's EVP_BytesToKey scheme.
fn decrypt_cbc<C>(data: &[u8], password: &[u8], iv: &[u8], key_len: usize) -> Result<Vec<u8>, Error>
where
    C: KeyIvInit + BlockDecryptMut,
{
    let key = derive_pem_key(password, iv, key_len)?;
    let decryptor = C::new_from_slices(&key, iv).map_err(|_| ErrorDetails::InvalidIvLength)?;
    let mut buf = data.to_vec();
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| ErrorDetails::PemDecryptionError)?;
    Ok(decrypted.to_vec())
}

/// Derive a key from a password using MD5 and OpenSSL's EVP_BytesToKey with one iteration.
///
/// Traditional encrypted PEM sections derive the salt from the first 8 bytes of `DEK-Info`'s IV.
fn derive_pem_key(password: &[u8], iv: &[u8], key_len: usize) -> Result<Vec<u8>, Error> {
    let salt = iv.get(..8).ok_or(ErrorDetails::InvalidIvLength)?;
    let mut out = Vec::with_capacity(key_len);
    let mut previous: Vec<u8> = Vec::new();

    while out.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&previous);
        hasher.update(password);
        hasher.update(salt);
        previous = hasher.finalize().to_vec();
        out.extend_from_slice(&previous);
    }
    out.truncate(key_len);
    Ok(out)
}

impl From<pem::PemError> for Error {
    fn from(err: pem::PemError) -> Self {
        Error {
            details: ErrorDetails::InvalidPem(err),
        }
    }
}

impl From<pkcs8::Error> for Error {
    fn from(err: pkcs8::Error) -> Self {
        Error {
            details: ErrorDetails::DecryptionError(err),
        }
    }
}

impl From<ErrorDetails> for Error {
    fn from(details: ErrorDetails) -> Self {
        Error { details }
    }
}

#[cfg(test)]
mod test {
    use super::PrivateKey;
    use rustls::pki_types::PrivateKeyDer;

    // PBES2 with scrypt and AES-256-CBC
    const TEST_KEY: &str = r#"
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFJTBPBgkqhkiG9w0BBQ0wQjAhBgkrBgEEAdpHBAswFAQIu0Ufk06Ty+ICAkAA
AgEIAgEBMB0GCWCGSAFlAwQBKgQQIP2MoQA/IuQ9YgoLJAHEnQSCBNBMF6XHpHn8
lKR0MfyeCPi1bGgpp39c6s3he9WdB57Z9r9SLrACbdMeLzOfbr5hF2JmCYk0T7Us
p6s20q5tiwd9zDWAHbGKOnzpVlLJhhz4GvfaTVt6K0onPt7Y3mfB9P44G3p3j83Z
3Ekg784DH26gYgIYK8uo0PNnBZbuoVTiBdj2BtsJpBysoztPeCEbF6xjw4p8obEo
YYOH2djLOfWipr0iqIdX6IAPQ/zKjAkZHy1VwEYcSmE5YS6UbzUkzFGEt4tV9RYJ
4ctJO2PVpFvmdmVvYCrzJI6BHX0a1AYd5FV/j+2Hd/wnRhp2srLv/rsYHF/J6VK0
E6FuLjLDHcG4TthQSlGJ/ewT6xiSZ7HdDn3BJfOJR9d9V8f+FfpEVL55lzPOh9Fl
Ad8cNClliziJCgkAJ7MhUenNwTnxOQYrnVDDUMTNYEiK6EoUWlSDbLp13n/uhmaw
huXvfLAMSmfJvWAEcnXn7X+/mHkEMWtrZkvHg2yDfyTk/8ZtRIw25+hp6MOBpbtn
7py2QlefjDMa5wAQGqACVNkMFUzEpNBNh1hj3CHBYdE1Jo5dyZPFcuGWY8ye75RI
F3Lq/z3NqbaebPUmXlpLh0YSvpyoZJM+Knr6bCGWj1Ik3oq0+gqbGmPQKULpmdkz
5JgD0TsD/yQL6Ldm1KMzhJmwovH25YIxcrbGmlQ2658XGNS/3kPR0UbdIgR4unWz
XcwV75HKT4Rc0E0fAYKzFVE9J08aQawhNKbaGGc8zNQiz9tGSVvpO3OLf35tHoPz
eRs4flWGR/b/seGeEcVzeO5RDNDxXblfoSc/gB7lPdA35ig9z6egQvUyJrmIUhGa
lRKg9UeXsT2gZZHZPCaYekWacBtNWYKzdrdgSHxxKkjvF/tWKxE62RaWzuwqs0qK
tEa7RBKwe+wYRp4KVWe15XO5dvfYYtGkza70QYhQw86foAtYHpI6nMv4ppBf/vkD
mcivoGnImRMGlt1Klo1I3VjKI3lvms9UpmNuI35THwxnz5O1aCvS1pBvXEs+D95y
4qvhVkcbYMF3anxgn0ZD+3LYTxWuPbRBxh6GxC4qbn9tPHtN/7Iop7pSqaQMBFt2
1pe/PuGpiswQY3mtU3WLVP4pC0Mu5KDShswRQmI7XLOIjQgT5ac3JrFogqgkX+rb
9ZS7jHDBNY7eGsI7sLiMVRnHltiOOwhBHu9+NAwi1jmJIvSPLJzf/MW6rRnpg10D
pHC/LdUlon31MBb5kqpidhQa1LD9gWzesMLq3DMkUbTAbY0sddSP8XkUidLsZEMx
mjmaNlfKhLNE0N7o59t40+l3W2bghnsd/VC9fZL66ShSISe3bzHjnJklpLNHhl3/
gFwoMvSG8u6Aboz5QfXFS5HliIf5Fnw8ed+deEb5z3fiSpKi0PbcVRzQWotzG152
FKueCGIlqyTzlh7j8wY8tnChbY/34kIGFUDtKQcAjR6mLSi80s53dBG/lIZAEsG5
P1x3xO3fzO5w9X5yrRxGnN6N6McMqTkF1V4DhUfwrb41QBR2UBdbed126ZhM52fc
9We9YmUyRcV38yXPJ6SB6I9xdNIa5Nv4tB/7DzvpaRS6FBUPVm+VsULxc2XIjHGp
LOCHvWcZO49jGhZErBtxk16H58koZVg5Zw==
-----END ENCRYPTED PRIVATE KEY-----"#;

    const DECYPTED_KEY: &str = r#"
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDOX/fVrsEE5ihY
BIi97q2u1j7lMx+3plyDBOzjK7uovVtmGadtmfLxtRvrFYG4tdUNZ6svhiFvutNW
GQxT4RWw//UkhnS3Znh+VhR0C4qsrMARP3svugFqLkwqS36jWLAy3bvVXlkxsKKi
Tjf5DQwrgM2s6s7QBYMJNN8+jBsYlZXf+5bUN4pFk6vSU7NFPZUSBZ/u3rSa4mR6
aD0QRMEYW4+fjj7+g+aZgUHHQT8Cz1FKCAbHSgVugOVC7Pwn3L9ozH2RC/cQdDhD
Arq+P1o7+4YyYG12bp/D5lFu+kdT6p0mHSx6l11sEAEIUGGeI/685K3GwZ4t2ip0
qQ+/xbVdAgMBAAECggEBAJjq8WgrWii4JjK6AVzDK3z+kZIhpKHfKnOGxcS6lg29
aako3y/OP/8r1KkHwZxNV7XcGDNZrxLsG0aTvte0U+9YaZwL6RYwXp42SGeIWdQD
GTpukGfX6s5zycoZMJf20nCObmz2wR6ZpJihXsYzDc56XWyAfIgVXXgH7leZV0aJ
08pEv0kAHGZSrxHGBT3n6+wrkHduTZ89Wx3kubwJRiRtHp8IdNhNoxlN44e5uizu
7ix6k/pg5TDaXOwsp4cE8SQ3zUa+kvazX693sCZdhCKlmrwYP9WZCAWLAy8sRFM+
SAj2cNWva1LL/hE3pgrCg4BV9zmr0UFMSLJxdcDAQZ0CgYEA69qUzzWU8KIKmXf5
J7yWKbUftXwIn4DrlabrpeWCYsvxfNsZWYEc+8VqZDczwwI2nf9useXQhfxH7VSc
q5d20ApNY3hHemp6s1p9224oj/6rKJtPBOdSIyAs1cOjNYK+YXcVjYlWHvHBpraL
ct2vo8yTkPkLAOJEqckPbadkVFsCgYEA4ADFJACr1uDK2aMqjR2fEz2GBm+om7j0
Omj6STyHuYxb4wlUzC58sqtNVXGTVB+ha1HZT+DM7NHkCtEQLN2dqVrFCgv39MzI
huxD59j0hsVrqnK23JswgsiJar8AUiEe2MY/ysgHVuUtkDzKEN+bgcVhqap0sn4C
q19oOcA/aqcCgYAefhcJJxtHdRu7tbgfvBEJ+WHNG+kdfhR3N6p1u1N9JHLnOohv
evLdViuoIz7s8mdPTAvqshSgjfpao7rRsHZq9ToGJzHOkN+mOofVC8vwufM0/8da
kfGbmvhQ9scuDuZAQZ4mu1/IBmeL/0POKP0hRzy43IngpmBMNzNocODWywKBgC/b
ukLw6cXlDTHmjIbN11jTAjmJzapHn9aC60aOaikYdeFR8w4UuIur0b/5nhKRF3nI
aPeJ/f5y8ZfmBuCvEKpIPGTjHbztq8I35GI6ljPdJh2qmKsVdQ3cLo/h8v2ZGfAS
mzqF9ht4p31zn3BvddgKBc2sH3arOYLHxYrhKittAoGAIpHK6rYu3O/1eF5Nimok
fRpT+FVOxgRX9fBL6IBuYzZPvtDfhq1kgzOYBo1oW+ObaF9BnFvYdE2CEX8Gr0+Z
s6psX64trGW6DcgvM8bQtQa1EfRSp/EifPGwa5tzPw0UVF/VdpFa9Lum7cAjTDsm
jKIQUja2I9E99ZWstIdBCUE=
-----END PRIVATE KEY-----"#;

    const RSA_PRIVATE_KEY: &str = r#"
-----BEGIN RSA PRIVATE KEY-----
MIIEpQIBAAKCAQEA3yFfiZ3YoKZS2MM9iyiI1c2GBzUVcHEvMV/F542Y+HzO6CXu
uI5Fcm9mPN9qNogQh0QMHXPPPjFGzWh69b6tzxhZtYJ4MJvNlet79ydXVtjguuA6
weTuTkflSw5vMCST856jHXzxJS56CC6/vNZ5XRalkbt0feOVAKFQPqFjfUZufG6B
t+TCUKs8waHWWbalw2cs8zzlVXWpx7qpM5VGuIF02U5DQgAXj0V3bFZvj+i1ev9c
9dOMBKc6J5RDTEsIl8lkPBO5PnwMtenzW+9Bx3XESg4FEO+U15j0lApk8jCFJx3i
YLBkqA+1qAJZS4C0SwdW/pt3ziivbdfXK2BB4wIDAQABAoIBAQDHLN5AVNOby/xm
HBoiz0MePwDmDB+gKJis5UYexUoIfjigB8RJoE4jsYc8zV3dYaYHaNm7rLYRWSFP
mHUySkyScbUajmVFVr60lekpnUeccaphhmlMzVNgM1NdpXvhKLWdIT2PxAjqXMt3
5GspYPYi/2U6am+5NF68mkKsNZo+puXToE46bMQ6TZ2voPj9Vzdjs0ToOy+Etzi+
JGGhsy0x903ufyiGzGXxNlK3LSYXYxjGlKcHVTYyzCi2/btKt2fu/uiT+NxeCJQU
F4W4kyjrMWSoY2Vn2gaWeZFca/KV5zhxBTEu2xxWOngXxAfN3NUzr4JWUs7fn1Dm
ljooF8nxAoGBAP5TODs/n54GvD3TlQtnwN5mBWHAWeS6yNm8nrMDAAKPkk8bOWZi
qgPf1GFfWVNzWy5qhYvihNv3qr9Lq3E8uqG+gZ9blWSA32lvycmn+5Tz7bB8eJlv
xe5kMPaO8jZ+3NdiKausH3M3TF2XlHsh/4enUA2MekZsQjWhpz3iH2F5AoGBAOCZ
j4mUyvctJ0INW3mLwgHwFHaA7GTzVpPMKPa4CvRl5fivC5FtFFHp5SWEh0AAR1p7
r5GY6gY+oD6vH6MriWf0QTGctRl2w8fS2/14T9yr/1mffJnHFmlSAyguwccFKX4h
mGipVgqZ2IJf58oM73C8iJK0fs7DXbBNEREFS2M7AoGBANh/JTYikhEm8KW88Hq2
BtQLivdMk/mHG6Vm0L3YhvCnIUhgB3vl746+wn9leJf2ch9QJIERAkJyUZLoqngJ
12IK1zM99i2JGyYZOHCGpD6Ha8Y6HzuWj6rA9YFd7EiBtCNRd+Gg82DUKRjfCVHM
fkcPIbF27Tv3umEHTGP8kvQZAoGABxgSlo/ikUgV01pEp2QorpL8snmD/fRJqcVr
Dc/mWK3XQ7GTtfYyDBxNJpA3DWh02IDLnNetnKDhwtkZMLgxUN1AKeb/OVys9mTM
mgbwztGH8Ta+YsUNCiqS+vPvHvAkzV0WSUf/9bnCQuvwkEs0TOVHkwqsbq9xCB6H
CXiXVv0CgYEA8neRBeiqO7337GrS+n456bvcQaBZhsrIpOE7+lCtMgTt5PTIIIDg
zMeBzj4b4shWrRaiOKoQop5QXWazx4Ma14PehEK8WXgqlHvaD6FMZF432DlpiApC
cr+jfC1zzDLXwxa69QcwOcFGkxtsl9QPToviY4+5PcjU5+ioaA7Hw14=
-----END RSA PRIVATE KEY-----"#;

    // PBES2 with PBKDF2 (HMAC-SHA256) and AES-256-CBC
    const PBKDF2_TEST_KEY: &str = r#"
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC6Frp0xHoSHhk6wvGi
F/9xAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQLmBknR96e7s53ayA
BiIklQSBkAvRTDcNRTnLI5SSB6n74W7f2PS/0WNxmn5YDUpkvl0PzPC+UNCL1HNM
GThI4tPZiD5YPvGNVbwIQ/wKFMu10NA7ZybJfw5co7z3hHrLa23P4KQZXI5jymdH
8aBtQh2fv5Opob7exI5ZtEu439wJVYFMe15tDSwX/Uoq43OidZdF3qrTjkFWZzv7
RAzz5MFDjw==
-----END ENCRYPTED PRIVATE KEY-----"#;

    const PBKDF2_DECRYPTED_KEY: &str = r#"
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQge/LHy5tkqlvtdgMy
mFBSvV27TC8xyA7biqUfhH7XPKehRANCAAQEKrgmUMmdMTw756XW4zefh7LZS9Of
VXh8HuSqV9S2vRuB76VWBR7b6wh2uYSbMKKoYpPb5uhwROTbX81XUy64
-----END PRIVATE KEY-----"#;

    #[test]
    fn can_decrypt_pkcs8_key() {
        let key = PrivateKey::decrypt_from_pem(TEST_KEY, "foobar").unwrap();

        let decrypted = pem::parse(DECYPTED_KEY).unwrap();
        assert_eq!(key.into_inner().secret_der(), decrypted.contents());
    }

    #[test]
    fn can_decrypt_pbkdf2_pkcs8_key() {
        let key = PrivateKey::decrypt_from_pem(PBKDF2_TEST_KEY, "foobar").unwrap();

        let decrypted = pem::parse(PBKDF2_DECRYPTED_KEY).unwrap();
        assert_eq!(key.into_inner().secret_der(), decrypted.contents());
    }

    const PLAIN_PKCS1: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA215/oTR4EX5Jg76wk4sA58jaTrl3kiIlTWTbaR141LutoE2s
gfkjshBNy/KwO9UJixJf4mGvm/i3VQw1WFOUOjPwZ+7I002JGu+zKWk4IFmyTDs4
JCdUwWPCAR50G5Jv6wq5RHYm5YwOldCDasqyNbrajWmtBybz7xVlV+23xXAkDKET
YBRLWijupbCx2vjo90IhX+JYr6IT/umjacXsVbrY5s2ujE4Wo5gqM5rdXGAZ1fsz
GSsd4SCbWK2I/l8HL8rf4d5S/eWmPgmTsCGBE3uyXsRsGlxFM4aq8uwbWJTWX8hs
NJxLalxdi5wS6g4AJXJ2F/zncdGPn4XfdFNjcQIDAQABAoIBAAI5CVCkJ4eRHIKB
1Fc8s9ooxF4M7GT+gWVWAmgJuTcYMebqkiYxDgnQ5krM3mf+RcWMamr3fRbYfSea
PGUkNhWKoaLdcJVEEHr4Fw0DF+NNL+XpIs9S3h9YAWOmspG5N0fCJMhcxH41qg9G
bbp36J3DhcqWiM/yLLdoTAcgzzy/4u8Nmg3qZVg1RVnFMnHCXUSgiXd2sNPp5k5C
MGJHIxQAplanQVxpCrAQKCLdP8Z/V4DJBjN3RfT1FH/qAgJSjiRAYn3WOI8xXu0E
wdoiPX7E0+rBqTzC9EFQKtcNScv6nxW52cXNe9zLPTZqr7h2o+rGXDzP/Zw/f9iv
P8iOEWUCgYEA7576LykbJJAF+ouyWmLmEGSW6VpinwnWZ0j3R2TkSS9HWfdetYv8
zryMmaI2qDmZT7LedRTfEvIwbZJV1XFN8MANIFRnDeo3aumO0RF5p4SalOxYMm7I
uavb02q5FVbqD+7Rx/d1prjWLk65QdgNaO7qTAl/yNooDXbrt/ke7EUCgYEA6l0k
h4ZXHog96ojG7xxWKBi4yXPes1ABGqfEKnGgQ38ZqJrkCy7RgRlrH5ELid3siIWm
FAibvWtE72v4LT4yPVcih5/6vxYsNyHRDnQxwTeXIhTCxfZurWWcTmFsAnL8boYm
grEO7ppnzaUu+MfD6OLnCLhRFH9iQVaWX1VHqz0CgYEAmhUiT30hRQuPrKJz14dM
5TGpkPhb/mR3CAd1auVHnn/WY9WbgyY3NEEuMASNHPOc0BD211bKcwZlea/lndC0
C6GTTzy2383CQO9atLmF/uBX/ndT52oxjKMkQfiYd05iSEiLgQhxEPo+T5yzp9Fk
HhuzcZ2SG/ecVbwoqy54YfkCgYEAj8k1cDBror/TvODNrEWmVlNUi8QbDcg35TKo
l6G+wappA5iD8Jh40MvXfTZv7dXKGLhmfEQLyNrXIE0NpjRSfm/HL45nOHVSC0Ek
EcoX/IMupio2lV3r6VY935jFu3rwhJ6pYeVfU+RHa1O8zcVB3M/ZDvCGTh0ZGx0U
hMi9f8ECgYBmOd+54R39jVQqhzyMQIkeb+gjNpjSYnZ03h3DuB6mARs6taasKSjh
JZv3p1jwi9THu4okdlCb8mZt+12s7f6ppnPN8or5YvQQro5P5wpvJNfTzFxtyo4J
QZ7XLCeJowZDbn2xyuhFJEv+MAEYHDxpctzA4Uv4O1JQoIJNARMmsQ==
-----END RSA PRIVATE KEY-----"#;

    const AES128_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,379D537A261E48ADCAB3D6ADEB73B70B

pYJ4bFng9s2PNhcRiYq5SSfXpasjPflK3IMHbGSV8tTASRVRzGZxLrSLK5d8MtB3
/+wCrQTcJHR3XlckbErQ1rQKNDiI1O0tgl0GLvMpnpPHq7iBsrApGs2Cv0cADZfI
K/tsM7hLd7PxMxDR5vnXv2UZDtx0pPsLPjz7WHNydoXmQO7heqtXOpQyoz8kHOAG
Gce4DyLeiqNwASQsRGdqmF1aRQaKAH6gzyLQbsITqUA7tB2693qpb67BE8sQyW8n
MkgD0zHTRyYQMoUuP6viM4cDTs54VbouOKDZXyE//1qzCIj8Um+hiIIfqT/Qm064
x75Tk1oOML1n90cRukk/wzdw2GoRvChw8/kXCzVGKQMcrm2se8gDRtwex1rueRP2
8cSFdGrwICA0f5uW+iL6jam7wRGXxmg08K/4GtpdHIwKMqlDvnUdsB7dceBt36bL
mvhPAAsbpf1NWmNq+y14Zrmpo1IXp+R1eLToPSDY8avgIC0QCIojHCngYsNCul/J
Yzs6CRtXsst1o3SIWmzUMRyjoJfPgsmaRtuspEfeOq6JwVNxjnPq99mf6SwvpyRe
lhcjrfxLieOw0YhBdK2PODW4nrWLhqQ5bOotZmIJzHLZImuw8VLsFRmOpjGAvXiN
BzBfpZS5oWjcJT2g0vS4sE4zqtCu7/7y6wnEYK3mASxK+yAh1lpaEINtbpBr4qdj
44FitKnd1r2/2s2MTPu/aAqtByJ6uXaqQU/tBFgsaaEfDuUEn4x5jjxfgoCV5/UQ
Qs2G6xMb2Tgnko4NlsZYHv7T8KpgF8+3hblQ982TUhi3bQHGEyRmqlf/kmIHQHx3
frZCXfq0Eye/eA/hRch6BT0Xq2z06Bd4igHtYa1PAsfJwuuYZD0z3+khJeU+6DaZ
AtgvaWRnCWpmTWNC0yheOEjD/ssUNBJGi4fjkRjdI7rgQYPsQFnyL/e/h5I6DSh1
3hLL1b1EPbp0D8SLPVJ8r1a5vygTNxi04UOWPgisMKHe0n8yiiemQY7JDnsWVXID
TJFfh6uFnKX6yIgWNFrY1C063fC+YGiC2N4SX8EyQDqfEh03WeNE+pBaqs5ErHN/
LyNrc1W4ydMFczOnW46JWlRYiR2bBujEwfzKSso3VDqY9SOAelFshvNa1/GbVzvy
m93QDyzmk53KWQZwDEnKrea46cpCeQCbv/+H0xbu5Od7sLBCKukxcJsX7b9I9bkw
EQbq39oohZAMd+g/HXCELzrSJXQubPWsq9WWKRQQxZjFhDtl2zPP71BvoFYM8IdM
RInapWT9Xd64/N2oqjIEB0Q9hj9MDE2WCnhBPqqRzC36rJQIlAOLE+CybiVvi6eF
7cdDwm3KqmP3JqYqMfZAHf/eaQfqogqnvMZkfdn2Bcrp+Vc09LwtPxk4ePm83UOR
JFMe9NeM26OPI818m9UiXnGEKlGqIrDCUOueTWuvv+7w15Zp/uF3oQsCZrEocS7P
LxMZizDA4s+wll2hM5LMNNwNol/PT0j+HAg7Yy1BNC4QyG1bc1YYw+YRnuOdV0p/
Af3N1lU4nKJ7migzFzuF2WnFRqkmxgVMoJFjf8MzgObzmoBbRYkT8WqX7TnbLxGL
-----END RSA PRIVATE KEY-----"#;

    const AES192_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-192-CBC,2F0B5B12514A35E4987D81B5C6331A45

Vl4jwooEjFRd9wiw04HgUBiVGIKYURLhn75AnUnFqXxUcNE70bSNBnq6pd3p3ehF
FPCHoDYoQzyc/FNmFuqDY1TqqxuTgU97LY9sadXPDpFU4fP4/toEtYmlePLWapQv
Zk5NoUsQvxVCKKVIJ6RMvv8CGC9RSqAlnTy4FmsSweLKDuyAa1CBEz3ZPqu2vThj
Zxb7zazQ8ePTn2mAR6ktZfyW45YlkVodQLCkqRUbkWSUy00MqRWxF8XHGtTK14fL
V9FdGxHD/2OA/88tjITLSfatmrTNRckgpU/hL6O4gyMDZ6+kTruxS1zwveIdrfP5
UqdEzLyUBhZr7UpeJTfcMyh3ZkEvH4JXp0DF5ENbsLO5QIYWQ6URb4QBsCw90MRV
5vg+OdWTw3Om/n68hXOBzAmOhoGWIdOMp1Pc5gdRkHE8ht8tEA0tQkKXKKinJglT
wjp/Jcoe5B8PR29CgR+beBEqvQG/M9P2qFngZXYVBWx8NEZPaxG9L+OrqGLYvRsl
3x/g0exve9xphIueWFlDiFOsXUbyLW9qcFayCANADOanVA0uI7C5ukawVlzM8aZn
ja6P6XjRKF1dsAZgMm79wYyXIVLvOF/tArhyoMLjLrY7VhPAGVHK7977HPSi/FSo
pYM/GWIUcRnzlP4NuPT/1FPv9tACAqHyIrZ+RLb+sRCkyvTZBCKN67Shlw3jIDL/
DVgbH6KeXLMHZhTb+IIc7CSWvp99ZI2NbQEl7ytSP4hf3OzDq0CIsiJCE6g1qP7Z
/ceXNivPSmRtFTNg8pm/ox9tuVa0G86dCGLKXQZEzyE2CCoJ45eQMEhIxXLPyAHF
JOd7lc290/3PYEN3NxaO/Nv0N9WsBw0+FvXwaLZA4V4CR7KHhtUQ0UH0d4jYSnld
kG3JXe2L9x8zLWvYX00TvKXKwuGjKZZCFR2aLnnQv0gbsy/MZWWoV90UvZtSrcqM
yuGh1tR3U7u7prhQpuGVkT/B3QUUOACjNWhdc6OCGf3B1e2eaQc9J4YPX19ecTIF
xGEXCMjvvIvArwNT7qEcwVjybNkct5gwkvKTciNLEjQskzQzMwk2YvLe4jDd1zIu
95y02OXPbI93WJkEYLOUD+wyYi8v1f04qN1TsijhuvsZsmGpn54NAh5mVvQrxhr2
nvoLXEteGc+JyR6hnzmMLu2W9Fhzg9LJivsfdxCBVGqG5w3elqEZIdusfiQc+Q0S
SaDZ++vs9S+fl5RnfbxvMauKa4O+TTeoMWzjLEL6m/bJ3LhZMT3xK5dWeNbQ0cyE
zZIAgOgEFAXNh03lfQSMOuX/Zoqff33Z/yQqGRSiWXAQkClI21ZgPm3BNFKxkdSQ
5eNug+FLHBGTkftSin+SXE+GINnQpXPF1+srvmOxgyO7nsoQsYnrvIrdvT672/rw
m1rThTF8wp17ToFDMzHwgjFbofXyOdk56rccX7CsIuIuDG9J1ObJ1Imus1+rI76w
TO7bzzd3cgoAXvFIN94YocZBrBz6GxBeF0PFneVGgZLfEVTwolRi0AlRMBRr4WJG
Rzu1BmPn/zKGdUz2Q/41vcB+FaVBDnjR24qe3QBjXWlXF4SXkTaEW+SZZj4TctBp
-----END RSA PRIVATE KEY-----"#;

    const AES256_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,E081E908446C04CB68100D002C7AEED5

FVSzMfwWc3/gbCFbO6XO+ev2za2t+cvBNan3kVSLy4pemwp73KbpLjPtIMBuxIv3
2cXcyfwCsFTSmqpDqnLnoMlClSwVlUhC7y8cTFVSZPKegZ8nkU2mwWmLzeHT1Ilk
Bsu2Czcw7v8rwcUDBsPJIYHpYxggm2wq0szIkcEzYZLfuCXPZQ87SHvU6K1NCnwI
7VPUNOGgM+wWm7+Brzs4gu3OWlMSE02726hkx2AnSh/9ktR6XEcMYP9I3sdyEd5G
dg8cNJO3Z1s3hxl6pIYn9XcwyoOQQXu6hwIn2uEH2HXAga5/C0rovYDRaCnHHqV6
lxA/sm2saxFMfyrILY2LbgZIVNFcEl6r8qC6nGIX0gjSWuDBscjknKzDGzhZURgj
qzLtPAB87R6LSdtT6/Tcgb9p3JVv77DN9X/1At6SiyOCQqlzeaGDh/FOBpqLv0V+
BNNe7TWqZNY8GQ7Ga2Ts6hbDuNJbe5RlvqpJoGtorYbrGBx6qua7k/iMEUEPagpX
7Qh5TJKqy/bg0DJ8mYzmQKNwHHtjejRTxc1xTfTvaoMeQFgshVhTmjsGEz4i2rBR
CyQ0djuZewnDUUcT/77+ui3X77KsGt0C+ue+p3o9WGYjB1+VVoWaFYInWXCzDl6h
8GUyG/Q4I/1AbcU2/1Ui4/QT58YQjqKEC062xCsaVz7rSO2fuP28URY27aQdsxxF
X36ZdLpKpCFZsVUFWS0lktNLeRYKtGAymEhW+IOukUM3jkqqPJKeoJuYppbDiki2
h/Vr/cCQLDyS8/UcO9fQP5yCQDAQCdPO+SpPz3DlqkQUNh2tLC3HC3ONsxxxzgnA
oVKodq1nxmt1TbCGS9C35HKiGV9c3Gi9t+r/jdWaFpBc/x8knr/IPnBJ57d+aw+c
qIDzca/2nFtzN8NCO4x2VpkKwOECRzBs0oUzZY9fuOrgDlXZV2PCm1PMAkhajbrH
ckPk+2sUBtUapciLnYJCHmELjqOxzvBrEsjwO9sZHoevQzFPmCZSG7O4D9g03XYD
JpJ854K1XQZ441QRLHPdKP0Y96vUyaLKF/d+Zk/k+fJxDsRJ2m29jj2s+0JcdsQj
Ch7Yt7FwmsS6J6NZtXWYfpMAljbxTpWATlf7lUjByd6sT/PwcaHUcXZthhZMRItK
XB3cM53BBdGwZUBaY1JmWyD/XHu3SJ8GQpwzZJPcncKM5bcNZfKRurP1Lsj+AjZF
QWaKsfj9WoabIaYGV0exs92cDlY578n4vNg5+du75cQ7TF6ioWYWXjMlhk+wK2bx
WJqQVh66GplyzXVKUp0SE4/yj8wrZcE2eBnD0IUALx3bvh6bz4wlYwIN/hXJi60F
rh68D0o/Bk5NiVH13/PrIm72qDj3N8NOKP3sRqvgl1mkR4YMKv4bEIAtpEAbXF+9
2uhKQqwMyZvZjF+OGJglS5mqlkkCb6P8HtyqkOWzQ1we7cEcNYfh9d0xH3bvc7RZ
WMOF9JOR5roEoPXVq3mbom60uLzb0kt5DMtHYSgqyja7CHJuu5NPLIU2/EdMMNAn
FiGWs93n2dlAxey2Krbjq+P03WrQ7LV/19kzhFtYrUh72IR3BJHNblR0FOvpD4cL
-----END RSA PRIVATE KEY-----"#;

    const DES3_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,45DAB17BAA1817A2

pKgZjXRFfxwESoL6ZZjATqYPuTyaKzKXO/9B52L6vAeSaigDS6/4zQY0pdrl3l9o
o9q0JR89bFMLBJy2uX78MqvclHxtMA5z2lZVqEKL9fnlghn8NGYVLEfuK8kFIJY9
A4j0C1RYlE+Gx3ROayTJ/CQbm6Q4YDluaaym6q+BfVqREFjVVbrle3yFlTK0YIIt
Bvy3suEMAYV1rLo7ECXMBoag/nn5fyQ3tZ+XiumnETREMfV4Je/59oyqhUGCH4wF
f3Y59f06qZxTDAEpCxDPR7GnRmizh76SuVXeaQj5yPGWrEujWp3HNjjWrIr724Cv
Y0cbM9nZGtNmIXkWW20zA1lsBMMOEkKhG8TGuAzy1ijoOTyYcD1ze+xZ4Q8OlaVl
NvDaoOLkTDUPJLW5Zr1uO5bqDJe2v85IA3StWnuaGjT0BGivg1vhkRoMSma+iclG
oveyNz6Pk3glTq4WI8x44VIfdCEP2y4noePu29W4gBtFM8VL/H1f39COatagQ3G9
KJlNzsSCArVWpUSUFVkIXSDYASvXEKjqhsM0rTXmGB3UXWQJbkK7owLNdRT8ajNY
u9DZoCKIq5mTLY4a6OT9+ftgLdIoy2tRUvEO1rGJD9Z5E5iqyz/gdGHjQ8Rde9sW
iWiTKREnjDVRElGWy1uJtnDaf84UD6BusCnlhjWDIEyQXn5I32Uul0165DwAT3QD
Y654Qv196ktfpxCxAJU2KKEqb4CPKzoV6OF2365xMZeg5bbDilyObA+etAf/8Ic0
uaUxsngfEdW0kn+jNHf/bjoUkY2fWT6U94r2Xfx95SbtX6RdSSVtOsCV3aJDd1iZ
zvRguQoHWONVPtREHu8WrhEbI49KdbjtntTD3D+H0bi1Wckj0wwUrbQNbO6TMuag
zR08LrQBarSJltXZDgD+sc1xIL5/Ew+5KEGCOYcr+q2JKNKm893/AO4jN8lP2Tdy
z4azF3v9yI8KfPwGTlkHWMa2WL68ti9TW0qX1HhpfGP2PN3PzfiF5lyjxfZL2+nx
DRsCLA/TI1iVPVk/UmF1AwLpqcL4Y8s+rITJajXVM7gQcHTqY+XlchPdyTYkwAx/
vFdKixgtBUxKzt5uaWRRwQT1NJGYwlmNkNriKd50KeGWnYMLLrVf2yd2D/ewoHwy
2kSOCdpOowbzqmv/KNzS7s5SuyDUAZx7YOg/N/Re4PIlEvg1zUmV2KRE0yxw0aLM
rjL2GP7Zvu5OZCQZcqlKaotGIHEdtXUiSrcnmn6xO6ZNSM4OXAhaZ2Jcp7kuRSAI
2eeObxiYBeQolxqoFk7ej4Avue15FxHotgzCLAxbV1ATMiCZ3eW5YZ0ctLQI8vvh
FzmNDz7S2qneVYRhOCXhUo8nppwFmUJRQxF5qNMwce/7eyFrmNDr27QLctxB5iTT
O+cRABbIA1onZP1ak8NjPIHRURS9XixyQUt+P3PZR0kcDvvnwXCyYWqxgy8lkEok
OUxOexahL4ECz7yUK0JYsb/w2bQJT41uxz1+AjfHJ0iVl3jw9c3IA7pauliLoyc3
Pr40JKLmIyIhxsURDdYA/qfc+NnSFb9TBIVt5fPC/huI+RvhuRhuvGdNdwRyH73J
-----END RSA PRIVATE KEY-----"#;

    #[test]
    fn can_decrypt_pkcs1_keys_with_supported_ciphers() {
        let expected = pem::parse(PLAIN_PKCS1).unwrap().into_contents();
        for encrypted in [AES128_KEY, AES192_KEY, AES256_KEY, DES3_KEY] {
            let inner = PrivateKey::decrypt_from_pem(encrypted, "test123")
                .unwrap()
                .into_inner();
            assert!(std::matches!(&inner, PrivateKeyDer::Pkcs1(_)));
            assert_eq!(inner.secret_der(), expected.as_slice());
        }
    }

    #[test]
    fn pkcs1_decryption_rejects_wrong_password() {
        assert!(PrivateKey::decrypt_from_pem(AES256_KEY, "wrong-password").is_err());
        assert!(PrivateKey::decrypt_from_pem(DES3_KEY, "wrong-password").is_err());
    }

    #[test]
    fn pkcs1_decryption_rejects_unsupported_cipher() {
        let rc2 = AES256_KEY.replace("AES-256-CBC", "RC2-40-CBC");
        assert!(PrivateKey::decrypt_from_pem(rc2, "test123").is_err());
    }

    #[test]
    fn pkcs1_decryption_rejects_multiple_private_keys() {
        let combined = format!("{AES128_KEY}\n{AES256_KEY}\n");
        assert!(PrivateKey::decrypt_from_pem(combined, "test123").is_err());
    }

    #[test]
    fn can_read_pkcs1_key() {
        let key = PrivateKey::read_from_pem(RSA_PRIVATE_KEY).unwrap();
        assert!(std::matches!(key.into_inner(), PrivateKeyDer::Pkcs1(_)));
    }
}
