//! An RSA key held by a CNG key storage provider, used to wrap small
//! secrets (key-encryption keys).
//!
//! With the Microsoft Platform Crypto Provider the key is created inside
//! the TPM and cannot be exported: anything it encrypts can only be
//! decrypted on this machine's TPM. The Microsoft Software Key Storage
//! Provider has the same interface and serves tests on machines without a
//! TPM. Keys are machine keys (only SYSTEM and Administrators can use them).

use std::ptr;
use windows_sys::Win32::Foundation::NTE_BAD_KEYSET;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    MS_KEY_STORAGE_PROVIDER, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE,
    NCRYPT_LENGTH_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE,
    NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty,
};

/// Which key storage provider holds the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// The TPM (Microsoft Platform Crypto Provider).
    Tpm,
    /// Software (Microsoft Software Key Storage Provider). Tests only.
    Software,
}

/// A failed CNG call.
#[derive(Debug, thiserror::Error)]
#[error("{call} failed with 0x{code:08x}")]
pub struct Error {
    /// The function that failed.
    pub call: &'static str,
    /// Its HRESULT.
    pub code: u32,
}

fn check(call: &'static str, hr: i32) -> Result<(), Error> {
    if hr == 0 {
        Ok(())
    } else {
        Err(Error {
            call,
            code: hr as u32,
        })
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Prov(NCRYPT_PROV_HANDLE);

impl Drop for Prov {
    fn drop(&mut self) {
        // SAFETY: the handle came from NCryptOpenStorageProvider and is freed once.
        unsafe { NCryptFreeObject(self.0) };
    }
}

/// An RSA-2048 key in a key storage provider.
pub struct RsaKey {
    key: NCRYPT_KEY_HANDLE,
    _prov: Prov,
}

impl Drop for RsaKey {
    fn drop(&mut self) {
        if self.key != 0 {
            // SAFETY: the handle came from NCryptOpenKey or NCryptCreatePersistedKey.
            unsafe { NCryptFreeObject(self.key) };
        }
    }
}

impl RsaKey {
    /// Opens the machine key `name`, creating it if it does not exist.
    pub fn open_or_create(provider: Provider, name: &str) -> Result<Self, Error> {
        Self::open_with_flags(provider, name, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG)
    }

    fn open_with_flags(provider: Provider, name: &str, flags: u32) -> Result<Self, Error> {
        let pname = match provider {
            Provider::Tpm => MS_PLATFORM_CRYPTO_PROVIDER,
            Provider::Software => MS_KEY_STORAGE_PROVIDER,
        };
        let mut ph: NCRYPT_PROV_HANDLE = 0;
        // SAFETY: `ph` is a valid out pointer; `pname` is a static NUL-terminated wide string.
        let hr = unsafe { NCryptOpenStorageProvider(&mut ph, pname, 0) };
        check("NCryptOpenStorageProvider", hr)?;
        let prov = Prov(ph);
        let wname = wide(name);
        let mut kh: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: valid provider handle, out pointer and NUL-terminated name that outlive the call.
        let hr = unsafe { NCryptOpenKey(prov.0, &mut kh, wname.as_ptr(), 0, flags) };
        if hr == 0 {
            return Ok(Self {
                key: kh,
                _prov: prov,
            });
        }
        if hr != NTE_BAD_KEYSET {
            check("NCryptOpenKey", hr)?;
        }
        // SAFETY: as above; BCRYPT_RSA_ALGORITHM is a static wide string.
        let hr = unsafe {
            NCryptCreatePersistedKey(
                prov.0,
                &mut kh,
                BCRYPT_RSA_ALGORITHM,
                wname.as_ptr(),
                0,
                flags,
            )
        };
        check("NCryptCreatePersistedKey", hr)?;
        let key = Self {
            key: kh,
            _prov: prov,
        };
        let bits: u32 = 2048;
        let bytes = bits.to_le_bytes();
        // SAFETY: valid key handle; the input buffer is 4 bytes as the Length property expects.
        let hr = unsafe {
            NCryptSetProperty(
                key.key,
                NCRYPT_LENGTH_PROPERTY,
                bytes.as_ptr(),
                4,
                NCRYPT_SILENT_FLAG,
            )
        };
        check("NCryptSetProperty(Length)", hr)?;
        // SAFETY: valid key handle that has not been finalised yet.
        let hr = unsafe { NCryptFinalizeKey(key.key, NCRYPT_SILENT_FLAG) };
        check("NCryptFinalizeKey", hr)?;
        Ok(key)
    }

    /// Encrypts up to 190 bytes with RSA-OAEP (SHA-256).
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.crypt(data, true)
    }

    /// Decrypts what [`RsaKey::encrypt`] produced.
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.crypt(data, false)
    }

    fn crypt(&self, data: &[u8], encrypt: bool) -> Result<Vec<u8>, Error> {
        let (call, f) = if encrypt {
            ("NCryptEncrypt", NCryptEncrypt as Crypt)
        } else {
            ("NCryptDecrypt", NCryptDecrypt as Crypt)
        };
        let len = u32::try_from(data.len()).map_err(|_| Error { call, code: 0 })?;
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: ptr::null_mut(),
            cbLabel: 0,
        };
        let pad_ptr = (&pad as *const BCRYPT_OAEP_PADDING_INFO).cast();
        let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
        let mut need: u32 = 0;
        // SAFETY: size query: null output buffer of length 0, valid input slice and padding info.
        let hr = unsafe {
            f(
                self.key,
                data.as_ptr(),
                len,
                pad_ptr,
                ptr::null_mut(),
                0,
                &mut need,
                flags,
            )
        };
        check(call, hr)?;
        let mut out = vec![0u8; need as usize];
        let mut got: u32 = 0;
        // SAFETY: `out` has exactly `need` writable bytes, as the size query asked for.
        let hr = unsafe {
            f(
                self.key,
                data.as_ptr(),
                len,
                pad_ptr,
                out.as_mut_ptr(),
                need,
                &mut got,
                flags,
            )
        };
        check(call, hr)?;
        out.truncate(got as usize);
        Ok(out)
    }

    /// Deletes the key from the provider.
    pub fn delete(mut self) -> Result<(), Error> {
        let key = std::mem::replace(&mut self.key, 0);
        // SAFETY: valid key handle; NCryptDeleteKey also frees it, so Drop skips it (key = 0).
        let hr = unsafe { NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) };
        check("NCryptDeleteKey", hr)
    }
}

type Crypt = unsafe extern "system" fn(
    NCRYPT_KEY_HANDLE,
    *const u8,
    u32,
    *const core::ffi::c_void,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> i32;

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on Windows CI with the software provider; the TPM provider is
    /// exercised by `zt-node --tpm platform` on real machines.
    #[test]
    fn software_key_round_trip() {
        let name = format!("ZenTrust test {}", std::process::id());
        // Local non-admin runs can explicitly select a per-user test key.
        // CI and elevated lab runs exercise the production machine-key path.
        let open = || {
            if std::env::var_os("CI").is_none()
                && std::env::var("ZT_TEST_USER_KEY").as_deref() == Ok("1")
            {
                RsaKey::open_with_flags(Provider::Software, &name, NCRYPT_SILENT_FLAG)
            } else {
                RsaKey::open_or_create(Provider::Software, &name)
            }
        };
        let k = open().unwrap();
        let ct = k.encrypt(&[7u8; 32]).unwrap();
        assert_eq!(ct.len(), 256);
        drop(k);
        let k = open().unwrap();
        assert_eq!(k.decrypt(&ct).unwrap(), vec![7u8; 32]);
        let mut bad = ct.clone();
        bad[10] ^= 1;
        assert!(k.decrypt(&bad).is_err());
        k.delete().unwrap();
    }
}
