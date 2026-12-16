//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) wrapper for
//! encrypting credentials at rest tied to the current Windows user account.

use crate::{CoreError, Result};

#[cfg(windows)]
use windows::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};

/// Encrypts `plaintext` using Windows DPAPI (Current User scope).
#[cfg(windows)]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| CoreError::Crypto("secret too large for DPAPI".into()))?,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `input` points to valid memory for `plaintext.len()` bytes; `output`
    // is allocated by Windows and freed below via `LocalFree`.
    unsafe {
        CryptProtectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| CoreError::Crypto(format!("CryptProtectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(HLOCAL(output.pbData.cast()));
        Ok(result)
    }
}

/// Decrypts a DPAPI-protected blob created by [`protect`].
#[cfg(windows)]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| CoreError::Crypto("ciphertext too large for DPAPI".into()))?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `input` points to valid memory for `ciphertext.len()` bytes; `output`
    // is allocated by Windows and freed below via `LocalFree`.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| CoreError::Crypto(format!("CryptUnprotectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(HLOCAL(output.pbData.cast()));
        Ok(result)
    }
}

#[cfg(not(windows))]
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    Ok(ciphertext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let secret = b"lokaladmin-sw-test-secret";
        let encrypted = protect(secret).expect("DPAPI protect should succeed");
        assert_ne!(encrypted.as_slice(), secret);
        let decrypted = unprotect(&encrypted).expect("DPAPI unprotect should succeed");
        assert_eq!(decrypted.as_slice(), secret);
    }
}
