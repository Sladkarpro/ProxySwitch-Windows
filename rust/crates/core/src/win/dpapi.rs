//! DPAPI in the scope of the calling account (task 1.7). `CRYPTPROTECT_LOCAL_MACHINE` is never
//! used: a blob in that scope can be decrypted by any user of the PC.

use crate::secret::{Secret, zeroize_bytes, zeroize_u16_slice, zeroize_vec};
use crate::settings::{ERR_PASSWORD, SettingsError};
use std::io;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::PCWSTR;

pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    let input = borrow(data)?;
    let mut output = LocalBlob::default();
    // SAFETY: `input` points at `data` for the duration of the call and DPAPI only reads it;
    // `output` receives a LocalAlloc buffer that `LocalBlob` frees.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    }?;
    Ok(output.bytes().to_vec())
}

pub fn unprotect(blob: &[u8]) -> io::Result<Vec<u8>> {
    let input = borrow(blob)?;
    let mut output = LocalBlob::default();
    // SAFETY: as in `protect`; no description is requested, so nothing else needs freeing.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    }?;
    Ok(output.bytes().to_vec())
}

/// The old `proxyPassword`: hex of the `ConvertFrom-SecureString` blob, UTF-16LE text, the
/// current user's scope, no entropy. An empty value means no password and is not passed here.
pub fn decode_legacy_password(hex: &str) -> Result<Secret, SettingsError> {
    let fail = SettingsError(ERR_PASSWORD);
    let blob = from_hex(hex.trim()).ok_or(fail)?;
    let mut plain = unprotect(&blob).map_err(|_| fail)?;
    let decoded = (|| -> Result<Secret, SettingsError> {
        let (pairs, rest) = plain.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(fail);
        }
        let mut units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        let parsed = String::from_utf16(&units)
            .map(Secret::new)
            .map_err(|_| fail);
        zeroize_u16_slice(&mut units);
        parsed
    })();
    zeroize_vec(&mut plain);
    decoded
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn borrow(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
    let len =
        u32::try_from(data.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr().cast_mut(),
    })
}

/// A blob that DPAPI allocated with LocalAlloc.
#[derive(Default)]
struct LocalBlob(CRYPT_INTEGER_BLOB);

impl LocalBlob {
    fn bytes(&self) -> &[u8] {
        if self.0.pbData.is_null() {
            return &[];
        }
        // SAFETY: DPAPI returned `cbData` bytes at `pbData`; they live until `drop`.
        unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
    }
}

impl Drop for LocalBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            if self.0.cbData > 0 {
                let raw_slice = unsafe {
                    std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize)
                };
                zeroize_bytes(raw_slice);
            }
            unsafe { LocalFree(Some(HLOCAL(self.0.pbData.cast()))) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn round_trip_in_the_current_account() {
        for plain in ["test-пароль".as_bytes(), b""] {
            let blob = protect(plain).unwrap();
            if !plain.is_empty() {
                assert!(
                    !blob.windows(plain.len()).any(|w| w == plain),
                    "plaintext inside the blob"
                );
            }
            assert_eq!(unprotect(&blob).unwrap(), plain);
        }
    }

    #[test]
    fn reads_a_password_saved_by_convert_from_secure_string() {
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "ConvertTo-SecureString 'test-пароль' -AsPlainText -Force | ConvertFrom-SecureString",
            ])
            // Under PowerShell 7 this names its modules, which 5.1 finds first and cannot load.
            .env_remove("PSModulePath")
            .output()
            .expect("Windows PowerShell 5.1");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let blob = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            decode_legacy_password(&blob).unwrap().expose(),
            "test-пароль"
        );
    }

    #[test]
    fn anything_else_is_the_settings_password_error() {
        let utf16 = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let odd = hex(&protect(&[0x41, 0x00, 0x42]).unwrap());
        let lone_surrogate = hex(&protect(&[0x00, 0xD8]).unwrap());
        let not_dpapi = hex(&utf16("test-пароль"));
        for value in [
            "",
            "xyz",
            "abc",
            "+f",
            "0g",
            odd.as_str(),
            lone_surrogate.as_str(),
            not_dpapi.as_str(),
        ] {
            assert_eq!(
                decode_legacy_password(value).unwrap_err(),
                SettingsError(ERR_PASSWORD),
                "{value}"
            );
        }
        let good = hex(&protect(&utf16("test-пароль")).unwrap());
        assert_eq!(
            decode_legacy_password(&format!(" {good}\r\n"))
                .unwrap()
                .expose(),
            "test-пароль"
        );
    }
}
