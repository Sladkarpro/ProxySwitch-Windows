use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{Ordering, compiler_fence};

pub fn zeroize_bytes(buffer: &mut [u8]) {
    for byte_slot in buffer {
        unsafe {
            std::ptr::write_volatile(byte_slot, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u16_slice(buffer: &mut [u16]) {
    for unit_slot in buffer {
        unsafe {
            std::ptr::write_volatile(unit_slot, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_vec(buffer: &mut Vec<u8>) {
    let capacity = buffer.capacity();
    let ptr = buffer.as_mut_ptr();
    for offset in 0..capacity {
        unsafe {
            std::ptr::write_volatile(ptr.add(offset), 0);
        }
    }
    buffer.clear();
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_string(text: &mut String) {
    let bytes = unsafe { text.as_mut_vec() };
    zeroize_vec(bytes);
}

pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::{Secret, ZeroizingBytes, zeroize_bytes, zeroize_u16_slice, zeroize_vec};

    #[test]
    fn never_prints_the_value() {
        let secret = Secret::new("test-пароль".into());
        assert_eq!(
            format!("{secret} {secret:?} {:?}", Some(&secret)),
            "*** *** Some(***)"
        );
        assert_eq!(secret.expose(), "test-пароль");
    }

    #[test]
    fn zeroize_helpers_wipe_buffers_and_spare_capacity() {
        let mut raw_bytes = vec![0xAAu8; 32];
        zeroize_bytes(&mut raw_bytes);
        assert!(raw_bytes.iter().all(|&byte| byte == 0));

        let mut wide_units = vec![0x041Fu16; 16];
        zeroize_u16_slice(&mut wide_units);
        assert!(wide_units.iter().all(|&unit| unit == 0));

        let mut growable = Vec::with_capacity(64);
        growable.extend_from_slice(b"sensitive-proxy-password");
        let ptr = growable.as_ptr();
        let cap = growable.capacity();
        zeroize_vec(&mut growable);
        assert!(growable.is_empty());
        let wiped_allocation = unsafe { std::slice::from_raw_parts(ptr, cap) };
        assert!(wiped_allocation.iter().all(|&byte| byte == 0));

        let wrapped = ZeroizingBytes::new(b"config-with-password".to_vec());
        assert_eq!(&*wrapped, b"config-with-password");
        drop(wrapped);
    }
}
