// wipe.rs — volatile memory zeroization and Windows 11 clipboard privacy markers.
// Zero external dependencies: uses write_volatile + SeqCst compiler_fence so
// LLVM cannot elide secret wiping under release optimization.

#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::c_void;
use std::sync::atomic::{compiler_fence, Ordering};

const GMEM_MOVEABLE: u32 = 0x0002;

#[link(name = "user32")]
extern "system" {
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
    fn SetClipboardData(format: u32, mem: isize) -> isize;
}
#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
    fn GlobalLock(mem: isize) -> *mut c_void;
    fn GlobalUnlock(mem: isize) -> i32;
    fn GlobalFree(mem: isize) -> isize;
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a u8.
        unsafe { std::ptr::write_volatile(b, 0); }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u16(buf: &mut [u16]) {
    for x in buf.iter_mut() {
        // SAFETY: `x` is a valid, aligned mutable reference to a u16.
        unsafe { std::ptr::write_volatile(x, 0); }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_vec_u8(v: &mut Vec<u8>) {
    zeroize_bytes(v.as_mut_slice());
    v.clear();
}

pub fn zeroize_vec_u16(v: &mut Vec<u16>) {
    zeroize_u16(v.as_mut_slice());
    v.clear();
}

pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing all 0x00 bytes produces valid UTF-8 before clearing.
    unsafe { zeroize_bytes(s.as_bytes_mut()); }
    s.clear();
}

/// Wipe an HGLOBAL buffer before freeing it (e.g. if SetClipboardData failed).
pub unsafe fn wipe_and_free_hglobal(mem: isize, byte_len: usize) {
    if mem == 0 {
        return;
    }
    if byte_len > 0 {
        let p = GlobalLock(mem) as *mut u8;
        if !p.is_null() {
            zeroize_bytes(std::slice::from_raw_parts_mut(p, byte_len));
            GlobalUnlock(mem);
        }
    }
    GlobalFree(mem);
}

unsafe fn set_dword_clipboard_format(name: &str, value: u32) {
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let fmt = RegisterClipboardFormatW(wname.as_ptr());
    if fmt == 0 {
        return;
    }
    let mem = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of::<u32>());
    if mem == 0 {
        return;
    }
    let p = GlobalLock(mem) as *mut u32;
    if p.is_null() {
        GlobalFree(mem);
        return;
    }
    std::ptr::write(p, value);
    GlobalUnlock(mem);
    if SetClipboardData(fmt, mem) == 0 {
        GlobalFree(mem);
    }
}

/// Mark the current clipboard contents as sensitive so Windows 11 Clipboard
/// History (Win+V), Cloud Clipboard sync, and compliant clipboard monitors do
/// not persist or upload the secret. Must be called inside OpenClipboard().
pub unsafe fn set_clipboard_privacy_markers() {
    set_dword_clipboard_format("ExcludeClipboardContentFromMonitorProcessing", 0);
    set_dword_clipboard_format("CanIncludeInClipboardHistory", 0);
    set_dword_clipboard_format("CanUploadToCloudClipboard", 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volatile_zeroize_clears_buffers() {
        let mut b = vec![0xAAu8; 64];
        zeroize_bytes(&mut b);
        assert!(b.iter().all(|&x| x == 0));

        let mut u = vec![0x1234u16; 32];
        zeroize_u16(&mut u);
        assert!(u.iter().all(|&x| x == 0));

        let mut s = String::from("top-secret-passphrase");
        zeroize_string(&mut s);
        assert!(s.is_empty());
    }
}
