// store.rs — secret storage via the Windows Credential Manager.
//
// This is the "password-manager integration" done the honest way: instead of
// depending on a third-party manager, SecureKeys uses Windows' own built-in,
// DPAPI-protected credential vault (CredWriteW/CredReadW). Secrets are stored
// under the target prefix "SecureKeys/<name>" as CRED_TYPE_GENERIC.
//
//   securekeys store <name>   enter a secret (secure window) -> vault
//   securekeys get <name>     vault -> clipboard
//   securekeys list           list stored SecureKeys secrets
//   securekeys forget <name>  delete one
//   securekeys credtest       automated write/read/delete round-trip (exit 0 = pass)

#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::c_void;
use std::ptr::null_mut;

#[repr(C)]
struct FILETIME { low: u32, high: u32 }
#[repr(C)]
struct CREDENTIALW {
    Flags: u32,
    Type: u32,
    TargetName: *mut u16,
    Comment: *mut u16,
    LastWritten: FILETIME,
    CredentialBlobSize: u32,
    CredentialBlob: *mut u8,
    Persist: u32,
    AttributeCount: u32,
    Attributes: *mut c_void,
    TargetAlias: *mut u16,
    UserName: *mut u16,
}

const CRED_TYPE_GENERIC: u32 = 1;
const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
const CRED_MAX_CREDENTIAL_BLOB_SIZE: usize = 5 * 512;
const MAX_SECRET_NAME_LEN: usize = 128;
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;

#[link(name = "advapi32")]
extern "system" {
    fn CredWriteW(cred: *const CREDENTIALW, flags: u32) -> i32;
    fn CredReadW(target: *const u16, typ: u32, flags: u32, cred: *mut *mut CREDENTIALW) -> i32;
    fn CredDeleteW(target: *const u16, typ: u32, flags: u32) -> i32;
    fn CredEnumerateW(filter: *const u16, flags: u32, count: *mut u32, creds: *mut *mut *mut CREDENTIALW) -> i32;
    fn CredFree(buf: *mut c_void);
}
#[link(name = "user32")]
extern "system" {
    fn OpenClipboard(h: isize) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: isize) -> isize;
    fn CloseClipboard() -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
    fn GlobalLock(mem: isize) -> *mut c_void;
    fn GlobalUnlock(mem: isize) -> i32;
    fn GlobalFree(mem: isize) -> isize;
    fn GetLastError() -> u32;
}

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

pub fn validate_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > MAX_SECRET_NAME_LEN {
        return Err("secret name must be 1..=128 bytes");
    }
    if name.contains("..") {
        return Err("secret name must not contain '..'");
    }
    for c in name.chars() {
        if c.is_control() || matches!(c, '\0' | '/' | '\\' | '*' | '?') {
            return Err("secret name contains forbidden characters");
        }
    }
    Ok(())
}

fn target_of(name: &str) -> String { format!("SecureKeys/{name}") }

/// Write raw secret bytes to the vault under SecureKeys/<name>. Returns success.
pub fn write(name: &str, data: &[u8]) -> bool {
    if validate_name(name).is_err() || data.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE {
        return false;
    }
    let blob_len = match u32::try_from(data.len()) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let mut tn = wide(&target_of(name));
    let mut blob = data.to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: tn.as_mut_ptr(),
        Comment: null_mut(),
        LastWritten: FILETIME { low: 0, high: 0 },
        CredentialBlobSize: blob_len,
        CredentialBlob: if blob.is_empty() { null_mut() } else { blob.as_mut_ptr() },
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: null_mut(),
        TargetAlias: null_mut(),
        UserName: null_mut(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) != 0 };
    crate::wipe::zeroize_vec_u8(&mut blob);
    ok
}

/// Read secret bytes from the vault. Returns None if absent.
pub fn read(name: &str) -> Option<Vec<u8>> {
    if validate_name(name).is_err() {
        return None;
    }
    let tn = wide(&target_of(name));
    let mut p: *mut CREDENTIALW = null_mut();
    unsafe {
        if CredReadW(tn.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 || p.is_null() {
            return None;
        }
        let c = &*p;
        let bytes = if c.CredentialBlobSize == 0 || c.CredentialBlob.is_null() {
            Vec::new()
        } else {
            let len = c.CredentialBlobSize as usize;
            let copied = std::slice::from_raw_parts(c.CredentialBlob, len).to_vec();
            crate::wipe::zeroize_bytes(std::slice::from_raw_parts_mut(c.CredentialBlob, len));
            copied
        };
        CredFree(p as *mut c_void);
        Some(bytes)
    }
}

pub fn delete(name: &str) -> bool {
    if validate_name(name).is_err() {
        return false;
    }
    let tn = wide(&target_of(name));
    unsafe { CredDeleteW(tn.as_ptr(), CRED_TYPE_GENERIC, 0) != 0 }
}

fn copy_to_clipboard(s: &str) -> bool {
    let mut data: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = match data.len().checked_mul(2) {
        Some(b) => b,
        None => {
            crate::wipe::zeroize_vec_u16(&mut data);
            return false;
        }
    };
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if mem == 0 {
            crate::wipe::zeroize_vec_u16(&mut data);
            return false;
        }
        let p = GlobalLock(mem) as *mut u16;
        if p.is_null() {
            GlobalFree(mem);
            crate::wipe::zeroize_vec_u16(&mut data);
            return false;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
        GlobalUnlock(mem);
        let ok = if OpenClipboard(0) != 0 {
            EmptyClipboard();
            let set = SetClipboardData(CF_UNICODETEXT, mem) != 0;
            if set {
                crate::wipe::set_clipboard_privacy_markers();
            }
            CloseClipboard();
            if !set {
                crate::wipe::wipe_and_free_hglobal(mem, bytes);
            }
            set
        } else {
            crate::wipe::wipe_and_free_hglobal(mem, bytes);
            false
        };
        crate::wipe::zeroize_vec_u16(&mut data);
        ok
    }
}

pub fn run_get(name: &str) -> i32 {
    if let Err(msg) = validate_name(name) {
        eprintln!("invalid secret name: {msg}");
        return 2;
    }
    match read(name) {
        Some(mut bytes) => {
            let mut s = String::from_utf8_lossy(&bytes).into_owned();
            crate::wipe::zeroize_vec_u8(&mut bytes);
            let ok = copy_to_clipboard(&s);
            crate::wipe::zeroize_string(&mut s);
            println!("'{name}': {}", if ok {
                "copied to clipboard (excluded from history/cloud; CLI get does not auto-wipe — clear it after use)"
            } else {
                "FAILED to set clipboard"
            });
            if ok { 0 } else { 1 }
        }
        None => { println!("'{name}' not found in the vault."); 1 }
    }
}

pub fn run_forget(name: &str) -> i32 {
    if let Err(msg) = validate_name(name) {
        eprintln!("invalid secret name: {msg}");
        return 2;
    }
    if delete(name) { println!("deleted '{name}'."); 0 }
    else { println!("'{name}' not found."); 1 }
}

pub fn run_list() -> i32 {
    let filter = wide("SecureKeys/*");
    let mut count: u32 = 0;
    let mut arr: *mut *mut CREDENTIALW = null_mut();
    unsafe {
        if CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut arr) == 0 {
            let e = GetLastError();
            if e == 1168 { println!("no SecureKeys secrets stored."); return 0; } // ERROR_NOT_FOUND
            println!("enumerate failed (err {e})");
            return 1;
        }
        if arr.is_null() {
            println!("no SecureKeys secrets stored.");
            return 0;
        }
        println!("stored SecureKeys secrets ({count}):");
        for i in 0..count as isize {
            let entry = *arr.offset(i);
            if entry.is_null() {
                continue;
            }
            let c = &*entry;
            if c.TargetName.is_null() {
                continue;
            }
            let mut len = 0;
            while *c.TargetName.add(len) != 0 { len += 1; }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(c.TargetName, len));
            println!("  {}", name.strip_prefix("SecureKeys/").unwrap_or(&name));
        }
        CredFree(arr as *mut c_void);
    }
    0
}

/// Automated proof: write a test secret, read it back, confirm, then delete.
pub fn run_credtest() -> i32 {
    let name = "__credtest__";
    let secret = "vault-round-trip-世界-7788";
    let wrote = write(name, secret.as_bytes());
    let got = read(name).map(|mut b| {
        let s = String::from_utf8_lossy(&b).into_owned();
        crate::wipe::zeroize_vec_u8(&mut b);
        s
    });
    let deleted = delete(name);
    let gone = read(name).is_none();
    println!("Windows Credential Manager round-trip:");
    println!("  write  : {}", if wrote { "ok" } else { "FAILED" });
    println!("  read   : {}", got.as_deref().unwrap_or("(none)"));
    println!("  delete : {} (absent after delete: {})", if deleted { "ok" } else { "FAILED" }, gone);
    let pass = wrote && got.as_deref() == Some(secret) && deleted && gone;
    println!("RESULT: {}", if pass { "PASS" } else { "FAIL" });
    if pass { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_name_validation_rejects_injection_and_wildcards() {
        assert!(validate_name("github-token").is_ok());
        assert!(validate_name("wallet.seed_1").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(MAX_SECRET_NAME_LEN + 1)).is_err());
        assert!(validate_name("bad\0name").is_err());
        assert!(validate_name("bad*").is_err());
        assert!(validate_name("bad?").is_err());
        assert!(validate_name("../other").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("a\\b").is_err());
        assert!(validate_name("bad\nname").is_err());
        assert!(!write("bad*", b"secret"));
        assert!(!write("oversize", &vec![b'x'; CRED_MAX_CREDENTIAL_BLOB_SIZE + 1]));
    }
}
