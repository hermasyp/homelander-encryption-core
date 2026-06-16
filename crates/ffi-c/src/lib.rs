use std::ffi::{CStr, CString};
use std::os::raw::c_char;

#[no_mangle]
pub extern "C" fn homelander_core_version() -> u32 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn homelander_core_call(input: *const c_char) -> *mut c_char {
    if input.is_null() {
        return CString::new(r#"{"ok":false,"error":"null input"}"#).unwrap().into_raw();
    }
    let input = match CStr::from_ptr(input).to_str() {
        Ok(value) => value,
        Err(error) => {
            return CString::new(format!(r#"{{"ok":false,"error":"{error}"}}"#)).unwrap().into_raw();
        }
    };
    CString::new(homelander_encryption_core::call_json(input)).unwrap().into_raw()
}

#[no_mangle]
pub unsafe extern "C" fn homelander_core_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}
