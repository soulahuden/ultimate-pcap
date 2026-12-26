//! Console behavior that is specific to Windows. Elsewhere these functions do nothing.

/// Turns on color codes in the classic console window, which ignores them by default.
/// Returns whether colors can be used.
#[cfg(windows)]
pub fn enable_colors() -> bool {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 4;
    let mut mode = 0;
    // SAFETY: `mode` is valid for the whole call, and an invalid handle only makes the calls fail.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        GetConsoleMode(out, &mut mode) != 0 && SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// True if the window belongs to this program alone: it was started with a double click or by
/// dropping a file on it, and the window closes as soon as the program ends.
#[cfg(windows)]
pub fn own_window() -> bool {
    let mut ids = [0u32; 2];
    // SAFETY: the pointer and the length describe `ids`.
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) == 1 }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(kind: u32) -> *mut std::ffi::c_void;
    fn GetConsoleMode(handle: *mut std::ffi::c_void, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: *mut std::ffi::c_void, mode: u32) -> i32;
    fn GetConsoleProcessList(ids: *mut u32, len: u32) -> u32;
}

#[cfg(not(windows))]
pub fn enable_colors() -> bool {
    true
}

#[cfg(not(windows))]
pub fn own_window() -> bool {
    false
}
