//! Starting a program through the UAC prompt (`runas`).
//!
//! `exe` and `params` are always fixed by the caller, never built from user-controlled text.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE,
    HWND, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

#[derive(Debug, PartialEq, Eq)]
pub enum ElevateError {
    /// The user answered "No" in the UAC prompt.
    Cancelled,
    NotFound,
    /// Could not start, timed out, or the exit code could not be read.
    Failed,
}

/// The started process. Dropping this only closes our handle, the program keeps running.
pub struct Started(HANDLE);

impl Started {
    /// Exit code if the program ended within `timeout`, `None` while it is still running.
    pub fn wait(&self, timeout: Duration) -> Option<u32> {
        let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let mut code = 0u32;
        // SAFETY: `self.0` is the process handle ShellExecuteExW handed to us
        // (SEE_MASK_NOCLOSEPROCESS); it stays open until `self` is dropped.
        let ended = unsafe {
            WaitForSingleObject(self.0, wait_ms) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.0, &mut code) != 0
        };
        ended.then_some(code)
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by `self` and closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Shows the UAC prompt and starts `exe params`. `owner` is the HWND the prompt belongs to
/// (0 = none), so that it comes to the front.
pub fn start(exe: &Path, params: &str, owner: isize, visible: bool) -> Result<Started, ElevateError> {
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let parameters = wide(OsStr::new(params));
    let directory = exe.parent().map(|d| wide(d.as_os_str()));

    // SAFETY: SHELLEXECUTEINFOW is a plain C struct; all-zero is its documented default.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.hwnd = owner as HWND;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = directory.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
    info.nShow = if visible { SW_SHOWNORMAL } else { SW_HIDE };

    // SAFETY: every string pointer in `info` is a NUL-terminated buffer alive for the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: plain thread-local error read right after the failed call.
        return Err(match unsafe { GetLastError() } {
            ERROR_CANCELLED => ElevateError::Cancelled,
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ElevateError::NotFound,
            _ => ElevateError::Failed,
        });
    }
    if info.hProcess.is_null() {
        return Err(ElevateError::Failed);
    }
    Ok(Started(info.hProcess))
}

/// Runs `exe params` elevated in a hidden window, waits for it and returns its exit code.
pub fn run(exe: &Path, params: &str, owner: isize, timeout: Duration) -> Result<u32, ElevateError> {
    start(exe, params, owner, false)?.wait(timeout).ok_or(ElevateError::Failed)
}
