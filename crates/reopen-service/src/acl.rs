use regex::Regex;
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AclError {
    #[error("invalid Windows SID format: {0}")]
    InvalidSid(String),
    #[error("failed to convert SDDL to security descriptor")]
    SddlConversionFailed,
}

/// Validates the SID of one Windows user and rejects broad well-known groups like Everyone (`WD`),
/// Authenticated Users (`AU`), or Users (`BU`). Local and domain accounts are `S-1-5-21-…`
/// (e.g. `S-1-5-21-123456789-987654321-111111111-1001`), Microsoft Entra ID ones `S-1-12-1-…`.
pub fn validate_owner_sid(sid: &str) -> Result<String, AclError> {
    static SID_RE: OnceLock<Regex> = OnceLock::new();
    let re = SID_RE.get_or_init(|| {
        Regex::new(r"^S-1-(?:5-21|12-1)(?:-[0-9]{1,10}){4}$").unwrap()
    });
    let trimmed = sid.trim();
    if !re.is_match(trimmed) {
        return Err(AclError::InvalidSid(trimmed.to_string()));
    }
    Ok(trimmed.to_string())
}

/// Builds strict SDDL DACL for `\\.\pipe\reopen` (Section 3.3):
/// - `D:P` = Protected DACL (no inherited Everyone/Users ACEs)
/// - `(A;;GA;;;SY)` = LocalSystem Full Control
/// - `(A;;GA;;;BA)` = Built-in Administrators Full Control
/// - `(A;;GRGW;;;<OWNER_SID>)` = Only the single installing interactive user gets Read/Write
pub fn build_pipe_sddl(owner_sid: Option<&str>) -> Result<String, AclError> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = owner_sid {
        let valid = validate_owner_sid(sid)?;
        sddl.push_str(&format!("(A;;GRGW;;;{valid})"));
    }
    Ok(sddl)
}

#[cfg(windows)]
pub struct SecurityDescriptorGuard {
    ptr: *mut core::ffi::c_void,
}

#[cfg(windows)]
impl SecurityDescriptorGuard {
    pub fn from_sddl(sddl: &str) -> Result<Self, AclError> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };

        let wide: Vec<u16> = OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return Err(AclError::SddlConversionFailed);
        }
        Ok(Self { ptr: sd_ptr })
    }

    pub fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.ptr
    }
}

#[cfg(windows)]
impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_strict_sddl_excluding_everyone_and_other_users() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
        let sddl = build_pipe_sddl(Some(sid)).unwrap();
        assert_eq!(
            sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-3623811015-3361044348-30300820-1001)"
        );
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("AU"));
        assert!(!sddl.contains("BU"));
    }

    #[test]
    fn rejects_broad_or_malformed_sids() {
        assert!(validate_owner_sid("S-1-1-0").is_err()); // Everyone
        assert!(validate_owner_sid("WD").is_err());
        assert!(validate_owner_sid("S-1-5-21-1-2-3-1001)(A;;GA;;;WD)").is_err());
        assert!(validate_owner_sid("S-1-5-32-544").is_err()); // Administrators
        assert!(validate_owner_sid("S-1-5-18").is_err()); // LocalSystem
    }

    #[test]
    fn accepts_work_accounts_of_entra_id() {
        let sid = "S-1-12-1-3623811015-1234567890-303008200-4294967295";
        assert_eq!(validate_owner_sid(sid).unwrap(), sid);
        assert!(build_pipe_sddl(Some(sid)).unwrap().ends_with(&format!("(A;;GRGW;;;{sid})")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_parses_generated_sddl_security_descriptor() {
        let sddl = build_pipe_sddl(Some("S-1-5-21-100-200-300-1001")).unwrap();
        let guard = SecurityDescriptorGuard::from_sddl(&sddl).unwrap();
        assert!(!guard.as_ptr().is_null());
    }
}
