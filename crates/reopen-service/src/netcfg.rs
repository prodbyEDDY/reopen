//! Changes to the Windows network configuration: DNS commands from `reopen_core::dns` and the
//! WinDivert driver. What the network looks like is read in `adapters`.
//!
//! Every external program is started by absolute path from `%SystemRoot%\System32`
//! with `CREATE_NO_WINDOW`, never through a shell, and with fixed argument vectors.

use reopen_core::dns::{DnsCommandRunner, DnsError, SystemCommandSpec};
use reopen_core::strategy::PortRange;
use std::path::PathBuf;
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn system32() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
}

fn resolve_program(program: &str) -> Result<PathBuf, DnsError> {
    let sys = system32();
    let path = match program {
        "netsh" => sys.join("netsh.exe"),
        "ipconfig" => sys.join("ipconfig.exe"),
        other => {
            return Err(DnsError::CommandFailed(format!(
                "program `{other}` is not allowed"
            )))
        }
    };
    Ok(path)
}

const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);

/// Runs an allowlisted system program hidden and returns (success, stdout+stderr).
/// Killed after 25 s so a hung tool can't block reconcile or shutdown.
pub fn run_hidden(program: &str, args: &[String]) -> Result<(bool, String), DnsError> {
    use std::io::Read;
    let exe = resolve_program(program)?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| DnsError::CommandFailed(format!("{program}: {e}")))?;
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(o) = so.as_mut() {
            let _ = o.read_to_end(&mut b);
        }
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(e) = se.as_mut() {
            let _ = e.read_to_end(&mut b);
        }
        b
    });
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if started.elapsed() < COMMAND_TIMEOUT => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    let Some(status) = status else {
        return Err(DnsError::CommandFailed(format!("{program}: timed out")));
    };
    struct Out {
        status: std::process::ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }
    let out = Out { status, stdout, stderr };
    let mut text = decode_console(&out.stdout);
    let err = decode_console(&out.stderr);
    if !err.trim().is_empty() {
        text.push('\n');
        text.push_str(&err);
    }
    Ok((out.status.success(), text))
}

/// Console tools print in the OEM code page; we only need ASCII-ish parsing, so a lossy decode is fine.
fn decode_console(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec())
        .unwrap_or_else(|_| bytes.iter().map(|&b| if b < 0x80 { b as char } else { '?' }).collect())
}

/// Executes DNS command plans for real. The plan itself is produced by `reopen_core::dns`.
pub struct SystemDnsRunner;

impl DnsCommandRunner for SystemDnsRunner {
    fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError> {
        let (ok, out) = run_hidden(&cmd.program, &cmd.args)?;
        if !ok {
            return Err(DnsError::CommandFailed(format!(
                "{} {} -> {}",
                cmd.program,
                cmd.args.first().cloned().unwrap_or_default(),
                out.trim()
            )));
        }
        Ok(out)
    }
}

/// VPN clients run a background service even when disconnected (WARP `warp-svc`, WireGuard
/// manager, ...). Such a process is a conflict only while its tunnel adapter is Up.
pub fn vpn_process_has_active_tunnel(process_name: &str, up_labels: &[String]) -> bool {
    let keys: &[&str] = match process_name {
        "warp-svc.exe" => &["warp"],
        "wireguard.exe" => &["wireguard"],
        "amneziawg.exe" => &["amnezia"],
        "openvpn.exe" => &["tap-windows", "openvpn", "ovpn-dco", "wintun"],
        _ => return true,
    };
    up_labels.iter().any(|l| keys.iter().any(|k| l.contains(k)))
}

/// Ports that Windows hands out to programs for outgoing TCP connections.
pub fn dynamic_tcp_ports() -> PortRange {
    let args = ["interface", "ipv4", "show", "dynamicport", "tcp"].map(String::from);
    run_hidden("netsh", &args)
        .ok()
        .and_then(|(_, out)| parse_dynamic_ports(&out))
        .unwrap_or(PortRange { first: 49_152, last: u16::MAX })
}

/// The labels are translated, the order is not: first port, then how many.
fn parse_dynamic_ports(out: &str) -> Option<PortRange> {
    let mut numbers = out
        .lines()
        .filter_map(|l| l.rsplit_once(':'))
        .filter_map(|(_, value)| value.trim().parse::<u32>().ok());
    let (first, count) = (numbers.next()?, numbers.next()?);
    let last = (first + count).checked_sub(1)?;
    Some(PortRange { first: u16::try_from(first).ok()?, last: u16::try_from(last).ok()? })
}

/// Unloads the WinDivert driver (game mode, upgrade, uninstall) and waits until it is gone.
/// Returns `false` if it is still loaded: another program keeps it open.
#[cfg(windows)]
pub fn stop_windivert_driver() -> bool {
    use std::time::{Duration, Instant};
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return false;
    };
    let Ok(driver) = manager.open_service("WinDivert", ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
    else {
        return true; // not loaded
    };
    let _ = driver.stop();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match driver.query_status() {
            Ok(st) if st.current_state == ServiceState::Stopped => return true,
            Ok(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => return false,
        }
    }
}

#[cfg(not(windows))]
pub fn stop_windivert_driver() -> bool {
    true
}

/// Another bypass tool that was simply deleted leaves its driver registered, and then WinDivert
/// cannot start from anywhere: Windows keeps looking for the deleted file. Removes such an entry
/// and returns `true`.
#[cfg(windows)]
pub fn remove_dead_windivert_entry() -> bool {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::DELETE;
    let Ok(driver) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service("WinDivert", access))
    else {
        return false;
    };
    let stopped = driver.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped);
    let Ok(config) = driver.query_config() else { return false };
    let path = config.executable_path.to_string_lossy().trim_matches('"').to_string();
    let file = path.strip_prefix(r"\??\").unwrap_or(&path);
    let dead = stopped && !file.is_empty() && !std::path::Path::new(file).exists();
    if dead {
        tracing::warn!("removing the WinDivert entry of a deleted program");
    }
    dead && driver.delete().is_ok()
}

#[cfg(not(windows))]
pub fn remove_dead_windivert_entry() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allowlisted_programs_can_run() {
        assert!(run_hidden("cmd", &["/c".into(), "whoami".into()]).is_err());
        assert!(run_hidden("powershell", &[]).is_err());
        assert!(resolve_program("netsh").is_ok());
    }

    #[test]
    fn idle_vpn_services_are_not_conflicts() {
        let up = vec!["wi-fi|realtek 8852ce wifi 6e pci-e nic".to_string()];
        assert!(!vpn_process_has_active_tunnel("warp-svc.exe", &up));
        let up2 = vec!["cloudflarewarp|cloudflare warp interface tunnel".to_string()];
        assert!(vpn_process_has_active_tunnel("warp-svc.exe", &up2));
        assert!(vpn_process_has_active_tunnel("goodbyedpi.exe", &up));
    }

    #[test]
    fn dynamic_ports_are_read_in_any_language() {
        let en = "\r\nProtocol tcp Dynamic Port Range\r\n-----\r\nStart Port      : 49152\r\nNumber of Ports : 16384\r\n";
        assert_eq!(parse_dynamic_ports(en), Some(PortRange { first: 49_152, last: 65_535 }));
        // Cyrillic in the OEM code page is decoded as question marks.
        let ru = "???????? tcp\r\n????????? ????      : 1025\r\n?????????? ?????? : 64510\r\n";
        assert_eq!(parse_dynamic_ports(ru), Some(PortRange { first: 1025, last: 65_534 }));
        assert_eq!(parse_dynamic_ports("nothing useful"), None);
        assert_eq!(parse_dynamic_ports("a : 60000\nb : 60000"), None);
        #[cfg(windows)]
        assert!(dynamic_tcp_ports().first > 0);
    }

    #[test]
    fn run_hidden_returns_output() {
        let (ok, out) = run_hidden("ipconfig", &["/?".into()]).unwrap();
        let _ = ok;
        assert!(!out.is_empty());
    }
}
