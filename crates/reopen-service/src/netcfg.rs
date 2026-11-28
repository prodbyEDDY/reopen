//! Windows network configuration helpers used by the engine:
//! adapter/DNS snapshot capture, execution of the DNS command plans from `reopen_core::dns`,
//! network fingerprint (gateway MAC) and interface index lookup for the sing-box TUN.
//!
//! Every external program is started by absolute path from `%SystemRoot%\System32`
//! with `CREATE_NO_WINDOW`, never through a shell, and with fixed argument vectors.

use reopen_core::dns::{
    AdapterDnsBackup, DnsCommandRunner, DnsError, DnsSnapshot, SystemCommandSpec,
};
use serde::Deserialize;
use std::net::IpAddr;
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
        "sc" => sys.join("sc.exe"),
        "powershell" => sys.join("WindowsPowerShell").join("v1.0").join("powershell.exe"),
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

fn run_powershell(script: &str) -> Result<String, DnsError> {
    let args = vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"),
    ];
    let (ok, out) = run_hidden("powershell", &args)?;
    if !ok {
        return Err(DnsError::CommandFailed("powershell script failed".into()));
    }
    Ok(out)
}

/// Executes DNS command plans for real. The plan itself is produced by `reopen_core::dns`.
pub struct SystemDnsRunner;

impl DnsCommandRunner for SystemDnsRunner {
    fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError> {
        let (ok, out) = run_hidden(&cmd.program, &cmd.args)?;
        let is_doh_template = cmd.args.iter().any(|a| a == "encryption");
        if !ok && !is_doh_template {
            // `netsh dns add encryption` fails on Windows 10 or when the template already
            // exists — that is not fatal. Everything else is.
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

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdapterInfo {
    pub name: String,
    pub index: u32,
    #[serde(default)]
    pub guid: String,
    /// Static IPv4 DNS servers (registry `NameServer`), empty when DHCP.
    #[serde(default)]
    pub v4: String,
    /// DHCP-provided IPv4 DNS servers (registry `DhcpNameServer`).
    #[serde(default)]
    pub v4dhcp: String,
    #[serde(default)]
    pub v6: String,
    #[serde(default)]
    pub v6dhcp: String,
    #[serde(default)]
    pub gw: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub desc: String,
    /// First IPv4 address of the adapter (used to send checks outside our own TUN).
    #[serde(default)]
    pub ip4: String,
}

fn split_servers(raw: &str) -> Vec<String> {
    raw.split([',', ' ', ';'])
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .map(|s| s.to_string())
        .collect()
}

impl AdapterInfo {
    pub fn static_v4(&self) -> Vec<String> {
        split_servers(&self.v4)
    }
    pub fn static_v6(&self) -> Vec<String> {
        split_servers(&self.v6)
    }
    /// The resolvers the ISP/router actually gave this adapter (static ones win).
    pub fn isp_resolvers_v4(&self) -> Vec<IpAddr> {
        let st = self.static_v4();
        let list = if st.is_empty() { split_servers(&self.v4dhcp) } else { st };
        list.iter().filter_map(|s| s.parse().ok()).collect()
    }
    fn is_own_tunnel(&self) -> bool {
        let n = self.name.to_ascii_lowercase();
        let d = self.desc.to_ascii_lowercase();
        n == reopen_core::singbox::TUN_INTERFACE_NAME.to_ascii_lowercase()
            || d.contains("wintun") && n.contains("reopen")
    }
}

const ADAPTERS_SCRIPT: &str = r#"
$ErrorActionPreference='SilentlyContinue'
$out=@()
foreach($c in Get-NetIPConfiguration) {
  if ($c.NetAdapter.Status -ne 'Up') { continue }
  if (-not ($c.IPv4DefaultGateway -or $c.IPv6DefaultGateway)) { continue }
  $g=$c.NetAdapter.InterfaceGuid
  $p4=Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g"
  $p6=Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g"
  $gw=($c.IPv4DefaultGateway | Select-Object -First 1).NextHop
  $mac=''
  if ($gw) {
    try { [void](New-Object System.Net.NetworkInformation.Ping).Send($gw, 300) } catch {}
    $mac=(Get-NetNeighbor -IPAddress $gw | Where-Object { $_.State -ne 'Unreachable' } | Select-Object -First 1).LinkLayerAddress
  }
  $ip4=($c.IPv4Address | Select-Object -First 1).IPAddress
  $out+=[pscustomobject]@{name=[string]$c.InterfaceAlias;index=[int]$c.InterfaceIndex;guid=[string]$g;v4=[string]$p4.NameServer;v4dhcp=[string]$p4.DhcpNameServer;v6=[string]$p6.NameServer;v6dhcp=[string]$p6.DhcpNameServer;gw=[string]$gw;mac=[string]$mac;desc=[string]$c.NetAdapter.InterfaceDescription;ip4=[string]$ip4}
}
ConvertTo-Json -InputObject @($out) -Compress
"#;

/// Lists active adapters that have a default route (our own TUN excluded).
pub fn list_active_adapters() -> Result<Vec<AdapterInfo>, DnsError> {
    let raw = run_powershell(ADAPTERS_SCRIPT)?;
    let json_start = raw.find('[').unwrap_or(0);
    let list: Vec<AdapterInfo> = serde_json::from_str(raw[json_start..].trim())
        .map_err(|e| DnsError::CommandFailed(format!("adapter json: {e}")))?;
    Ok(list.into_iter().filter(|a| !a.is_own_tunnel()).collect())
}

/// Builds a DNS snapshot of the given adapters before Safe DNS is applied.
pub fn snapshot_from_adapters(adapters: &[AdapterInfo]) -> DnsSnapshot {
    DnsSnapshot {
        captured_at: chrono::Utc::now(),
        applied_safe_dns: false,
        adapters: adapters
            .iter()
            .map(|a| {
                let v4 = a.static_v4();
                let v6 = a.static_v6();
                AdapterDnsBackup {
                    name: a.name.clone(),
                    ipv4_dhcp: v4.is_empty(),
                    ipv4_servers: v4,
                    ipv6_dhcp: v6.is_empty(),
                    ipv6_servers: v6,
                }
            })
            .collect(),
    }
}

/// Returns (gateway MAC, SSID) of the primary adapter for the anonymous network profile id.
pub fn network_fingerprint(adapters: &[AdapterInfo]) -> (String, String) {
    let primary = adapters
        .iter()
        .find(|a| !a.gw.is_empty())
        .or_else(|| adapters.first());
    let mac = primary
        .map(|a| if a.mac.is_empty() { a.gw.clone() } else { a.mac.clone() })
        .unwrap_or_default();
    (mac, current_ssid().unwrap_or_default())
}

/// Best effort: SSID of the connected Wi-Fi (may be unavailable without location permission).
pub fn current_ssid() -> Option<String> {
    let (_, out) = run_hidden(
        "netsh",
        &["wlan".into(), "show".into(), "interfaces".into()],
    )
    .ok()?;
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("SSID") {
            if let Some((_, v)) = rest.split_once(':') {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Interface index by alias via Win32 (ConvertInterfaceAliasToLuid → index). Fast, no PowerShell.
#[cfg(windows)]
pub fn interface_index_fast(alias: &str) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != 0 {
        return None;
    }
    let mut index: u32 = 0;
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != 0 {
        return None;
    }
    (index != 0).then_some(index)
}

#[cfg(not(windows))]
pub fn interface_index_fast(_alias: &str) -> Option<u32> {
    None
}

/// Interface index of an adapter by alias (used to exclude the sing-box TUN from WinDivert).
pub fn interface_index_by_alias(alias: &str) -> Option<u32> {
    if !alias
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let script = format!(
        "$a=Get-NetAdapter -Name '{alias}' -ErrorAction SilentlyContinue; if ($a) {{ $a.ifIndex }}"
    );
    run_powershell(&script)
        .ok()
        .and_then(|s| s.trim().lines().last().and_then(|l| l.trim().parse().ok()))
}

/// Lower-cased "name|description" of every adapter that is Up (excluding our own TUN).
pub fn up_adapter_labels() -> Vec<String> {
    let script = "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $_.Name + '|' + $_.InterfaceDescription }";
    run_powershell(script)
        .map(|out| {
            out.lines()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .filter(|l| {
                    !l.starts_with(&format!(
                        "{}|",
                        reopen_core::singbox::TUN_INTERFACE_NAME.to_ascii_lowercase()
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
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

/// System UI culture (e.g. `ru-RU`, `vi-VN`) — last-resort country hint (Section 6.5).
pub fn system_locale() -> Option<String> {
    run_powershell("[System.Globalization.CultureInfo]::InstalledUICulture.Name")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Stops the WinDivert driver service (used by game mode and on shutdown).
/// Errors are ignored: the driver may already be unloaded or used by someone else.
pub fn stop_windivert_driver() {
    let _ = run_hidden("sc", &["stop".into(), "WinDivert".into()]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adapter_json_and_builds_snapshot() {
        let raw = r#"[{"name":"Wi-Fi","index":12,"guid":"{X}","v4":"","v4dhcp":"192.168.1.1","v6":"","v6dhcp":"fe80::1","gw":"192.168.1.1","mac":"aa-bb-cc-dd-ee-ff","desc":"Intel"},
                     {"name":"Ethernet 2","index":5,"v4":"10.0.0.53,10.0.0.54","v6":"","gw":"10.0.0.1"}]"#;
        let list: Vec<AdapterInfo> = serde_json::from_str(raw).unwrap();
        let snap = snapshot_from_adapters(&list);
        assert!(snap.adapters[0].ipv4_dhcp);
        assert!(snap.adapters[0].ipv6_dhcp);
        assert_eq!(
            list[0].isp_resolvers_v4(),
            vec!["192.168.1.1".parse::<IpAddr>().unwrap()]
        );
        assert!(!snap.adapters[1].ipv4_dhcp);
        assert_eq!(snap.adapters[1].ipv4_servers, vec!["10.0.0.53", "10.0.0.54"]);
        let (mac, _) = network_fingerprint(&list);
        assert_eq!(mac, "aa-bb-cc-dd-ee-ff");
    }

    #[test]
    fn only_allowlisted_programs_can_run() {
        assert!(run_hidden("cmd", &["/c".into(), "whoami".into()]).is_err());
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
    fn win32_interface_lookup_handles_missing_adapter() {
        assert_eq!(interface_index_fast("ReopenTun-does-not-exist-42"), None);
    }

    #[test]
    fn run_hidden_returns_output() {
        let (ok, out) = run_hidden("ipconfig", &["/?".into()]).unwrap();
        let _ = ok;
        assert!(!out.is_empty());
    }

    #[test]
    fn interface_alias_is_sanitized() {
        assert_eq!(interface_index_by_alias("x'; Remove-Item C:\\ -Recurse; '"), None);
    }
}
