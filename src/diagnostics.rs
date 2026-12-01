//! Opt-in diagnostics. No network requests, hardware identifiers or raw interface names.
use crate::protocol::ClientReport;
use serde::Serialize;
use std::env;

#[derive(Debug, Serialize)]
pub struct Quality {
    pub timezone_source: &'static str,
    pub locale_source: &'static str,
    pub proxy_source: &'static str,
    pub vpn_source: &'static str,
    pub limitations: &'static [&'static str],
}
#[derive(Debug, Serialize)]
pub struct Preview { pub report: ClientReport, pub quality: Quality }

// Locale/timezone values may be user-controlled environment strings. Reject arbitrary
// content and avoid transmitting credentials, paths, or control characters.
fn safe_label(s: String) -> Option<String> {
    (!s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.+@/".contains(&b)))
        .then_some(s)
}
#[cfg(windows)]
fn windows_locale() -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" { fn GetUserDefaultLocaleName(name: *mut u16, count: i32) -> i32; }
    let mut buffer = [0u16; 85];
    // Win32 writes at most count UTF-16 code units, including the terminating NUL.
    let n = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    if n <= 1 || n as usize > buffer.len() { return None; }
    String::from_utf16(&buffer[..n as usize - 1]).ok().and_then(safe_label)
}
#[cfg(not(windows))]
fn windows_locale() -> Option<String> { None }

fn locale() -> (Option<String>, &'static str) {
    if let Some(value) = windows_locale() { return (Some(value), "windows_user_locale"); }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(value) = env::var(key).ok().filter(|s| !s.contains('/')).and_then(safe_label) { return (Some(value), "environment"); }
    }
    (None, "unavailable")
}
#[cfg(windows)]
fn windows_system_proxy_enabled() -> bool {
    std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings", "/v", "ProxyEnable"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.contains("0x1"))
}
#[cfg(not(windows))]
fn windows_system_proxy_enabled() -> bool { false }

fn vpn_name_hint(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["tun", "tap", "utun", "wg", "ppp", "wireguard", "tailscale", "openvpn", "wintun",
     "amnezia", "sing-box", "singbox", "clash", "mihomo", "nekoray", "xray", "v2ray",
     "zerotier", "nordlynx", "mullvad", "proton"]
        .iter().any(|prefix| n.starts_with(*prefix) || n.contains(prefix))
}
fn vpn_ip_hint(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            // 100.64.0.0/10 (Tailscale / CGNAT tunnel) or 198.18.0.0/15 (Clash / sing-box fake-ip)
            (o[0] == 100 && (64..=127).contains(&o[1])) || (o[0] == 198 && (18..=19).contains(&o[1]))
        }
        std::net::IpAddr::V6(_) => false,
    }
}
#[cfg(target_os = "linux")]
fn default_route_vpn_hint() -> bool {
    std::fs::read_to_string("/proc/net/route")
        .ok()
        .is_some_and(|s| {
            s.lines().skip(1).any(|line| {
                let mut cols = line.split_whitespace();
                let iface = cols.next().unwrap_or("");
                let dest = cols.next().unwrap_or("");
                dest == "00000000" && vpn_name_hint(iface)
            })
        })
}
#[cfg(not(target_os = "linux"))]
fn default_route_vpn_hint() -> bool { false }

fn vpn_interface_hint() -> Option<bool> {
    if_addrs::get_if_addrs()
        .ok()
        .map(|ifs| ifs.iter().any(|i| vpn_name_hint(&i.name) || vpn_ip_hint(i.addr.ip())) || default_route_vpn_hint())
}
pub fn collect() -> Preview {
    let timezone = iana_time_zone::get_timezone().ok().and_then(safe_label);
    let (locale, locale_source) = locale();
    let vpn = vpn_interface_hint();
    let quality = Quality {
        timezone_source: if timezone.is_some() { "iana_time_zone" } else { "unavailable" },
        locale_source, proxy_source: "environment_presence_only",
        vpn_source: if vpn.is_some() { "interface_name_heuristic" } else { "unavailable" },
        limitations: &[
            "Client-controlled advisory signals, not proof of physical location.",
            "Proxy environment presence does not establish active proxy use; native proxy settings are not inspected.",
            "No matching interface name does not establish absence of VPN.",
            "No interface names, addresses, proxy environment values or hardware identifiers are included.",
        ],
    };
    let report = ClientReport {
        version: env!("CARGO_PKG_VERSION").into(), os: env::consts::OS.into(), arch: env::consts::ARCH.into(), timezone, locale,
        proxy_env_present: ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"].iter().any(|k| env::var_os(k).is_some_and(|x| !x.is_empty())) || windows_system_proxy_enabled(),
        vpn_interface_hint: vpn,
    };
    Preview { report, quality }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn filters_labels() {
        for s in ["de-DE", "en_US.UTF-8", "Europe/Berlin", "Etc/GMT+3"] { assert_eq!(safe_label(s.into()).as_deref(), Some(s)); }
        for s in ["", "hello world", "user:password", "line\nfeed", "https://example.com"] { assert!(safe_label(s.into()).is_none()); }
        assert!(safe_label("a".repeat(101)).is_none());
    }
    #[test] fn interface_names_are_only_hints() { assert!(vpn_name_hint("WireGuard Tunnel")); assert!(!vpn_name_hint("Ethernet 2")); }
    #[test] fn valid_preview() { assert!(collect().report.valid()); }
}
