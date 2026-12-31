// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

//! Single-purpose elevated utility for Windows RDP Child Session prerequisites.
//!
//! Security boundary:
//! - Accepts ONLY fixed literal flags (`--status`, `--apply`, `--allow-enable-service`).
//! - Refuses any arbitrary command, script path, service name, or helper path.
//! - Zero UIA/HID/desktop automation capabilities and zero shell execution.
//! - Never modifies Windows Firewall, `fDenyTSConnections`, or NLA settings.
//! - Never self-elevates recursively: `--apply` requires an already-elevated token.

use serde::Serialize;

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Status,
    Apply { allow_enable_service: bool },
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Mode, String> {
    let mut apply = false;
    let mut status = false;
    let mut allow_enable_service = false;
    for arg in args {
        match arg.as_str() {
            "--status" => status = true,
            "--apply" => apply = true,
            "--allow-enable-service" => allow_enable_service = true,
            other => {
                return Err(format!(
                    "Unsupported argument {other:?}. Only --status, --apply, and --allow-enable-service are permitted."
                ));
            }
        }
    }
    if apply && status {
        return Err("Cannot combine --status and --apply.".to_string());
    }
    if allow_enable_service && !apply {
        return Err("--allow-enable-service is only valid with --apply.".to_string());
    }
    if apply {
        Ok(Mode::Apply {
            allow_enable_service,
        })
    } else {
        Ok(Mode::Status)
    }
}

#[cfg(any(windows, test))]
fn is_supported_windows_edition(edition: &str) -> bool {
    let norm = edition.trim().to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "professional"
            | "professionaln"
            | "professionalworkstation"
            | "professionalworkstationn"
            | "professionaleducation"
            | "professionaleducationn"
            | "enterprise"
            | "enterprisen"
            | "enterprises"
            | "enterprisesn"
            | "enterpriseeval"
            | "enterpriseseval"
            | "iotenterprise"
            | "iotenterprises"
            | "education"
            | "educationn"
            | "serverstandard"
            | "serverdatacenter"
            | "serverstandardcor"
            | "serverdatacentereval"
            | "serverstandardeval"
    )
}

#[derive(Debug, Serialize)]
struct SetupReport {
    supported: bool,
    edition: String,
    mstscax_present: bool,
    service_state: String,
    service_start_type: String,
    child_enabled: Option<bool>,
    elevated: Option<bool>,
    prerequisites_ready: bool,
    reason: String,
}

#[cfg(not(windows))]
fn run(_mode: Mode) -> (i32, SetupReport) {
    (
        2,
        SetupReport {
            supported: false,
            edition: String::new(),
            mstscax_present: false,
            service_state: "unknown".to_string(),
            service_start_type: "unknown".to_string(),
            child_enabled: None,
            elevated: None,
            prerequisites_ready: false,
            reason:
                "Windows RDP Child Sessions are only supported on Windows 10/11 Pro/Enterprise."
                    .to_string(),
        },
    )
}

#[cfg(windows)]
mod win_impl {
    use super::{Mode, SetupReport, is_supported_windows_edition};
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, HANDLE,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::Win32::System::RemoteDesktop::{
        WTSEnableChildSessions, WTSIsChildSessionsEnabled,
    };
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
        QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START, SERVICE_BOOT_START,
        SERVICE_CHANGE_CONFIG, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_NO_CHANGE,
        SERVICE_PAUSED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_SYSTEM_START, StartServiceW,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::w;

    const SERVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(25);
    const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn read_edition_id() -> String {
        unsafe {
            let mut key = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                0,
                KEY_READ,
                &mut key,
            )
            .is_err()
            {
                return String::new();
            }
            let mut val_type = REG_VALUE_TYPE(0);
            let mut bytes: u32 = 0;
            let q1 = RegQueryValueExW(
                key,
                w!("EditionID"),
                None,
                Some(&mut val_type),
                None,
                Some(&mut bytes),
            );
            if q1.is_err() || bytes == 0 || bytes > 512 || val_type != REG_SZ {
                let _ = RegCloseKey(key);
                return String::new();
            }
            let mut buf = vec![0u8; bytes as usize];
            let q2 = RegQueryValueExW(
                key,
                w!("EditionID"),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr()),
                Some(&mut bytes),
            );
            let _ = RegCloseKey(key);
            if q2.is_err() || val_type != REG_SZ {
                return String::new();
            }
            let u16s: Vec<u16> = buf[..bytes as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&w| w != 0)
                .collect();
            String::from_utf16_lossy(&u16s).trim().to_string()
        }
    }

    fn is_mstscax_present() -> bool {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root)
            .join("System32")
            .join("mstscax.dll")
            .is_file()
    }

    fn query_token_elevated() -> Option<bool> {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return None;
            }
            let mut elev = TOKEN_ELEVATION::default();
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some((&raw mut elev).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok.then_some(elev.TokenIsElevated != 0)
        }
    }

    fn query_child_sessions_enabled() -> Option<bool> {
        unsafe {
            let mut enabled = BOOL(0);
            WTSIsChildSessionsEnabled(&mut enabled)
                .as_bool()
                .then_some(enabled.as_bool())
        }
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            x if x == SERVICE_RUNNING.0 => "running",
            x if x == SERVICE_STOPPED.0 => "stopped",
            x if x == SERVICE_START_PENDING.0 => "start_pending",
            x if x == SERVICE_STOP_PENDING.0 => "stop_pending",
            x if x == SERVICE_PAUSED.0 => "paused",
            _ => "unknown",
        }
    }

    fn start_type_name(start_type: u32) -> &'static str {
        match start_type {
            x if x == SERVICE_AUTO_START.0
                || x == SERVICE_BOOT_START.0
                || x == SERVICE_SYSTEM_START.0 =>
            {
                "auto"
            }
            x if x == SERVICE_DEMAND_START.0 => "manual",
            x if x == SERVICE_DISABLED.0 => "disabled",
            _ => "unknown",
        }
    }

    fn query_service_status(svc: SC_HANDLE) -> Option<u32> {
        unsafe {
            let mut status = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            let mut buf = vec![0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
            QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed).ok()?;
            std::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (&raw mut status).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
            Some(status.dwCurrentState.0)
        }
    }

    fn query_service_start_type(svc: SC_HANDLE) -> &'static str {
        unsafe {
            let mut needed = 0u32;
            let first = QueryServiceConfigW(svc, None, 0, &mut needed);
            if first.is_err() && GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                return "unknown";
            }
            if needed == 0 || needed > 65536 {
                return "unknown";
            }
            let mut buf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                needed,
                &mut needed,
            )
            .is_err()
            {
                return "unknown";
            }
            let cfg = &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>());
            start_type_name(cfg.dwStartType.0)
        }
    }

    fn probe_termservice() -> (String, String) {
        unsafe {
            let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
                let err = GetLastError();
                let st = if err == ERROR_ACCESS_DENIED {
                    "access_denied"
                } else {
                    "unknown"
                };
                return (st.to_string(), "unknown".to_string());
            };
            let _scm_guard = ScHandleGuard(scm);
            let svc = match OpenServiceW(
                scm,
                w!("TermService"),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            ) {
                Ok(h) => h,
                Err(_) => {
                    let err = GetLastError();
                    let st = if err == ERROR_SERVICE_DOES_NOT_EXIST {
                        "missing"
                    } else if err == ERROR_ACCESS_DENIED {
                        "access_denied"
                    } else {
                        "unknown"
                    };
                    return (st.to_string(), "unknown".to_string());
                }
            };
            let _svc_guard = ScHandleGuard(svc);
            let state = query_service_status(svc)
                .map(state_name)
                .unwrap_or("unknown");
            let start_type = query_service_start_type(svc);
            (state.to_string(), start_type.to_string())
        }
    }

    fn probe_report(reason_override: Option<String>) -> SetupReport {
        let edition = read_edition_id();
        let mstscax_present = is_mstscax_present();
        let supported = is_supported_windows_edition(&edition) && mstscax_present;
        let (service_state, service_start_type) = probe_termservice();
        let child_enabled = query_child_sessions_enabled();
        let elevated = query_token_elevated();
        let prerequisites_ready =
            supported && service_state == "running" && child_enabled == Some(true);
        let reason = reason_override.unwrap_or_else(|| {
            if !supported {
                if !mstscax_present {
                    "mstscax.dll is missing; Child Sessions are unavailable.".to_string()
                } else {
                    format!(
                        "Windows edition {:?} does not support RDP Child Sessions.",
                        edition
                    )
                }
            } else if prerequisites_ready {
                "Child Session prerequisites are ready (TermService running, Child Sessions enabled)."
                    .to_string()
            } else if service_state != "running" {
                format!("TermService is {service_state} (start={service_start_type}).")
            } else if child_enabled != Some(true) {
                "WTS Child Sessions are not enabled yet.".to_string()
            } else {
                "Child Session prerequisites are not ready.".to_string()
            }
        });
        SetupReport {
            supported,
            edition,
            mstscax_present,
            service_state,
            service_start_type,
            child_enabled,
            elevated,
            prerequisites_ready,
            reason,
        }
    }

    fn wait_for_service_state(svc: SC_HANDLE, target: u32, timeout: Duration) -> Option<u32> {
        let deadline = Instant::now() + timeout;
        loop {
            let cur = query_service_status(svc)?;
            if cur == target {
                return Some(cur);
            }
            if Instant::now() >= deadline {
                return Some(cur);
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn ensure_termservice_running(allow_enable_service: bool) -> Result<(), (i32, String)> {
        unsafe {
            let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
                .map_err(|e| (1, format!("OpenSCManagerW failed: {e}")))?;
            let _scm_guard = ScHandleGuard(scm);
            let access = SERVICE_QUERY_STATUS
                | SERVICE_QUERY_CONFIG
                | SERVICE_START
                | if allow_enable_service {
                    SERVICE_CHANGE_CONFIG
                } else {
                    0
                };
            let svc = OpenServiceW(scm, w!("TermService"), access)
                .map_err(|e| (1, format!("OpenServiceW(TermService) failed: {e}")))?;
            let _svc_guard = ScHandleGuard(svc);

            let mut cur = query_service_status(svc)
                .ok_or_else(|| (1, "QueryServiceStatusEx(TermService) failed.".to_string()))?;
            if cur == SERVICE_RUNNING.0 {
                return Ok(());
            }
            if cur == SERVICE_STOP_PENDING.0 {
                cur = wait_for_service_state(svc, SERVICE_STOPPED.0, STOP_WAIT_TIMEOUT)
                    .ok_or_else(|| {
                        (
                            1,
                            "Lost TermService status while waiting for stop.".to_string(),
                        )
                    })?;
                if cur != SERVICE_STOPPED.0 {
                    return Err((
                        1,
                        format!(
                            "TermService did not finish stopping within {}s (current={}); refusing to start.",
                            STOP_WAIT_TIMEOUT.as_secs(),
                            state_name(cur)
                        ),
                    ));
                }
            }
            if cur == SERVICE_START_PENDING.0 {
                let final_st = wait_for_service_state(svc, SERVICE_RUNNING.0, SERVICE_WAIT_TIMEOUT)
                    .unwrap_or(cur);
                return if final_st == SERVICE_RUNNING.0 {
                    Ok(())
                } else {
                    Err((
                        1,
                        format!(
                            "TermService remained {} after waiting for start.",
                            state_name(final_st)
                        ),
                    ))
                };
            }

            let start_type = query_service_start_type(svc);
            if start_type == "disabled" {
                if !allow_enable_service {
                    return Err((
                        3,
                        "TermService is disabled; re-run with --allow-enable-service to explicitly set Manual (Demand Start)."
                            .to_string(),
                    ));
                }
                ChangeServiceConfigW(
                    svc,
                    windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_DEMAND_START,
                    windows::Win32::System::Services::SERVICE_ERROR(SERVICE_NO_CHANGE),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .map_err(|e| {
                    (
                        1,
                        format!(
                            "ChangeServiceConfigW(TermService -> DemandStart) failed (may be policy-locked): {e}"
                        ),
                    )
                })?;
            }

            if let Err(err) = StartServiceW(svc, None)
                && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING
            {
                return Err((1, format!("StartServiceW(TermService) failed: {err}")));
            }
            let final_st =
                wait_for_service_state(svc, SERVICE_RUNNING.0, SERVICE_WAIT_TIMEOUT).unwrap_or(0);
            if final_st == SERVICE_RUNNING.0 {
                Ok(())
            } else {
                Err((
                    1,
                    format!(
                        "TermService did not reach RUNNING within {}s (current={}).",
                        SERVICE_WAIT_TIMEOUT.as_secs(),
                        state_name(final_st)
                    ),
                ))
            }
        }
    }

    pub(super) fn run(mode: Mode) -> (i32, SetupReport) {
        let initial = probe_report(None);
        match mode {
            Mode::Status => (0, initial),
            Mode::Apply {
                allow_enable_service,
            } => {
                if !initial.supported {
                    return (2, initial);
                }
                if initial.elevated != Some(true) {
                    return (
                        2,
                        probe_report(Some(
                            "Elevation required: run via UAC or an elevated Administrator prompt."
                                .to_string(),
                        )),
                    );
                }
                if initial.prerequisites_ready {
                    return (0, initial);
                }
                if let Err((code, msg)) = ensure_termservice_running(allow_enable_service) {
                    return (code, probe_report(Some(msg)));
                }
                if !unsafe { WTSEnableChildSessions(true) }.as_bool() {
                    let err = unsafe { GetLastError() };
                    return (
                        1,
                        probe_report(Some(format!(
                            "WTSEnableChildSessions(TRUE) failed (winerr={}).",
                            err.0
                        ))),
                    );
                }
                let final_report = probe_report(None);
                let rc = if final_report.prerequisites_ready {
                    0
                } else {
                    1
                };
                (rc, final_report)
            }
        }
    }
}

#[cfg(windows)]
fn run(mode: Mode) -> (i32, SetupReport) {
    win_impl::run(mode)
}

fn main() {
    let args = std::env::args().skip(1);
    let mode = match parse_args(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            std::process::exit(2);
        }
    };
    let (code, report) = run(mode);
    match serde_json::to_string(&report) {
        Ok(line) => println!("{line}"),
        Err(err) => {
            eprintln!("FAIL: Failed to serialize status: {err}");
            std::process::exit(1);
        }
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edition_policy_rejects_home_core_cloud_and_unknown() {
        for blocked in [
            "",
            "Core",
            "CoreSingleLanguage",
            "CoreCountrySpecific",
            "CoreN",
            "Home",
            "Cloud",
            "CloudN",
            "ProfessionalUnknown",
            "EnterpriseMystery",
            "UnknownMysteryEdition",
        ] {
            assert!(
                !is_supported_windows_edition(blocked),
                "edition {blocked:?} must not be treated as supported"
            );
        }
        for allowed in [
            "Professional",
            "ProfessionalWorkstation",
            "Enterprise",
            "EnterpriseS",
            "IoTEnterprise",
            "IoTEnterpriseS",
            "Education",
            "ServerStandard",
            "ServerDatacenter",
        ] {
            assert!(
                is_supported_windows_edition(allowed),
                "edition {allowed:?} must be supported"
            );
        }
    }

    #[test]
    fn parse_args_enforces_strict_fixed_flag_allowlist() {
        assert_eq!(parse_args(Vec::<String>::new()).unwrap(), Mode::Status);
        assert_eq!(parse_args(vec!["--status".into()]).unwrap(), Mode::Status);
        assert_eq!(
            parse_args(vec!["--apply".into()]).unwrap(),
            Mode::Apply {
                allow_enable_service: false
            }
        );
        assert_eq!(
            parse_args(vec!["--apply".into(), "--allow-enable-service".into()]).unwrap(),
            Mode::Apply {
                allow_enable_service: true
            }
        );
        assert!(parse_args(vec!["--status".into(), "--apply".into()]).is_err());
        assert!(parse_args(vec!["--allow-enable-service".into()]).is_err());
        assert!(parse_args(vec!["--service=Spooler".into()]).is_err());
        assert!(parse_args(vec!["cmd.exe".into()]).is_err());
    }
}
