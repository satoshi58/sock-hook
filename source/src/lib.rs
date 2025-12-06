use libc::{c_int, c_void, size_t, ssize_t, sockaddr, socklen_t, sockaddr_in, AF_INET};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::ffi::{CStr, CString};
use std::fs;
use std::env;
use std::ptr;
use std::thread;
use std::time::Duration;
use std::mem;

// Define RTLD_NEXT if not available (it usually is in libc but sometimes tricky)
const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;

#[derive(Deserialize, Debug, Default)]
struct Config {
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize, Debug)]
struct Scenario {
    api: String,
    conditions: Option<Conditions>,
    action: Action,
}

#[derive(Deserialize, Debug)]
struct Conditions {
    address: Option<String>,
    port: Option<u16>,
    payload_match: Option<PayloadMatch>,
}

#[derive(Deserialize, Debug)]
struct PayloadMatch {
    #[serde(default)]
    offset: usize,
    data: String, // Hex string
}

#[derive(Deserialize, Debug)]
#[serde(tag = "type")]
enum Action {
    #[serde(rename = "wait")]
    Wait { duration_ms: u64 },
    #[serde(rename = "error")]
    Error { value: String },
    #[serde(rename = "modify")]
    Modify { port: Option<u16> },
}

static CONFIG: Lazy<Config> = Lazy::new(|| {
    if let Ok(path) = env::var("SOCK_HOOK_CONFIG") {
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(config) = serde_json::from_str(&content) {
                eprintln!("[SOCK_HOOK] Config loaded from {}", path);
                return config;
            } else {
                eprintln!("[SOCK_HOOK] Failed to parse config");
            }
        } else {
            eprintln!("[SOCK_HOOK] Failed to read config file: {}", path);
        }
    } else {
        eprintln!("[SOCK_HOOK] SOCK_HOOK_CONFIG not set");
    }
    Config::default()
});

type ConnectFn = unsafe extern "C" fn(c_int, *const sockaddr, socklen_t) -> c_int;
type SendFn = unsafe extern "C" fn(c_int, *const c_void, size_t, c_int) -> ssize_t;
type RecvFn = unsafe extern "C" fn(c_int, *mut c_void, size_t, c_int) -> ssize_t;
type SendToFn = unsafe extern "C" fn(c_int, *const c_void, size_t, c_int, *const sockaddr, socklen_t) -> ssize_t;
type RecvFromFn = unsafe extern "C" fn(c_int, *mut c_void, size_t, c_int, *mut sockaddr, *mut socklen_t) -> ssize_t;

unsafe fn get_original_connect() -> ConnectFn {
    let name = CString::new("connect").unwrap();
    let ptr = libc::dlsym(RTLD_NEXT, name.as_ptr());
    mem::transmute(ptr)
}

unsafe fn get_original_send() -> SendFn {
    let name = CString::new("send").unwrap();
    let ptr = libc::dlsym(RTLD_NEXT, name.as_ptr());
    mem::transmute(ptr)
}

unsafe fn get_original_recv() -> RecvFn {
    let name = CString::new("recv").unwrap();
    let ptr = libc::dlsym(RTLD_NEXT, name.as_ptr());
    mem::transmute(ptr)
}

unsafe fn get_original_sendto() -> SendToFn {
    let name = CString::new("sendto").unwrap();
    let ptr = libc::dlsym(RTLD_NEXT, name.as_ptr());
    mem::transmute(ptr)
}

unsafe fn get_original_recvfrom() -> RecvFromFn {
    let name = CString::new("recvfrom").unwrap();
    let ptr = libc::dlsym(RTLD_NEXT, name.as_ptr());
    mem::transmute(ptr)
}

fn match_conditions(scenario: &Scenario, addr: Option<&sockaddr_in>, buf: Option<&[u8]>) -> bool {
    if let Some(cond) = &scenario.conditions {
        // Address matching
        if let Some(target_addr) = &cond.address {
            if let Some(addr) = addr {
                let ip_bytes = addr.sin_addr.s_addr.to_ne_bytes();
                let ip_str = format!("{}.{}.{}.{}", ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                if &ip_str != target_addr {
                    return false;
                }
            } else {
                return false; // Address condition exists but no address provided
            }
        }

        // Port matching
        if let Some(target_port) = cond.port {
            if let Some(addr) = addr {
                if u16::from_be(addr.sin_port) != target_port {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Payload matching
        if let Some(pm) = &cond.payload_match {
            if let Some(buf) = buf {
                let pattern = &pm.data;
                if pattern.len() % 2 != 0 {
                    eprintln!("[SOCK_HOOK] Error: Payload match data length must be even.");
                    return false;
                }

                let byte_len = pattern.len() / 2;
                if buf.len() < pm.offset + byte_len {
                    return false;
                }

                let target_slice = &buf[pm.offset..pm.offset + byte_len];

                for (i, chunk) in pattern.as_bytes().chunks(2).enumerate() {
                    // Safe because we checked length is even and it came from String
                    let s = unsafe { std::str::from_utf8_unchecked(chunk) };
                    
                    if s == "**" {
                        continue;
                    }
                    if s.contains('*') {
                        eprintln!("[SOCK_HOOK] Error: Wildcard '*' must be used as '**' for a full byte.");
                        return false;
                    }

                    match u8::from_str_radix(s, 16) {
                        Ok(b) => {
                            if target_slice[i] != b {
                                return false;
                            }
                        }
                        Err(_) => {
                            // Invalid hex char
                            return false;
                        }
                    }
                }
            } else {
                return false;
            }
        }
    }
    true
}

fn apply_action(action: &Action) -> Option<c_int> {
    match action {
        Action::Wait { duration_ms } => {
            eprintln!("[SOCK_HOOK] Waiting {} ms", duration_ms);
            thread::sleep(Duration::from_millis(*duration_ms));
            None
        }
        Action::Error { value } => {
            eprintln!("[SOCK_HOOK] Injecting error {}", value);
            let err = match value.as_str() {
                "ECONNREFUSED" => libc::ECONNREFUSED,
                "ETIMEDOUT" => libc::ETIMEDOUT,
                "EACCES" => libc::EACCES,
                _ => libc::EPERM,
            };
            unsafe { *libc::__errno_location() = err };
            Some(-1)
        }
        Action::Modify { .. } => {
            // Modification logic is specific to the hook (e.g. changing port in connect)
            // For generic apply_action, we might just return None or handle it in the hook
            None
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn connect(sockfd: c_int, addr: *const sockaddr, addrlen: socklen_t) -> c_int {
    let original = get_original_connect();
    
    // Force load config
    Lazy::force(&CONFIG);

    let mut target_addr = addr;
    // We need to keep a modified copy alive if we modify it
    let mut modified_addr_storage: sockaddr_in;

    if !addr.is_null() && (*addr).sa_family == AF_INET as u16 {
        let addr_in = &*(addr as *const sockaddr_in);
        
        for scenario in &CONFIG.scenarios {
            if scenario.api == "connect" && match_conditions(scenario, Some(addr_in), None) {
                eprintln!("[SOCK_HOOK] Matched connect scenario");
                
                if let Some(ret) = apply_action(&scenario.action) {
                    return ret;
                }

                if let Action::Modify { port: Some(p) } = scenario.action {
                    eprintln!("[SOCK_HOOK] Modifying port to {}", p);
                    modified_addr_storage = *addr_in;
                    modified_addr_storage.sin_port = u16::to_be(p);
                    target_addr = &modified_addr_storage as *const sockaddr_in as *const sockaddr;
                }
            }
        }
    }

    original(sockfd, target_addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn send(sockfd: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t {
    let original = get_original_send();
    Lazy::force(&CONFIG);

    if !buf.is_null() {
        let data_slice = std::slice::from_raw_parts(buf as *const u8, len);
        
        for scenario in &CONFIG.scenarios {
            if scenario.api == "send" && match_conditions(scenario, None, Some(data_slice)) {
                eprintln!("[SOCK_HOOK] Matched send scenario");
                
                if let Some(ret) = apply_action(&scenario.action) {
                    return ret as ssize_t;
                }
                
                // Modify payload logic could go here if needed
            }
        }
    }

    original(sockfd, buf, len, flags)
}

#[no_mangle]
pub unsafe extern "C" fn sendto(sockfd: c_int, buf: *const c_void, len: size_t, flags: c_int, dest_addr: *const sockaddr, addrlen: socklen_t) -> ssize_t {
    let original = get_original_sendto();
    Lazy::force(&CONFIG);

    if !buf.is_null() {
        let data_slice = std::slice::from_raw_parts(buf as *const u8, len);
        let mut addr_in_opt = None;
        if !dest_addr.is_null() && (*dest_addr).sa_family == AF_INET as u16 {
             addr_in_opt = Some(&*(dest_addr as *const sockaddr_in));
        }

        // We need to keep a modified copy alive if we modify it
        let mut target_addr = dest_addr;
        let mut modified_addr_storage: sockaddr_in;

        for scenario in &CONFIG.scenarios {
            if scenario.api == "sendto" && match_conditions(scenario, addr_in_opt, Some(data_slice)) {
                eprintln!("[SOCK_HOOK] Matched sendto scenario");
                
                if let Some(ret) = apply_action(&scenario.action) {
                    return ret as ssize_t;
                }

                if let Action::Modify { port: Some(p) } = scenario.action {
                     if let Some(addr_in) = addr_in_opt {
                         eprintln!("[SOCK_HOOK] Modifying port to {} for sendto", p);
                         modified_addr_storage = *addr_in;
                         modified_addr_storage.sin_port = u16::to_be(p);
                         target_addr = &modified_addr_storage as *const sockaddr_in as *const sockaddr;
                     }
                }
            }
        }
        return original(sockfd, buf, len, flags, target_addr, addrlen);
    }
    original(sockfd, buf, len, flags, dest_addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn recvfrom(sockfd: c_int, buf: *mut c_void, len: size_t, flags: c_int, src_addr: *mut sockaddr, addrlen: *mut socklen_t) -> ssize_t {
    let original = get_original_recvfrom();
    Lazy::force(&CONFIG);

    for scenario in &CONFIG.scenarios {
        if scenario.api == "recvfrom" && match_conditions(scenario, None, None) {
             eprintln!("[SOCK_HOOK] Matched recvfrom scenario (pre)");
             if let Some(ret) = apply_action(&scenario.action) {
                 return ret as ssize_t;
             }
        }
    }
    original(sockfd, buf, len, flags, src_addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn recv(sockfd: c_int, buf: *mut c_void, len: size_t, flags: c_int) -> ssize_t {
    let original = get_original_recv();
    Lazy::force(&CONFIG);

    // Pre-execution hooks (e.g. wait)
    for scenario in &CONFIG.scenarios {
        if scenario.api == "recv" && match_conditions(scenario, None, None) {
             eprintln!("[SOCK_HOOK] Matched recv scenario (pre)");
             if let Some(ret) = apply_action(&scenario.action) {
                 return ret as ssize_t;
             }
        }
    }

    original(sockfd, buf, len, flags)
}
