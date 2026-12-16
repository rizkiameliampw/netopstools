use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netopstools_core::AppInfo;
use netopstools_core::console::{
    ConsoleEvent, SerialConnectParams, SessionManager, SshConnectParams, TelnetConnectParams,
    serial::{SerialPortInfo, list_serial_ports},
};
use netopstools_core::net::{
    dns::{DnsQueryReport, dns_lookup, system_dns_servers},
    icmp::{IcmpPingReply, ping_once},
    ipcalc::{IpCalcResult, calculate_ipv4},
    lanscan::{LanScanReport, LocalInterface, list_local_interfaces, scan_subnet},
    portscan::{PortScanPreset, PortScanReport, resolve_ports, scan_ports},
    tcping::{TcpPingReply, tcping_once},
    traceroute::{TraceHop, trace_single_hop},
    wifi::{WifiNetwork, scan_wifi_networks},
    wol::{WolResult, send_wol},
};
use netopstools_core::oui::{OuiDatabase, OuiLookupResult};
use netopstools_core::storage::VaultStore;
use netopstools_core::storage::mxtsessions::MxtImportSummary;
use netopstools_core::storage::vault::{
    CredentialInput, CredentialSummary, FolderRecord, SessionInput, SessionRecord,
};
use tauri::Emitter;

struct OuiState(RwLock<OuiDatabase>);
struct VaultState(Mutex<VaultStore>);
struct ConsoleState(SessionManager);
struct DataDirState(PathBuf);

fn resolve_data_dir() -> PathBuf {
    // Portable mode: if `portable.flag` exists next to the executable, keep DB & logs in `.\data\`.
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
        && exe_dir.join("portable.flag").exists()
    {
        let dir = exe_dir.join("data");
        let _ = std::fs::create_dir_all(dir.join("logs"));
        return dir;
    }

    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("NetOpsTools");
    let _ = std::fs::create_dir_all(dir.join("logs"));
    dir
}

fn make_log_path(data_dir: &PathBuf, label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let safe: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    data_dir.join("logs").join(format!("{safe}_{ts}.log"))
}

fn make_event_sink(app: tauri::AppHandle) -> netopstools_core::console::EventSink {
    Arc::new(move |evt: ConsoleEvent| {
        let _ = app.emit("console-event", &evt);
    })
}

#[tauri::command]
fn get_app_info(state: tauri::State<'_, OuiState>) -> AppInfo {
    let mut info = netopstools_core::app_info();
    if let Ok(db) = state.0.read() {
        info.oui_entries = db.len();
    }
    info
}

#[tauri::command]
async fn icmp_ping_once(
    target: String,
    seq: u32,
    timeout_ms: u64,
    payload_size: usize,
) -> IcmpPingReply {
    ping_once(&target, seq, Duration::from_millis(timeout_ms), payload_size).await
}

#[tauri::command]
async fn tcp_ping_once(
    target: String,
    port: u16,
    seq: u32,
    timeout_ms: u64,
) -> TcpPingReply {
    tcping_once(&target, port, Duration::from_millis(timeout_ms), seq).await
}

#[tauri::command]
async fn run_port_scan(
    target: String,
    preset: PortScanPreset,
    custom_ports: Option<String>,
    timeout_ms: u64,
    concurrency: usize,
) -> Result<PortScanReport, String> {
    let ports = resolve_ports(preset, custom_ports.as_deref());
    scan_ports(
        &target,
        ports,
        Duration::from_millis(timeout_ms),
        concurrency,
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_interfaces() -> Result<Vec<LocalInterface>, String> {
    list_local_interfaces().map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_lan_scan(
    cidr: String,
    timeout_ms: u64,
    concurrency: usize,
    resolve_dns: Option<bool>,
    state: tauri::State<'_, OuiState>,
) -> Result<LanScanReport, String> {
    let db = state
        .0
        .read()
        .map_err(|_| "OUI database lock poisoned".to_owned())?
        .clone();
    scan_subnet(
        &cidr,
        &db,
        Duration::from_millis(timeout_ms),
        concurrency,
        resolve_dns.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn calc_subnet(cidr: String) -> Result<IpCalcResult, String> {
    calculate_ipv4(&cidr).map_err(|e| e.to_string())
}

#[tauri::command]
fn lookup_oui(mac: String, state: tauri::State<'_, OuiState>) -> Result<OuiLookupResult, String> {
    let db = state
        .0
        .read()
        .map_err(|_| "OUI database lock poisoned".to_owned())?;
    Ok(db.lookup(&mac))
}

#[tauri::command]
fn import_oui_file(
    path: String,
    state: tauri::State<'_, OuiState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<usize, String> {
    let clean = path.trim().trim_matches('"').trim_matches('\'');
    let loaded = OuiDatabase::load_file(clean).map_err(|e| e.to_string())?;
    let count = loaded.len();
    loaded
        .save_tsv(data_dir.0.join("oui.tsv"))
        .map_err(|e| e.to_string())?;
    let mut guard = state
        .0
        .write()
        .map_err(|_| "OUI database lock poisoned".to_owned())?;
    *guard = loaded;
    Ok(count)
}

#[tauri::command]
fn import_oui_content(
    filename: String,
    content: String,
    state: tauri::State<'_, OuiState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<usize, String> {
    let lower = filename.to_ascii_lowercase();
    let loaded = if lower.ends_with(".json") {
        OuiDatabase::from_json_str(&content).map_err(|e| e.to_string())?
    } else if lower.ends_with(".csv") {
        OuiDatabase::from_csv_str(&content).map_err(|e| e.to_string())?
    } else {
        OuiDatabase::from_tsv_str(&content)
    };
    let count = loaded.len();
    loaded
        .save_tsv(data_dir.0.join("oui.tsv"))
        .map_err(|e| e.to_string())?;
    let mut guard = state
        .0
        .write()
        .map_err(|_| "OUI database lock poisoned".to_owned())?;
    *guard = loaded;
    Ok(count)
}

#[tauri::command]
async fn sync_oui_online(
    state: tauri::State<'_, OuiState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<usize, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("NetOpsTools/0.1")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client
        .get("https://standards-oui.ieee.org/oui/oui.csv")
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi server IEEE (offline?): {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Server IEEE mengembalikan HTTP {}", resp.status()));
    }

    let csv_text = resp
        .text()
        .await
        .map_err(|e| format!("Gagal membaca response OUI: {e}"))?;

    let loaded = OuiDatabase::from_csv_str(&csv_text).map_err(|e| e.to_string())?;
    let count = loaded.len();
    if count < 1000 {
        return Err(format!("Data OUI tidak valid (hanya {count} entri)"));
    }

    loaded
        .save_tsv(data_dir.0.join("oui.tsv"))
        .map_err(|e| e.to_string())?;

    let mut guard = state
        .0
        .write()
        .map_err(|_| "OUI database lock poisoned".to_owned())?;
    *guard = loaded;
    Ok(count)
}

// ---------- Phase 2: Vault, Session Tree & MobaXterm Importer ----------

#[tauri::command]
fn list_folders(vault: tauri::State<'_, VaultState>) -> Result<Vec<FolderRecord>, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.list_folders().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_folder(
    name: String,
    parent_id: Option<i64>,
    vault: tauri::State<'_, VaultState>,
) -> Result<i64, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.create_folder(&name, parent_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_folder(id: i64, vault: tauri::State<'_, VaultState>) -> Result<(), String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.delete_folder(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn move_folder(
    id: i64,
    new_parent_id: Option<i64>,
    vault: tauri::State<'_, VaultState>,
) -> Result<(), String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.move_folder(id, new_parent_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn move_session(
    session_id: i64,
    folder_id: Option<i64>,
    vault: tauri::State<'_, VaultState>,
) -> Result<(), String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.move_session(session_id, folder_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_credentials(vault: tauri::State<'_, VaultState>) -> Result<Vec<CredentialSummary>, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.list_credentials().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_credential(
    input: CredentialInput,
    vault: tauri::State<'_, VaultState>,
) -> Result<i64, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.upsert_credential(&input).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_credential(id: i64, vault: tauri::State<'_, VaultState>) -> Result<(), String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.delete_credential(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_sessions(vault: tauri::State<'_, VaultState>) -> Result<Vec<SessionRecord>, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.list_sessions().map_err(|e| e.to_string())
}

#[tauri::command]
fn upsert_session(
    input: SessionInput,
    vault: tauri::State<'_, VaultState>,
) -> Result<i64, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.upsert_session(&input).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_session(id: i64, vault: tauri::State<'_, VaultState>) -> Result<(), String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.delete_session(id).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_mxtsessions(
    path: String,
    vault: tauri::State<'_, VaultState>,
) -> Result<MxtImportSummary, String> {
    let clean = path.trim().trim_matches('"').trim_matches('\'');
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.import_mxtsessions_file(clean).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_mxtsessions_content(
    content: String,
    vault: tauri::State<'_, VaultState>,
) -> Result<MxtImportSummary, String> {
    let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
    db.import_mxtsessions_str(&content).map_err(|e| e.to_string())
}

// ---------- Phase 2: Multi-Session Console (SSH / Telnet / Serial) ----------

#[tauri::command]
fn list_com_ports() -> Result<Vec<SerialPortInfo>, String> {
    list_serial_ports().map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_ssh_session(
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    credential_id: Option<i64>,
    legacy_ssh: bool,
    auto_log: bool,
    cols: u32,
    rows: u32,
    app: tauri::AppHandle,
    vault: tauri::State<'_, VaultState>,
    console: tauri::State<'_, ConsoleState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<String, String> {
    let (resolved_user, resolved_pw, resolved_pk, resolved_pp) = if let Some(cid) = credential_id {
        let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
        let cred = db.resolve_credential(cid).map_err(|e| e.to_string())?;
        (
            cred.username,
            cred.password.map(|z| z.to_string()),
            cred.private_key.map(|z| z.to_string()),
            cred.passphrase.map(|z| z.to_string()),
        )
    } else {
        // Auto-resolve MobaXterm-style `[cred-name]` username against Vault if present.
        let raw_user = username.unwrap_or_default();
        let trimmed = raw_user.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            let profile_name = &trimmed[1..trimmed.len() - 1];
            let db = vault.0.lock().map_err(|_| "vault lock poisoned".to_owned())?;
            if let Ok(Some(cred)) = db.resolve_credential_by_name(profile_name) {
                (
                    cred.username,
                    cred.password.map(|z| z.to_string()),
                    cred.private_key.map(|z| z.to_string()),
                    cred.passphrase.map(|z| z.to_string()),
                )
            } else {
                // Profile not yet created in Vault -> prompt interactively in terminal.
                (String::new(), password, None, None)
            }
        } else {
            (trimmed.to_owned(), password, None, None)
        }
    };

    let log_path = auto_log.then(|| make_log_path(&data_dir.0, &format!("ssh_{host}")));
    let params = SshConnectParams {
        host,
        port,
        username: resolved_user,
        password: resolved_pw,
        private_key: resolved_pk,
        passphrase: resolved_pp,
        legacy_ssh,
        cols,
        rows,
        log_path,
    };

    console
        .0
        .open_ssh(params, make_event_sink(app))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_telnet_session(
    host: String,
    port: u16,
    auto_log: bool,
    cols: u32,
    rows: u32,
    app: tauri::AppHandle,
    console: tauri::State<'_, ConsoleState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<String, String> {
    let log_path = auto_log.then(|| make_log_path(&data_dir.0, &format!("telnet_{host}")));
    let params = TelnetConnectParams {
        host,
        port,
        cols,
        rows,
        log_path,
    };
    console
        .0
        .open_telnet(params, make_event_sink(app))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_serial_session(
    port_name: String,
    baud_rate: u32,
    data_bits: u8,
    parity: String,
    stop_bits: u8,
    flow_control: String,
    auto_log: bool,
    app: tauri::AppHandle,
    console: tauri::State<'_, ConsoleState>,
    data_dir: tauri::State<'_, DataDirState>,
) -> Result<String, String> {
    let log_path = auto_log.then(|| make_log_path(&data_dir.0, &format!("serial_{port_name}")));
    let params = SerialConnectParams {
        port_name,
        baud_rate,
        data_bits,
        parity,
        stop_bits,
        flow_control,
        log_path,
    };
    console
        .0
        .open_serial(params, make_event_sink(app))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn console_send_input(
    session_id: String,
    data: String,
    console: tauri::State<'_, ConsoleState>,
) -> Result<(), String> {
    console
        .0
        .send_input(&session_id, data.into_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn console_resize(
    session_id: String,
    cols: u32,
    rows: u32,
    console: tauri::State<'_, ConsoleState>,
) -> Result<(), String> {
    console
        .0
        .resize(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn console_close(
    session_id: String,
    console: tauri::State<'_, ConsoleState>,
) -> Result<(), String> {
    console.0.close(&session_id).map_err(|e| e.to_string())
}

// ---------- Phase 3: Traceroute, DNS Lookup, WiFi Scanner & Wake on LAN ----------

#[tauri::command]
async fn trace_hop(
    target: String,
    ttl: u8,
    timeout_ms: u64,
    resolve_dns: bool,
) -> TraceHop {
    trace_single_hop(&target, ttl, Duration::from_millis(timeout_ms), resolve_dns).await
}

#[tauri::command]
fn get_system_dns() -> Vec<String> {
    system_dns_servers()
}

#[tauri::command]
async fn run_dns_lookup(
    query: String,
    record_type: String,
    server: Option<String>,
    timeout_ms: u64,
) -> Result<DnsQueryReport, String> {
    dns_lookup(
        &query,
        &record_type,
        server.as_deref(),
        Duration::from_millis(timeout_ms),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn run_wifi_scan(state: tauri::State<'_, OuiState>) -> Result<Vec<WifiNetwork>, String> {
    let db = state
        .0
        .read()
        .map_err(|_| "OUI database lock poisoned".to_owned())?;
    scan_wifi_networks(&db).map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_wol_packet(
    mac: String,
    broadcast: String,
    port: u16,
) -> Result<WolResult, String> {
    send_wol(&mac, &broadcast, port)
        .await
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = resolve_data_dir();
    let db_path = data_dir.join("netopstools.db");
    let vault = VaultStore::open(&db_path).unwrap_or_else(|err| {
        eprintln!("failed to open {}: {err}; falling back to in-memory DB", db_path.display());
        VaultStore::open_in_memory().unwrap_or_else(|e| panic!("in-memory DB failed: {e}"))
    });
    let oui_override = data_dir.join("oui.tsv");
    let initial_oui = if oui_override.exists() {
        OuiDatabase::load_file(&oui_override).unwrap_or_else(|_| OuiDatabase::bundled().clone())
    } else {
        OuiDatabase::bundled().clone()
    };

    let app = tauri::Builder::default()
        .manage(OuiState(RwLock::new(initial_oui)))
        .manage(VaultState(Mutex::new(vault)))
        .manage(ConsoleState(SessionManager::new()))
        .manage(DataDirState(data_dir))
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            icmp_ping_once,
            tcp_ping_once,
            run_port_scan,
            list_interfaces,
            run_lan_scan,
            calc_subnet,
            lookup_oui,
            import_oui_file,
            import_oui_content,
            sync_oui_online,
            list_folders,
            create_folder,
            delete_folder,
            move_folder,
            move_session,
            list_credentials,
            upsert_credential,
            delete_credential,
            list_sessions,
            upsert_session,
            delete_session,
            import_mxtsessions,
            import_mxtsessions_content,
            list_com_ports,
            open_ssh_session,
            open_telnet_session,
            open_serial_session,
            console_send_input,
            console_resize,
            console_close,
            trace_hop,
            get_system_dns,
            run_dns_lookup,
            run_wifi_scan,
            send_wol_packet,
        ])
        .build(tauri::generate_context!());

    match app {
        Ok(app) => app.run(|_, _| {}),
        Err(err) => eprintln!("failed to start NetOpsTools GUI: {err}"),
    }
}
