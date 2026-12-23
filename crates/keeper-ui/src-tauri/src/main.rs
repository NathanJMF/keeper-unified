//! Cross-platform Tauri v2 desktop host for Keeper (`keeper` / `keeper.exe`).
//!
//! Enforces strict WebView boundaries:
//! - Content Security Policy locked to `'self'` in `tauri.conf.json`
//! - External `on_navigation` and `on_new_window` blocked across all windows
//! - Single-instance activation via `tauri-plugin-single-instance`
//! - System tray (`Status`, `Open Keeper`, `Pause/Resume Agent Access`, `Quit`) with graceful
//!   fallback when no StatusNotifierItem / tray host is present
//! - Pre-warmed, reused `review` modal window backed by `keeper_ui::require_mouse_decisions`

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keeper_core::sanitize_agent_display_text;
use keeper_ui::{
    attach_parent_console, is_allowed_navigation_url, is_remote_cli_subcommand,
    parse_headless_daemon_args, run_headless_daemon, run_remote_cli, spawn_session_lock_watcher,
    start_broker_server, start_consumer_server, start_mcp_connect_bridge, AccessSettingsDto,
    ActivityFilter, ActivityRow, AddPairedRemoteUserInput, AgentStatusDto,
    ClientIntegrationInstallResult, ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput,
    CreatedRemotePairingDto, EntryDetail, EntryRow, GrantRow, GrantStatus, GroupNode,
    HeadlessDaemonOptions, LiveWorkspaceConfig, LiveWorkspaceService, MockWorkspaceService,
    MoveEntryOutcome, MoveEntryToVaultInput, NextApprovalDecisionInput,
    NextApprovalDecisionOutcome, NextPendingApprovalDto, OwnerPromptSubmission,
    OwnerPromptsListDto, PairConsumerResponseDto, PairedConsumerDto, PairedRemoteUserDto,
    PendingReviewItem, RemoteOwnerPromptSubmission, RemoteReceiverStatusDto,
    RemoteUserTestResultDto, ReviewDecisionInput, ReviewDecisionOutcome, RunningBrokerServer,
    RunningMcpRunner, SavedRuleDto, SecretInput, SessionWatcherHandle, SettingsUpdateDto,
    TrustedUiInteractionDto, UpdateApplyOutcome, UpdateCheckOutcome, UpdateEntryInput,
    UpdateRemoteReceiverInput, VaultSummary, WorkspaceInstanceLock, WorkspaceService,
};
use keeper_vault::SecretText;
use parking_lot::Mutex;
use serde::Deserialize;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    webview::NewWindowResponse,
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_notification::NotificationExt;
use uuid::Uuid;

const TRAY_ICON_DEFAULT_PNG: &[u8] = include_bytes!("../icons/tray.png");
const TRAY_ICON_ALERT_PNG: &[u8] = include_bytes!("../icons/tray-alert.png");

struct TrayMenuHandles {
    status_item: MenuItem<tauri::Wry>,
    toggle_pause_item: MenuItem<tauri::Wry>,
}

struct AppState {
    service: Arc<dyn WorkspaceService>,
    live_service: Option<Arc<LiveWorkspaceService>>,
    instance_lock: Mutex<Option<WorkspaceInstanceLock>>,
    broker_server: Mutex<Option<RunningBrokerServer>>,
    consumer_server: Mutex<Option<RunningBrokerServer>>,
    mcp_runner: Mutex<Option<RunningMcpRunner>>,
    session_watcher: Mutex<Option<SessionWatcherHandle>>,
    poller_stop: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    tray_handles: Mutex<Option<TrayMenuHandles>>,
    tray_available: AtomicBool,
    tray_alert_active: AtomicBool,
    owner_prompt_count: AtomicUsize,
}

impl AppState {
    fn new(
        service: Arc<dyn WorkspaceService>,
        live_service: Option<Arc<LiveWorkspaceService>>,
        instance_lock: Option<WorkspaceInstanceLock>,
    ) -> Self {
        Self {
            service,
            live_service,
            instance_lock: Mutex::new(instance_lock),
            broker_server: Mutex::new(None),
            consumer_server: Mutex::new(None),
            mcp_runner: Mutex::new(None),
            session_watcher: Mutex::new(None),
            poller_stop: Mutex::new(None),
            tray_handles: Mutex::new(None),
            tray_available: AtomicBool::new(false),
            tray_alert_active: AtomicBool::new(false),
            owner_prompt_count: AtomicUsize::new(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DesktopCliAction {
    Version,
    RemoteCli(Vec<String>),
    Headless(Box<HeadlessDaemonOptions>),
    Gui,
}

fn parse_desktop_cli_action(args: &[String]) -> Result<DesktopCliAction, String> {
    if is_remote_cli_subcommand(args) {
        return Ok(DesktopCliAction::RemoteCli(args.to_vec()));
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        return Ok(DesktopCliAction::Version);
    }
    if !args.iter().any(|arg| arg == "--headless") {
        return Ok(DesktopCliAction::Gui);
    }
    parse_headless_daemon_args(args).map(|opts| DesktopCliAction::Headless(Box::new(opts)))
}

fn is_demo_mode_requested() -> bool {
    let cli_demo = std::env::args()
        .skip(1)
        .any(|arg| arg == "--demo" || arg == "--mock");
    let env_demo = std::env::var("KEEPER_UI_DEMO").ok().as_deref() == Some("1");
    cli_demo || env_demo
}

fn map_err(err: keeper_ui::ServiceError) -> String {
    err.to_string()
}

fn map_owner_prompt_err(err: keeper_ui::ServiceError) -> String {
    match err {
        keeper_ui::ServiceError::Locked(msg) => format!("vault_locked: {msg}"),
        keeper_ui::ServiceError::Paused(msg) => format!("paused: {msg}"),
        keeper_ui::ServiceError::Validation(msg) => format!("invalid_request: {msg}"),
        keeper_ui::ServiceError::NotFound(msg) => format!("expired: {msg}"),
        keeper_ui::ServiceError::Conflict(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("expired")
                || lower.contains("already denied")
                || lower.contains("already declined")
            {
                format!("expired: {msg}")
            } else {
                format!("conflict: {msg}")
            }
        }
        other => other.to_string(),
    }
}

fn total_pending_count(status: &AgentStatusDto, owner_prompt_count: usize) -> usize {
    status
        .pending_count
        .saturating_add(status.next_pending_count)
        .saturating_add(owner_prompt_count)
}

fn format_tray_status_label(status: &AgentStatusDto, owner_prompt_count: usize) -> String {
    let total_pending = total_pending_count(status, owner_prompt_count);
    if status.desktop_locked {
        "Status: Desktop Locked".to_string()
    } else if status.agent_paused {
        if total_pending > 0 {
            format!("Status: Paused · {total_pending} pending")
        } else {
            "Status: Agent Access Paused".to_string()
        }
    } else if total_pending > 0 {
        format!("Status: Active · {total_pending} pending")
    } else {
        "Status: Agent Access Active".to_string()
    }
}

fn format_tray_tooltip(status: &AgentStatusDto, owner_prompt_count: usize) -> String {
    let total_pending = total_pending_count(status, owner_prompt_count);
    let base = if status.desktop_locked {
        "Desktop locked"
    } else if status.agent_paused {
        "Agent access paused"
    } else {
        "Agent access active"
    };
    if total_pending > 0 && !status.desktop_locked {
        format!("Keeper — {base} · {total_pending} pending")
    } else {
        format!("Keeper — {base}")
    }
}

fn sync_tray_from_status(app: &AppHandle, state: &AppState, status: &AgentStatusDto) {
    let owner_prompt_count = state.owner_prompt_count.load(Ordering::SeqCst);
    if let Some(handles) = state.tray_handles.lock().as_ref() {
        let status_label = format_tray_status_label(status, owner_prompt_count);
        let pause_label = if status.agent_paused {
            "Resume Agent Access"
        } else {
            "Pause Agent Access"
        };
        let _ = handles.status_item.set_text(status_label);
        let _ = handles.toggle_pause_item.set_text(pause_label);
        let _ = handles
            .toggle_pause_item
            .set_enabled(status.broker_enabled && !status.desktop_locked);
    }
    if let Some(tray) = app.tray_by_id("keeper-tray") {
        let tooltip = format_tray_tooltip(status, owner_prompt_count);
        let _ = tray.set_tooltip(Some(&tooltip));
        let has_alert =
            total_pending_count(status, owner_prompt_count) > 0 && !status.desktop_locked;
        if state.tray_alert_active.swap(has_alert, Ordering::SeqCst) != has_alert {
            let icon_bytes = if has_alert {
                TRAY_ICON_ALERT_PNG
            } else {
                TRAY_ICON_DEFAULT_PNG
            };
            if let Ok(img) = Image::from_bytes(icon_bytes) {
                let _ = tray.set_icon(Some(img));
            }
        }
    }
    let _ = app.emit("workspace:status", status);
}

fn sanitize_notification_body(title: &str) -> String {
    let sanitized = sanitize_agent_display_text(title, 80);
    let stripped: String = sanitized
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '&'))
        .collect();
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        "An agent is waiting for your approval in Keeper.".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn send_owner_input_notification(app: &AppHandle, raw_title: &str) {
    let body = sanitize_notification_body(raw_title);
    if let Err(err) = app
        .notification()
        .builder()
        .title("Keeper needs your input")
        .body(&body)
        .show()
    {
        tracing::debug!("Best-effort OS notification skipped: {err}");
    }
}

fn hide_owner_prompt_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("owner-prompt") {
        let _ = win.hide();
    }
}

fn is_owner_prompt_window_visible(app: &AppHandle) -> bool {
    app.get_webview_window("owner-prompt")
        .and_then(|win| win.is_visible().ok())
        .unwrap_or(false)
}

fn is_review_window_visible(app: &AppHandle) -> bool {
    app.get_webview_window("review")
        .and_then(|win| win.is_visible().ok())
        .unwrap_or(false)
}

fn push_owner_prompt_window(app: &AppHandle, list: &OwnerPromptsListDto) {
    if let Some(win) = app.get_webview_window("owner-prompt") {
        let _ = win.emit("owner-prompt:load", list);
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn push_next_approval_window(app: &AppHandle, items: &[NextPendingApprovalDto]) {
    if let Some(win) = app.get_webview_window("owner-prompt") {
        let _ = win.emit("next-approval:load", items);
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn emit_main_workspace_refresh(app: &AppHandle) {
    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.emit("workspace:refresh", &());
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[tauri::command]
async fn get_status(state: State<'_, AppState>) -> Result<AgentStatusDto, String> {
    state.service.get_status().await.map_err(map_err)
}

#[tauri::command]
async fn list_vaults(state: State<'_, AppState>) -> Result<Vec<VaultSummary>, String> {
    state.service.list_vaults().await.map_err(map_err)
}

#[tauri::command]
async fn list_groups(
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<Vec<GroupNode>, String> {
    state.service.list_groups(&vault_id).await.map_err(map_err)
}

#[tauri::command]
async fn list_entries(
    state: State<'_, AppState>,
    vault_id: String,
    group_id: Option<String>,
    query: Option<String>,
) -> Result<Vec<EntryRow>, String> {
    state
        .service
        .list_entries(&vault_id, group_id.as_deref(), query.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn get_entry_detail(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<EntryDetail, String> {
    state
        .service
        .get_entry_detail(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn copy_entry_password(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<ClipboardCopyReceipt, String> {
    state
        .service
        .copy_entry_password(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn copy_entry_totp(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<ClipboardCopyReceipt, String> {
    state
        .service
        .copy_entry_totp(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn copy_protected_secret(
    state: State<'_, AppState>,
    secret: SecretInput,
) -> Result<ClipboardCopyReceipt, String> {
    state
        .service
        .copy_protected_secret(secret)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn unlock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    password: Option<String>,
    remember: bool,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .unlock_vault(&vault_id, password, remember)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn lock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<VaultSummary, String> {
    let summary = state.service.lock_vault(&vault_id).await.map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn forget_saved_password(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .forget_saved_password(&vault_id)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn set_vault_auto_unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    enabled: bool,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .set_vault_auto_unlock(&vault_id, enabled)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn set_vault_autonomous_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    enabled: bool,
    password: Option<String>,
    interaction: Option<TrustedUiInteractionDto>,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .set_vault_autonomous_mode(&vault_id, enabled, password, interaction)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn pair_consumer(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    password: String,
    consumer_id: String,
    allowed_exe_path: String,
    interaction: Option<TrustedUiInteractionDto>,
) -> Result<PairConsumerResponseDto, String> {
    let receipt = state
        .service
        .pair_consumer(
            &vault_id,
            password,
            &consumer_id,
            &allowed_exe_path,
            interaction,
        )
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(receipt)
}

#[tauri::command]
async fn list_consumers(state: State<'_, AppState>) -> Result<Vec<PairedConsumerDto>, String> {
    state.service.list_consumers().await.map_err(map_err)
}

#[tauri::command]
async fn revoke_consumer(
    app: AppHandle,
    state: State<'_, AppState>,
    consumer_id: String,
    interaction: Option<TrustedUiInteractionDto>,
) -> Result<bool, String> {
    let removed = state
        .service
        .revoke_consumer(&consumer_id, interaction)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(removed)
}

#[tauri::command]
async fn lock_all_vaults(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.service.lock_all_vaults().await.map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn unlock_all_vaults(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<VaultSummary>, String> {
    let summaries = state.service.unlock_all_vaults().await.map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summaries)
}

#[tauri::command]
async fn add_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    name: Option<String>,
    database_path: String,
    key_file_path: Option<String>,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .add_vault(name, database_path, key_file_path)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn remove_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<(), String> {
    state
        .service
        .remove_vault(&vault_id)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn create_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    input: CreateEntryInput,
) -> Result<EntryDetail, String> {
    let detail = state.service.create_entry(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(detail)
}

#[tauri::command]
async fn update_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    input: UpdateEntryInput,
) -> Result<EntryDetail, String> {
    let detail = state.service.update_entry(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(detail)
}

#[tauri::command]
async fn delete_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<(), String> {
    state
        .service
        .delete_entry(&vault_id, &entry_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn move_entry_to_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    input: MoveEntryToVaultInput,
) -> Result<MoveEntryOutcome, String> {
    let outcome = state
        .service
        .move_entry_to_vault(input)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(outcome)
}

#[tauri::command]
async fn create_group(
    app: AppHandle,
    state: State<'_, AppState>,
    input: CreateGroupInput,
) -> Result<GroupNode, String> {
    let node = state.service.create_group(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(node)
}

#[tauri::command]
async fn delete_group(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    group_id: String,
) -> Result<(), String> {
    state
        .service
        .delete_group(&vault_id, &group_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn check_for_updates(state: State<'_, AppState>) -> Result<UpdateCheckOutcome, String> {
    state.service.check_for_updates().await.map_err(map_err)
}

#[tauri::command]
async fn apply_update(
    state: State<'_, AppState>,
    download_url: String,
    expected_sha256: Option<String>,
) -> Result<UpdateApplyOutcome, String> {
    state
        .service
        .apply_update(download_url, expected_sha256)
        .await
        .map_err(map_err)
}

fn parse_filter_extensions(pattern: Option<&str>) -> Vec<String> {
    let raw = pattern.unwrap_or("*.kdbx");
    raw.split([';', ',', ' '])
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && *tok != "*" && *tok != "*.*")
        .map(|tok| tok.trim_start_matches("*.").trim_start_matches('.'))
        .filter(|ext| !ext.is_empty() && !ext.contains('*'))
        .map(str::to_owned)
        .collect()
}

#[tauri::command]
async fn pick_file(
    title: Option<String>,
    filter_name: Option<String>,
    filter_pattern: Option<String>,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        let title_str = title.unwrap_or_else(|| "Select KeePass File".to_owned());
        dialog = dialog.set_title(&title_str);

        let exts = parse_filter_extensions(filter_pattern.as_deref());
        if !exts.is_empty() {
            let label = filter_name.unwrap_or_else(|| "KeePass Databases".to_owned());
            let ext_refs: Vec<&str> = exts.iter().map(String::as_str).collect();
            dialog = dialog.add_filter(&label, &ext_refs);
        }
        Ok(dialog
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| !s.trim().is_empty()))
    })
    .await
    .map_err(|e| format!("File picker task failed: {e}"))?
}

#[tauri::command]
async fn set_agent_paused(
    app: AppHandle,
    state: State<'_, AppState>,
    paused: bool,
) -> Result<AgentStatusDto, String> {
    let status = state
        .service
        .set_agent_paused(paused)
        .await
        .map_err(map_err)?;
    sync_tray_from_status(&app, &state, &status);
    Ok(status)
}

#[tauri::command]
async fn list_grants(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<Vec<GrantRow>, String> {
    state
        .service
        .list_grants(query.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn extend_grant(
    state: State<'_, AppState>,
    grant_id: String,
    days: Option<u16>,
) -> Result<GrantRow, String> {
    state
        .service
        .extend_grant(&grant_id, days)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_grant_status(
    state: State<'_, AppState>,
    grant_id: String,
    status: GrantStatus,
) -> Result<GrantRow, String> {
    state
        .service
        .set_grant_status(&grant_id, status)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn reapprove_grant_credentials(
    state: State<'_, AppState>,
    grant_id: String,
) -> Result<GrantRow, String> {
    state
        .service
        .reapprove_grant_credentials(&grant_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn list_activity(
    state: State<'_, AppState>,
    filter: ActivityFilter,
) -> Result<Vec<ActivityRow>, String> {
    state.service.list_activity(&filter).await.map_err(map_err)
}

#[tauri::command]
async fn list_pending_reviews(
    state: State<'_, AppState>,
) -> Result<Vec<PendingReviewItem>, String> {
    state.service.list_pending_reviews().await.map_err(map_err)
}

#[tauri::command]
async fn list_pending_next_approvals(
    state: State<'_, AppState>,
) -> Result<Vec<NextPendingApprovalDto>, String> {
    state
        .service
        .list_pending_next_approvals()
        .await
        .map_err(map_err)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitOwnerPromptArg {
    #[serde(default)]
    vault_id: Option<String>,
    #[serde(default)]
    values: Option<BTreeMap<String, SecretText>>,
    #[serde(default)]
    secret: Option<SecretText>,
}

impl SubmitOwnerPromptArg {
    fn into_submission(self) -> Result<OwnerPromptSubmission, String> {
        match (self.secret, self.vault_id, self.values) {
            (Some(secret), None, None) => Ok(OwnerPromptSubmission::EphemeralSecret { secret }),
            (None, Some(vault_id_raw), Some(values)) => {
                let vault_id = Uuid::parse_str(vault_id_raw.trim()).map_err(|_| {
                    "invalid_request: Target vault ID must be a valid UUID.".to_owned()
                })?;
                Ok(OwnerPromptSubmission::VaultCredential { vault_id, values })
            }
            (Some(_), _, _) => Err(
                "invalid_request: Ephemeral submission must not include vault_id or values."
                    .to_owned(),
            ),
            (None, _, _) => Err(
                "invalid_request: Expected either { vault_id, values } or { secret }.".to_owned(),
            ),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitRemoteOwnerPromptArg {
    #[serde(default)]
    values: Option<BTreeMap<String, SecretText>>,
    #[serde(default)]
    secret: Option<SecretText>,
}

impl SubmitRemoteOwnerPromptArg {
    fn into_submission(self) -> Result<RemoteOwnerPromptSubmission, String> {
        match (self.values, self.secret) {
            (Some(values), None) => Ok(RemoteOwnerPromptSubmission::VaultCredential { values }),
            (None, Some(secret)) => Ok(RemoteOwnerPromptSubmission::EphemeralSecret { secret }),
            (Some(_), Some(_)) => Err(
                "invalid_request: Remote submission cannot include both values and secret."
                    .to_owned(),
            ),
            (None, None) => {
                Err("invalid_request: Expected either { values } or { secret }.".to_owned())
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyOwnerPromptArg {
    #[serde(default)]
    reason: Option<String>,
}

async fn sync_owner_prompt_queue_after_decision(
    app: &AppHandle,
    state: &AppState,
    known_status: Option<&AgentStatusDto>,
) {
    let owner_list = state.service.list_pending_owner_prompts().await.ok();
    let next_list = state.service.list_pending_next_approvals().await.ok();
    if let Some(ref list) = owner_list {
        state
            .owner_prompt_count
            .store(list.prompts.len(), Ordering::SeqCst);
    }
    if let Some(status) = known_status {
        sync_tray_from_status(app, state, status);
    } else if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(app, state, &status);
    }

    let owner_empty = owner_list
        .as_ref()
        .map(|l| l.prompts.is_empty())
        .unwrap_or(false);
    let next_empty = next_list.as_ref().map(|l| l.is_empty()).unwrap_or(false);
    if owner_empty && next_empty {
        hide_owner_prompt_window(app);
    } else if let Some(win) = app.get_webview_window("owner-prompt") {
        if win.is_visible().unwrap_or(false) {
            if let Some(ref list) = owner_list {
                if !list.prompts.is_empty() {
                    let _ = win.emit("owner-prompt:load", list);
                } else if let Some(ref next) = next_list {
                    if !next.is_empty() {
                        let _ = win.emit("next-approval:load", next);
                    }
                }
            }
        }
    }
    let _ = app.emit("workspace:refresh", &());
}

#[tauri::command]
async fn list_pending_owner_prompts(
    state: State<'_, AppState>,
) -> Result<OwnerPromptsListDto, String> {
    let list = state
        .service
        .list_pending_owner_prompts()
        .await
        .map_err(map_owner_prompt_err)?;
    state
        .owner_prompt_count
        .store(list.prompts.len(), Ordering::SeqCst);
    Ok(list)
}

#[tauri::command]
async fn submit_owner_prompt(
    app: AppHandle,
    state: State<'_, AppState>,
    prompt_id: String,
    payload: SubmitOwnerPromptArg,
) -> Result<(), String> {
    let parsed_id = Uuid::parse_str(prompt_id.trim())
        .map_err(|_| "invalid_request: Prompt ID must be a valid UUID.".to_owned())?;
    let submission = payload.into_submission()?;
    let _ = state
        .service
        .submit_owner_prompt(parsed_id, submission)
        .await
        .map_err(map_owner_prompt_err)?;
    sync_owner_prompt_queue_after_decision(&app, &state, None).await;
    Ok(())
}

#[tauri::command]
async fn submit_remote_owner_prompt(
    app: AppHandle,
    state: State<'_, AppState>,
    prompt_id: String,
    payload: SubmitRemoteOwnerPromptArg,
) -> Result<(), String> {
    let parsed_id = Uuid::parse_str(prompt_id.trim())
        .map_err(|_| "invalid_request: Prompt ID must be a valid UUID.".to_owned())?;
    let submission = payload.into_submission()?;
    state
        .service
        .submit_remote_owner_prompt(parsed_id, submission)
        .await
        .map_err(map_owner_prompt_err)?;
    sync_owner_prompt_queue_after_decision(&app, &state, None).await;
    Ok(())
}

#[tauri::command]
async fn get_remote_receiver_status(
    state: State<'_, AppState>,
) -> Result<RemoteReceiverStatusDto, String> {
    state
        .service
        .get_remote_receiver_status()
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn update_remote_receiver(
    app: AppHandle,
    state: State<'_, AppState>,
    input: UpdateRemoteReceiverInput,
) -> Result<RemoteReceiverStatusDto, String> {
    let status = state
        .service
        .update_remote_receiver(input)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(status)
}

#[tauri::command]
async fn create_remote_receiver_pairing(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
) -> Result<CreatedRemotePairingDto, String> {
    let created = state
        .service
        .create_remote_receiver_pairing(&label)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(created)
}

#[tauri::command]
async fn copy_pairing_uri_protected(
    state: State<'_, AppState>,
    uri: SecretInput,
) -> Result<(), String> {
    state
        .service
        .copy_pairing_uri_protected(uri)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn revoke_remote_receiver_pairing(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<RemoteReceiverStatusDto, String> {
    let status = state
        .service
        .revoke_remote_receiver_pairing(&id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(status)
}

#[tauri::command]
async fn list_remote_users(state: State<'_, AppState>) -> Result<Vec<PairedRemoteUserDto>, String> {
    state.service.list_remote_users().await.map_err(map_err)
}

#[tauri::command]
async fn add_remote_user(
    app: AppHandle,
    state: State<'_, AppState>,
    input: AddPairedRemoteUserInput,
) -> Result<PairedRemoteUserDto, String> {
    let added = state
        .service
        .add_remote_user(input)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(added)
}

#[tauri::command]
async fn remove_remote_user(
    app: AppHandle,
    state: State<'_, AppState>,
    alias: String,
) -> Result<(), String> {
    state
        .service
        .remove_remote_user(&alias)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn set_default_remote_user(
    app: AppHandle,
    state: State<'_, AppState>,
    alias: Option<String>,
) -> Result<(), String> {
    state
        .service
        .set_default_remote_user(alias.as_deref())
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn test_remote_user(
    state: State<'_, AppState>,
    alias: String,
) -> Result<RemoteUserTestResultDto, String> {
    state
        .service
        .test_remote_user(&alias)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn deny_owner_prompt(
    app: AppHandle,
    state: State<'_, AppState>,
    prompt_id: String,
    reason: Option<String>,
    payload: Option<DenyOwnerPromptArg>,
) -> Result<(), String> {
    let parsed_id = Uuid::parse_str(prompt_id.trim())
        .map_err(|_| "invalid_request: Prompt ID must be a valid UUID.".to_owned())?;
    let resolved_reason = reason.or_else(|| payload.and_then(|p| p.reason));
    state
        .service
        .deny_owner_prompt(parsed_id, resolved_reason)
        .await
        .map_err(map_owner_prompt_err)?;
    sync_owner_prompt_queue_after_decision(&app, &state, None).await;
    Ok(())
}

#[tauri::command]
async fn generate_owner_password(state: State<'_, AppState>) -> Result<String, String> {
    let generated = state
        .service
        .generate_owner_password()
        .await
        .map_err(map_owner_prompt_err)?;
    Ok((*generated).clone())
}

#[tauri::command]
async fn close_owner_prompt_window(app: AppHandle) -> Result<(), String> {
    hide_owner_prompt_window(&app);
    Ok(())
}

#[tauri::command]
async fn decide_next_approval(
    app: AppHandle,
    state: State<'_, AppState>,
    input: NextApprovalDecisionInput,
) -> Result<NextApprovalDecisionOutcome, String> {
    let outcome = state
        .service
        .decide_next_approval(input)
        .await
        .map_err(map_err)?;
    sync_owner_prompt_queue_after_decision(&app, &state, Some(&outcome.status)).await;
    Ok(outcome)
}

#[tauri::command]
async fn list_saved_rules(state: State<'_, AppState>) -> Result<Vec<SavedRuleDto>, String> {
    state.service.list_saved_rules().await.map_err(map_err)
}

#[tauri::command]
async fn set_saved_rule_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    rule_id: String,
    enabled: bool,
) -> Result<SavedRuleDto, String> {
    let updated = state
        .service
        .set_saved_rule_enabled(&rule_id, enabled)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(updated)
}

#[tauri::command]
async fn revoke_saved_rule(
    app: AppHandle,
    state: State<'_, AppState>,
    rule_id: String,
) -> Result<bool, String> {
    let removed = state
        .service
        .revoke_saved_rule(&rule_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(removed)
}

#[tauri::command]
async fn list_security_alerts(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<ActivityRow>, String> {
    state
        .service
        .list_security_alerts(limit)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_auto_approve_tier2(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<AccessSettingsDto, String> {
    let updated = state
        .service
        .set_auto_approve_tier2(enabled)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(updated)
}

#[tauri::command]
async fn open_review_modal(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<PendingReviewItem, String> {
    state
        .service
        .open_review_modal(&request_id)
        .await
        .map_err(map_err)
}

fn push_review_window(app: &AppHandle, item: &PendingReviewItem) {
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.emit("review:load", item);
        let _ = review_win.show();
        let _ = review_win.set_focus();
    }
}

#[tauri::command]
async fn open_review_window(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
) -> Result<PendingReviewItem, String> {
    let item = state
        .service
        .open_review_modal(&request_id)
        .await
        .map_err(map_err)?;
    push_review_window(&app, &item);
    Ok(item)
}

#[tauri::command]
async fn submit_review_decision(
    app: AppHandle,
    state: State<'_, AppState>,
    input: ReviewDecisionInput,
) -> Result<ReviewDecisionOutcome, String> {
    let outcome = state
        .service
        .submit_review_decision(input)
        .await
        .map_err(map_err)?;
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.hide();
    }
    sync_tray_from_status(&app, &state, &outcome.status);
    let _ = app.emit("workspace:refresh", &outcome);
    Ok(outcome)
}

#[tauri::command]
async fn close_review_modal(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.service.close_review_modal().await.map_err(map_err)?;
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.hide();
    }
    Ok(())
}

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> Result<AccessSettingsDto, String> {
    state.service.get_settings().await.map_err(map_err)
}

#[tauri::command]
async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: SettingsUpdateDto,
) -> Result<AccessSettingsDto, String> {
    let updated = state
        .service
        .update_settings(patch)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    Ok(updated)
}

#[tauri::command]
async fn install_client_integration(
    app: AppHandle,
    state: State<'_, AppState>,
    client_id: String,
) -> Result<ClientIntegrationInstallResult, String> {
    let result = state
        .service
        .install_client_integration(&client_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(result)
}

#[tauri::command]
async fn set_desktop_locked(
    app: AppHandle,
    state: State<'_, AppState>,
    locked: bool,
) -> Result<AgentStatusDto, String> {
    let status = state
        .service
        .set_desktop_locked(locked)
        .await
        .map_err(map_err)?;
    if locked {
        if let Some(review_win) = app.get_webview_window("review") {
            let _ = review_win.hide();
        }
        hide_owner_prompt_window(&app);
    }
    sync_tray_from_status(&app, &state, &status);
    Ok(status)
}

fn navigation_guard_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("keeper-navigation-guard")
        .on_navigation(|_webview, url| {
            let allowed = is_allowed_navigation_url(url.as_str(), cfg!(debug_assertions));
            if !allowed {
                tracing::warn!(%url, "Blocked disallowed WebView navigation");
            }
            allowed
        })
        .build()
}

fn prewarm_review_window(app: &AppHandle) -> tauri::Result<()> {
    if app.get_webview_window("review").is_some() {
        return Ok(());
    }
    let review_win = WebviewWindowBuilder::new(
        app,
        "review",
        WebviewUrl::App("index.html?mode=review".into()),
    )
    .title("Review Agent Request")
    .inner_size(640.0, 680.0)
    .resizable(true)
    .center()
    .always_on_top(true)
    .visible(false)
    .on_navigation(|url| {
        let allowed = is_allowed_navigation_url(url.as_str(), cfg!(debug_assertions));
        if !allowed {
            tracing::warn!(%url, "Blocked disallowed review modal navigation");
        }
        allowed
    })
    .on_new_window(|url, _features| {
        tracing::warn!(%url, "Blocked new window request from review modal");
        NewWindowResponse::Deny
    })
    .build()?;

    let app_handle = app.clone();
    review_win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            // Keep the hardened review modal window pre-warmed and reusable.
            api.prevent_close();
            if let Some(win) = app_handle.get_webview_window("review") {
                let _ = win.hide();
            }
            let state = app_handle.state::<AppState>();
            let service = Arc::clone(&state.service);
            tauri::async_runtime::spawn(async move {
                let _ = service.close_review_modal().await;
            });
        }
    });

    Ok(())
}

fn prewarm_owner_prompt_window(app: &AppHandle) -> tauri::Result<()> {
    if app.get_webview_window("owner-prompt").is_some() {
        return Ok(());
    }
    let prompt_win = WebviewWindowBuilder::new(
        app,
        "owner-prompt",
        WebviewUrl::App("index.html?mode=owner-prompt".into()),
    )
    .title("Keeper Request")
    .inner_size(480.0, 620.0)
    .min_inner_size(420.0, 460.0)
    .resizable(true)
    .center()
    .always_on_top(true)
    .visible(false)
    .on_navigation(|url| {
        let allowed = is_allowed_navigation_url(url.as_str(), cfg!(debug_assertions));
        if !allowed {
            tracing::warn!(%url, "Blocked disallowed owner-prompt popup navigation");
        }
        allowed
    })
    .on_new_window(|url, _features| {
        tracing::warn!(%url, "Blocked new window request from owner-prompt popup");
        NewWindowResponse::Deny
    })
    .build()?;

    let app_handle = app.clone();
    prompt_win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            // Keep the hardened owner-prompt popup window pre-warmed and reusable.
            api.prevent_close();
            hide_owner_prompt_window(&app_handle);
        }
    });

    Ok(())
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let status_item =
        MenuItem::with_id(app, "status", "Status: Initializing…", false, None::<&str>)?;
    let open_item = MenuItem::with_id(app, "open", "Open Keeper", true, None::<&str>)?;
    let pause_item = MenuItem::with_id(
        app,
        "toggle_pause",
        "Pause Agent Access",
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &open_item,
            &pause_item,
            &sep2,
            &quit_item,
        ],
    )?;

    {
        let state = app.state::<AppState>();
        *state.tray_handles.lock() = Some(TrayMenuHandles {
            status_item,
            toggle_pause_item: pause_item,
        });
    }

    let mut tray_builder = TrayIconBuilder::with_id("keeper-tray")
        .menu(&menu)
        .tooltip("Keeper")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "toggle_pause" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app_handle.state::<AppState>();
                    if let Ok(current) = state.service.get_status().await {
                        if let Ok(next) =
                            state.service.set_agent_paused(!current.agent_paused).await
                        {
                            sync_tray_from_status(&app_handle, &state, &next);
                        }
                    }
                });
            }
            "quit" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    shutdown_backend(&app_handle).await;
                    app_handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Ok(icon) = Image::from_bytes(TRAY_ICON_DEFAULT_PNG) {
        tray_builder = tray_builder.icon(icon);
    } else if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    tray_builder.build(app)?;

    Ok(())
}

async fn shutdown_backend(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if let Some(stop_tx) = state.poller_stop.lock().take() {
        let _ = stop_tx.send(true);
    }
    let runner = state.mcp_runner.lock().take();
    if let Some(mut runner) = runner {
        let _ = tokio::task::spawn_blocking(move || runner.shutdown()).await;
    }
    if let Some(live) = state.live_service.as_ref() {
        live.stop_remote_receiver().await;
        live.shutdown_cleanup();
    }
    let _ = state.service.lock_all_vaults().await;
    let watcher = state.session_watcher.lock().take();
    if let Some(w) = watcher {
        w.stop();
    }
    let consumer = state.consumer_server.lock().take();
    if let Some(srv) = consumer {
        srv.shutdown().await;
    }
    let broker = state.broker_server.lock().take();
    if let Some(srv) = broker {
        srv.shutdown().await;
    }
    let _ = state.instance_lock.lock().take();
}

fn next_popup_review_id(
    review_ids: &[String],
    seen_reviews: &mut HashSet<String>,
    popups_enabled: bool,
    desktop_locked: bool,
    modal_active: bool,
) -> Option<String> {
    if !popups_enabled {
        for id in review_ids {
            seen_reviews.insert(id.clone());
        }
        return None;
    }
    if desktop_locked || modal_active {
        return None;
    }
    review_ids
        .iter()
        .find(|id| !seen_reviews.contains(*id))
        .cloned()
}

fn collect_new_popup_owner_prompt_ids(
    prompt_ids: &[Uuid],
    seen_prompts: &mut HashSet<Uuid>,
    popups_enabled: bool,
    desktop_locked: bool,
    review_modal_active: bool,
) -> Vec<Uuid> {
    if !popups_enabled {
        for id in prompt_ids {
            seen_prompts.insert(*id);
        }
        return Vec::new();
    }
    if desktop_locked || review_modal_active {
        return Vec::new();
    }
    prompt_ids
        .iter()
        .copied()
        .filter(|id| !seen_prompts.contains(id))
        .collect()
}

fn collect_new_popup_next_approval_ids(
    approval_ids: &[String],
    seen_approvals: &mut HashSet<String>,
    popups_enabled: bool,
    desktop_locked: bool,
    review_modal_active: bool,
    owner_prompt_active: bool,
) -> Vec<String> {
    if !popups_enabled {
        for id in approval_ids {
            seen_approvals.insert(id.clone());
        }
        return Vec::new();
    }
    if desktop_locked || review_modal_active || owner_prompt_active {
        return Vec::new();
    }
    approval_ids
        .iter()
        .filter(|id| !seen_approvals.contains(*id))
        .cloned()
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspacePollSnapshot {
    pending_count: usize,
    next_pending_count: usize,
    security_alert_count: usize,
    desktop_locked: bool,
    session_lock_unavailable: bool,
    agent_paused: bool,
    active_token_count: usize,
    unlocked_vault_count: usize,
    total_vault_count: usize,
    state_revision: u64,
    review_ids: Vec<String>,
    owner_prompt_ids: Vec<Uuid>,
    next_pending_ids: Vec<String>,
}

impl WorkspacePollSnapshot {
    fn from_state(
        status: &AgentStatusDto,
        state_revision: u64,
        review_ids: Vec<String>,
        owner_prompt_ids: Vec<Uuid>,
        next_pending_ids: Vec<String>,
    ) -> Self {
        Self {
            pending_count: status.pending_count,
            next_pending_count: status.next_pending_count,
            security_alert_count: status.security_alert_count,
            desktop_locked: status.desktop_locked,
            session_lock_unavailable: status.session_lock_unavailable,
            agent_paused: status.agent_paused,
            active_token_count: status.active_token_count,
            unlocked_vault_count: status.unlocked_vault_count,
            total_vault_count: status.total_vault_count,
            state_revision,
            review_ids,
            owner_prompt_ids,
            next_pending_ids,
        }
    }
}

fn spawn_workspace_poller(app: AppHandle) -> tokio::sync::watch::Sender<bool> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tauri::async_runtime::spawn(async move {
        let mut seen_reviews: HashSet<String> = HashSet::new();
        let mut seen_owner_prompts: HashSet<Uuid> = HashSet::new();
        let mut seen_next_approvals: HashSet<String> = HashSet::new();
        let mut last_snapshot: Option<WorkspacePollSnapshot> = None;
        let mut change_rx = app.state::<AppState>().service.subscribe_state_changes();

        loop {
            if *stop_rx.borrow() {
                break;
            }

            // Mark the watch receiver seen before reading state so any mutation arriving while
            // we collect the snapshot triggers another immediate wakeup on the next loop pass.
            if let Some(rx) = change_rx.as_mut() {
                let _ = *rx.borrow_and_update();
            }

            let state = app.state::<AppState>();
            let mut recovered_from_lock = false;
            let status_res = if let Some(live) = state.live_service.as_ref() {
                match live.get_status().await {
                    Ok(s) if s.desktop_locked => {
                        let synced = live.sync_session_lock_from_monitor().await;
                        if let Ok(ref next) = synced {
                            if !next.desktop_locked {
                                recovered_from_lock = true;
                            }
                        }
                        synced
                    }
                    other => other,
                }
            } else {
                state.service.get_status().await
            };
            if let Ok(status) = status_res {
                if status.desktop_locked && is_owner_prompt_window_visible(&app) {
                    hide_owner_prompt_window(&app);
                }

                let reviews_opt = if status.pending_count == 0 {
                    Some(Vec::new())
                } else {
                    state.service.list_pending_reviews().await.ok()
                };
                let owner_prompts_list = state.service.list_pending_owner_prompts().await.ok();
                let next_approvals_list = state.service.list_pending_next_approvals().await.ok();

                let owner_prompt_ids: Vec<Uuid> = owner_prompts_list
                    .as_ref()
                    .map(|list| list.prompts.iter().map(|p| p.id).collect())
                    .unwrap_or_default();
                let next_pending_ids: Vec<String> = next_approvals_list
                    .as_ref()
                    .map(|list| list.iter().map(|a| a.request_id.clone()).collect())
                    .unwrap_or_default();

                state
                    .owner_prompt_count
                    .store(owner_prompt_ids.len(), Ordering::SeqCst);

                let current_owner_ids: HashSet<Uuid> = owner_prompt_ids.iter().copied().collect();
                seen_owner_prompts.retain(|id| current_owner_ids.contains(id));

                let current_next_ids: HashSet<String> = next_pending_ids.iter().cloned().collect();
                seen_next_approvals.retain(|id| current_next_ids.contains(id));

                if owner_prompt_ids.is_empty()
                    && next_pending_ids.is_empty()
                    && is_owner_prompt_window_visible(&app)
                {
                    hide_owner_prompt_window(&app);
                }

                if let Some(reviews) = reviews_opt {
                    let review_ids: Vec<String> =
                        reviews.iter().map(|r| r.request_id.clone()).collect();
                    let current_ids: HashSet<String> = review_ids.iter().cloned().collect();
                    seen_reviews.retain(|id| current_ids.contains(id));

                    let state_revision = state.service.state_revision();
                    let snapshot = WorkspacePollSnapshot::from_state(
                        &status,
                        state_revision,
                        review_ids.clone(),
                        owner_prompt_ids.clone(),
                        next_pending_ids.clone(),
                    );
                    if last_snapshot.as_ref() != Some(&snapshot) {
                        sync_tray_from_status(&app, &state, &status);
                        if last_snapshot.is_some() || recovered_from_lock {
                            let _ = app.emit("workspace:refresh", &());
                        }
                        last_snapshot = Some(snapshot);
                    }

                    let popups_enabled = state.service.request_popups_enabled();
                    let review_modal_active =
                        state.service.has_active_review_modal() || is_review_window_visible(&app);

                    let mut popped_owner_window = false;
                    let new_owner_ids = collect_new_popup_owner_prompt_ids(
                        &owner_prompt_ids,
                        &mut seen_owner_prompts,
                        popups_enabled,
                        status.desktop_locked,
                        review_modal_active,
                    );
                    if !new_owner_ids.is_empty() {
                        if let Some(ref list) = owner_prompts_list {
                            for id in &new_owner_ids {
                                seen_owner_prompts.insert(*id);
                                if let Some(prompt) = list.prompts.iter().find(|p| p.id == *id) {
                                    send_owner_input_notification(&app, &prompt.title);
                                }
                            }
                            push_owner_prompt_window(&app, list);
                            emit_main_workspace_refresh(&app);
                            popped_owner_window = true;
                        }
                    }

                    let owner_prompt_active = !owner_prompt_ids.is_empty();
                    let new_next_ids = collect_new_popup_next_approval_ids(
                        &next_pending_ids,
                        &mut seen_next_approvals,
                        popups_enabled,
                        status.desktop_locked,
                        review_modal_active,
                        owner_prompt_active,
                    );
                    if !new_next_ids.is_empty() {
                        if let Some(ref next_items) = next_approvals_list {
                            for id in &new_next_ids {
                                seen_next_approvals.insert(id.clone());
                                if let Some(item) = next_items.iter().find(|a| a.request_id == *id)
                                {
                                    let notif_title = if item.summary.trim().is_empty() {
                                        item.entry_title.as_str()
                                    } else {
                                        item.summary.as_str()
                                    };
                                    send_owner_input_notification(&app, notif_title);
                                }
                            }
                            push_next_approval_window(&app, next_items);
                            emit_main_workspace_refresh(&app);
                            popped_owner_window = true;
                        }
                    }

                    let owner_window_active =
                        popped_owner_window || is_owner_prompt_window_visible(&app);
                    if let Some(request_id) = next_popup_review_id(
                        &review_ids,
                        &mut seen_reviews,
                        popups_enabled,
                        status.desktop_locked,
                        review_modal_active || owner_window_active,
                    ) {
                        if let Ok(opened) = state.service.open_review_modal(&request_id).await {
                            seen_reviews.insert(request_id);
                            push_review_window(&app, &opened);
                        }
                    }
                }
            }

            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = async {
                    if let Some(rx) = change_rx.as_mut() {
                        let _ = rx.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    });
    stop_tx
}

fn report_fatal_startup_error(title: &str, detail: &str) {
    tracing::error!("{title}: {detail}");
    eprintln!("{title}: {detail}");
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        const MB_OK: u32 = 0x0000_0000;
        const MB_ICONERROR: u32 = 0x0000_0010;

        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hwnd: *mut c_void,
                text: *const u16,
                caption: *const u16,
                utype: u32,
            ) -> i32;
        }

        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let detail_w: Vec<u16> = detail.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                detail_w.as_ptr(),
                title_w.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
}

fn main() {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    match parse_desktop_cli_action(&cli_args) {
        Ok(DesktopCliAction::Version) => {
            attach_parent_console();
            println!("keeper {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Ok(DesktopCliAction::RemoteCli(args)) => {
            attach_parent_console();
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("keeper failed to initialize async runtime: {err}");
                    std::process::exit(1);
                }
            };
            if let Err(err) = rt.block_on(run_remote_cli(&args)) {
                eprintln!("keeper error: {err}");
                std::process::exit(1);
            }
            return;
        }
        Ok(DesktopCliAction::Headless(options)) => {
            attach_parent_console();
            let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
            let _ = tracing_subscriber::fmt()
                .with_env_filter(env_filter)
                .with_writer(std::io::stderr)
                .try_init();

            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("keeper --headless failed to initialize async runtime: {err}");
                    std::process::exit(1);
                }
            };
            if let Err(err) = rt.block_on(run_headless_daemon(*options)) {
                eprintln!("keeper --headless error: {err}");
                std::process::exit(1);
            }
            return;
        }
        Ok(DesktopCliAction::Gui) => {}
        Err(err) => {
            attach_parent_console();
            eprintln!("keeper error: {err}");
            std::process::exit(2);
        }
    }

    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let app = match tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(navigation_guard_plugin())
        .setup(|app| {
            let (service, live_service, instance_lock): (
                Arc<dyn WorkspaceService>,
                Option<Arc<LiveWorkspaceService>>,
                Option<WorkspaceInstanceLock>,
            ) = if is_demo_mode_requested() {
                tracing::info!("Starting Keeper desktop shell in explicit demo/mock mode.");
                (Arc::new(MockWorkspaceService::new()), None, None)
            } else {
                let mut config = LiveWorkspaceConfig::default();
                if config.install_dir.is_none() {
                    config.install_dir = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
                }
                let lock = match WorkspaceInstanceLock::acquire(&config.data_dir) {
                    Ok(lock) => lock,
                    Err(err) => {
                        report_fatal_startup_error(
                            "Keeper Already Running",
                            &format!(
                                "{err}\n\nStop the running Keeper daemon or desktop app before starting another instance."
                            ),
                        );
                        std::process::exit(1);
                    }
                };
                let live = match LiveWorkspaceService::open(config) {
                    Ok(svc) => Arc::new(svc),
                    Err(err) => {
                        drop(lock);
                        report_fatal_startup_error(
                            "Keeper Failed to Start",
                            &format!(
                                "Keeper could not initialize its local workspace:\n\n{err}\n\nCheck permissions on your local Keeper data folder and try again."
                            ),
                        );
                        std::process::exit(1);
                    }
                };
                let svc: Arc<dyn WorkspaceService> = live.clone();
                (svc, Some(live), Some(lock))
            };
            app.manage(AppState::new(service, live_service, instance_lock));

            let handle = app.handle();
            prewarm_review_window(handle)?;
            prewarm_owner_prompt_window(handle)?;
            match setup_tray(handle) {
                Ok(()) => {
                    handle
                        .state::<AppState>()
                        .tray_available
                        .store(true, Ordering::SeqCst);
                }
                Err(err) => {
                    tracing::warn!(
                        "System tray unavailable on this desktop environment; closing the main window will exit cleanly instead of hiding to tray: {err}"
                    );
                    handle
                        .state::<AppState>()
                        .tray_available
                        .store(false, Ordering::SeqCst);
                }
            }

            if let Some(main_win) = handle.get_webview_window("main") {
                let app_for_close = handle.clone();
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        if app_for_close
                            .state::<AppState>()
                            .tray_available
                            .load(Ordering::SeqCst)
                        {
                            // Hide to tray while Keeper stays resident; Quit menu exits cleanly.
                            api.prevent_close();
                            if let Some(win) = app_for_close.get_webview_window("main") {
                                let _ = win.hide();
                            }
                        } else {
                            // No system tray available: exit cleanly so the hidden prewarmed
                            // "review" window does not keep Keeper running headless forever.
                            app_for_close.exit(0);
                        }
                    }
                });
            }

            let app_for_init = handle.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_for_init.state::<AppState>();
                if let Some(live) = state.live_service.as_ref().map(Arc::clone) {
                    match start_broker_server(&live) {
                        Ok(srv) => {
                            tracing::info!(
                                endpoint = srv.endpoint(),
                                "Keeper broker IPC server started."
                            );
                            *state.broker_server.lock() = Some(srv);
                        }
                        Err(err) => {
                            tracing::error!("Failed to bind Keeper broker IPC server: {err}");
                        }
                    }
                    match start_consumer_server(&live) {
                        Ok(srv) => {
                            tracing::info!(
                                endpoint = srv.endpoint(),
                                "Keeper consumer IPC server started."
                            );
                            *state.consumer_server.lock() = Some(srv);
                        }
                        Err(err) => {
                            tracing::error!("Failed to bind Keeper consumer IPC server: {err}");
                        }
                    }
                    let live_for_mcp = Arc::clone(&live);
                    let mcp_result = tauri::async_runtime::spawn_blocking(move || {
                        start_mcp_connect_bridge(&live_for_mcp)
                    })
                    .await;
                    match mcp_result {
                        Ok(Ok(runner)) => {
                            tracing::info!(
                                endpoint = runner.connect_endpoint(),
                                "Keeper MCP connect bridge started."
                            );
                            *state.mcp_runner.lock() = Some(runner);
                        }
                        Ok(Err(err)) => {
                            tracing::warn!("Keeper MCP connect bridge not started: {err}");
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Keeper MCP connect bridge startup task panicked: {err}"
                            );
                        }
                    }
                    let watcher = spawn_session_lock_watcher(live.clone());
                    *state.session_watcher.lock() = Some(watcher);

                    live.start_startup_auto_unlock().await;
                    live.start_vault_reload_poller();
                    live.start_ephemeral_purge_sweeper();
                    live.start_remote_receiver_if_enabled().await;
                    let _ = app_for_init.emit("workspace:refresh", &());
                }
                if let Ok(status) = state.service.get_status().await {
                    sync_tray_from_status(&app_for_init, &state, &status);
                }
                let stop_tx = spawn_workspace_poller(app_for_init.clone());
                *state.poller_stop.lock() = Some(stop_tx);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            list_vaults,
            list_groups,
            list_entries,
            get_entry_detail,
            copy_entry_password,
            copy_entry_totp,
            copy_protected_secret,
            unlock_vault,
            lock_vault,
            forget_saved_password,
            set_vault_auto_unlock,
            set_vault_autonomous_mode,
            pair_consumer,
            list_consumers,
            revoke_consumer,
            lock_all_vaults,
            unlock_all_vaults,
            add_vault,
            remove_vault,
            create_entry,
            update_entry,
            delete_entry,
            move_entry_to_vault,
            create_group,
            delete_group,
            check_for_updates,
            apply_update,
            pick_file,
            set_agent_paused,
            list_grants,
            extend_grant,
            set_grant_status,
            reapprove_grant_credentials,
            list_activity,
            list_pending_reviews,
            list_pending_next_approvals,
            decide_next_approval,
            list_pending_owner_prompts,
            submit_owner_prompt,
            submit_remote_owner_prompt,
            deny_owner_prompt,
            generate_owner_password,
            close_owner_prompt_window,
            get_remote_receiver_status,
            update_remote_receiver,
            create_remote_receiver_pairing,
            copy_pairing_uri_protected,
            revoke_remote_receiver_pairing,
            list_remote_users,
            add_remote_user,
            remove_remote_user,
            set_default_remote_user,
            test_remote_user,
            list_saved_rules,
            set_saved_rule_enabled,
            revoke_saved_rule,
            list_security_alerts,
            set_auto_approve_tier2,
            open_review_modal,
            open_review_window,
            submit_review_decision,
            close_review_modal,
            get_settings,
            update_settings,
            install_client_integration,
            set_desktop_locked,
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => {
            report_fatal_startup_error(
                "Keeper Desktop Initialization Error",
                &format!("Keeper could not initialize its desktop WebView runtime:\n\n{err}"),
            );
            std::process::exit(1);
        }
    };

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            tauri::async_runtime::block_on(shutdown_backend(app_handle));
        }
    });
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn sample_status(pending: usize, next_pending: usize) -> AgentStatusDto {
        AgentStatusDto {
            agent_paused: false,
            broker_enabled: true,
            desktop_locked: false,
            session_lock_state: "unlocked".to_owned(),
            session_lock_unavailable: false,
            idle_auto_lock_minutes: None,
            auto_approve_enabled: true,
            pending_count: pending,
            next_pending_count: next_pending,
            security_alert_count: 0,
            active_token_count: 1,
            unlocked_vault_count: 1,
            total_vault_count: 1,
            clipboard_clear_in_secs: None,
            notice: None,
            tray_tooltip: "Keeper — Agent access active".to_owned(),
        }
    }

    #[test]
    fn poller_queues_simultaneous_reviews_and_respects_active_modal_and_lock() {
        let mut seen = HashSet::new();
        let reviews = vec!["usage:1".to_owned(), "usage:2".to_owned()];

        // Desktop locked: never pops and never drops reviews into `seen`.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, true, false),
            None
        );
        assert!(seen.is_empty());

        // Unlocked and no active modal: pops ONLY the first review.
        let first = next_popup_review_id(&reviews, &mut seen, true, false, false);
        assert_eq!(first.as_deref(), Some("usage:1"));
        // Caller marks seen only after opening modal succeeds.
        seen.insert(first.unwrap());

        // While first modal is active: second review must NOT clobber it and must NOT be dropped.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, false, true),
            None
        );
        assert!(!seen.contains("usage:2"));

        // Once first modal closes: second simultaneous review pops immediately!
        let second = next_popup_review_id(&reviews, &mut seen, true, false, false);
        assert_eq!(second.as_deref(), Some("usage:2"));
        seen.insert(second.unwrap());

        // Nothing left unseen.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, false, false),
            None
        );
    }

    #[test]
    fn poller_marks_reviews_seen_when_popups_disabled() {
        let mut seen = HashSet::new();
        let reviews = vec!["grant:1".to_owned(), "grant:2".to_owned()];
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, false, false, false),
            None
        );
        assert!(seen.contains("grant:1"));
        assert!(seen.contains("grant:2"));
    }

    #[test]
    fn poller_coordinates_owner_prompts_and_next_approvals_without_clobbering() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let mut seen_owner = HashSet::new();
        let mut seen_next = HashSet::new();
        let next_ids = vec!["next-1".to_owned()];

        // Desktop locked: neither pops and neither is dropped into seen.
        assert!(
            collect_new_popup_owner_prompt_ids(&[p1], &mut seen_owner, true, true, false)
                .is_empty()
        );
        assert!(collect_new_popup_next_approval_ids(
            &next_ids,
            &mut seen_next,
            true,
            true,
            false,
            false
        )
        .is_empty());
        assert!(seen_owner.is_empty());
        assert!(seen_next.is_empty());

        // Legacy review active: neither pops and neither is marked seen.
        assert!(
            collect_new_popup_owner_prompt_ids(&[p1], &mut seen_owner, true, false, true)
                .is_empty()
        );
        assert!(collect_new_popup_next_approval_ids(
            &next_ids,
            &mut seen_next,
            true,
            false,
            true,
            false
        )
        .is_empty());
        assert!(seen_owner.is_empty());
        assert!(seen_next.is_empty());

        // Unlocked with active owner prompt: owner prompt pops, Next approval defers unseen.
        let new_owner =
            collect_new_popup_owner_prompt_ids(&[p1, p2], &mut seen_owner, true, false, false);
        assert_eq!(new_owner, vec![p1, p2]);
        for id in new_owner {
            seen_owner.insert(id);
        }
        assert!(collect_new_popup_next_approval_ids(
            &next_ids,
            &mut seen_next,
            true,
            false,
            false,
            true
        )
        .is_empty());
        assert!(seen_next.is_empty());

        // Once owner prompts clear, queued Next approval pops immediately.
        let new_next = collect_new_popup_next_approval_ids(
            &next_ids,
            &mut seen_next,
            true,
            false,
            false,
            false,
        );
        assert_eq!(new_next, vec!["next-1".to_owned()]);
        seen_next.insert("next-1".to_owned());

        // Popups disabled marks newly arrived items seen without popping.
        let p3 = Uuid::new_v4();
        let next2 = vec!["next-2".to_owned()];
        assert!(
            collect_new_popup_owner_prompt_ids(&[p3], &mut seen_owner, false, false, false)
                .is_empty()
        );
        assert!(collect_new_popup_next_approval_ids(
            &next2,
            &mut seen_next,
            false,
            false,
            false,
            false
        )
        .is_empty());
        assert!(seen_owner.contains(&p3));
        assert!(seen_next.contains("next-2"));
    }

    #[test]
    fn poller_snapshot_tracks_revision_owner_prompts_and_next_approvals_independently() {
        let status = sample_status(0, 0);
        let p1 = Uuid::new_v4();

        let base =
            WorkspacePollSnapshot::from_state(&status, 4, Vec::new(), Vec::new(), Vec::new());
        let rev_changed =
            WorkspacePollSnapshot::from_state(&status, 5, Vec::new(), Vec::new(), Vec::new());
        let owner_changed =
            WorkspacePollSnapshot::from_state(&status, 4, Vec::new(), vec![p1], Vec::new());
        let next_changed = WorkspacePollSnapshot::from_state(
            &status,
            4,
            Vec::new(),
            Vec::new(),
            vec!["next-1".to_owned()],
        );

        assert_ne!(base, rev_changed);
        assert_ne!(base, owner_changed);
        assert_ne!(base, next_changed);
    }

    #[test]
    fn tray_labels_and_tooltips_sum_all_pending_queues() {
        let status = sample_status(1, 2);
        assert_eq!(total_pending_count(&status, 3), 6);
        assert_eq!(
            format_tray_status_label(&status, 3),
            "Status: Active · 6 pending"
        );
        assert_eq!(
            format_tray_tooltip(&status, 3),
            "Keeper — Agent access active · 6 pending"
        );

        let mut paused = sample_status(0, 1);
        paused.agent_paused = true;
        assert_eq!(
            format_tray_status_label(&paused, 1),
            "Status: Paused · 2 pending"
        );
        assert_eq!(
            format_tray_tooltip(&paused, 1),
            "Keeper — Agent access paused · 2 pending"
        );

        let mut locked = sample_status(2, 2);
        locked.desktop_locked = true;
        assert_eq!(
            format_tray_status_label(&locked, 2),
            "Status: Desktop Locked"
        );
        assert_eq!(format_tray_tooltip(&locked, 2), "Keeper — Desktop locked");
    }

    #[test]
    fn notification_body_sanitizes_control_bidi_markup_and_caps_length() {
        let dirty = "  <b>Cloud\u{202E} & Staging\u{200B}</b>\n\t<script>alert(1)</script>  ";
        let clean = sanitize_notification_body(dirty);
        assert!(!clean.contains('<'));
        assert!(!clean.contains('>'));
        assert!(!clean.contains('&'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\n'));
        assert!(clean.contains("Cloud"));
        assert!(clean.contains("Staging"));

        let long_title = "A".repeat(200);
        let capped = sanitize_notification_body(&long_title);
        assert!(capped.chars().count() <= 80);

        let empty_after_strip = "<>&\u{202E}\u{200B}\n\t";
        assert_eq!(
            sanitize_notification_body(empty_after_strip),
            "An agent is waiting for your approval in Keeper."
        );
    }

    #[test]
    fn owner_prompt_arg_parses_vault_and_ephemeral_and_maps_error_codes() {
        let vault_id = Uuid::new_v4();
        let vault_arg: SubmitOwnerPromptArg = serde_json::from_value(serde_json::json!({
            "vault_id": vault_id.to_string(),
            "values": { "username": "ops", "password": "secret-value" }
        }))
        .unwrap();
        match vault_arg.into_submission().unwrap() {
            OwnerPromptSubmission::VaultCredential {
                vault_id: parsed,
                values,
            } => {
                assert_eq!(parsed, vault_id);
                assert_eq!(values.get("username").map(|s| s.as_str()), Some("ops"));
                assert_eq!(
                    values.get("password").map(|s| s.as_str()),
                    Some("secret-value")
                );
            }
            _ => panic!("expected vault credential submission"),
        }

        let eph_arg: SubmitOwnerPromptArg = serde_json::from_value(serde_json::json!({
            "secret": "482910"
        }))
        .unwrap();
        match eph_arg.into_submission().unwrap() {
            OwnerPromptSubmission::EphemeralSecret { secret } => {
                assert_eq!(secret.as_str(), "482910");
            }
            _ => panic!("expected ephemeral secret submission"),
        }

        let bad_uuid: SubmitOwnerPromptArg = serde_json::from_value(serde_json::json!({
            "vault_id": "not-a-uuid",
            "values": {}
        }))
        .unwrap();
        assert!(bad_uuid
            .into_submission()
            .unwrap_err()
            .contains("invalid_request"));

        assert!(
            map_owner_prompt_err(keeper_ui::ServiceError::Locked("Locked".to_owned()))
                .contains("vault_locked")
        );
        assert!(
            map_owner_prompt_err(keeper_ui::ServiceError::Paused("Paused".to_owned()))
                .contains("paused")
        );
        assert!(
            map_owner_prompt_err(keeper_ui::ServiceError::Validation("Bad".to_owned()))
                .contains("invalid_request")
        );
        assert!(map_owner_prompt_err(keeper_ui::ServiceError::Conflict(
            "Prompt already handled".to_owned()
        ))
        .contains("conflict"));
        assert!(map_owner_prompt_err(keeper_ui::ServiceError::Conflict(
            "Prompt has expired".to_owned()
        ))
        .contains("expired"));
        assert!(
            map_owner_prompt_err(keeper_ui::ServiceError::NotFound("Prompt".to_owned()))
                .contains("expired")
        );
    }

    #[test]
    fn desktop_cli_delegates_to_shared_headless_parser_with_owner_plane_and_e2e_gating() {
        assert_eq!(
            parse_desktop_cli_action(&["--version".to_owned()]).unwrap(),
            DesktopCliAction::Version
        );
        assert_eq!(
            parse_desktop_cli_action(&["-V".to_owned()]).unwrap(),
            DesktopCliAction::Version
        );
        assert_eq!(
            parse_desktop_cli_action(&[]).unwrap(),
            DesktopCliAction::Gui
        );

        let parsed = parse_desktop_cli_action(&[
            "--headless".to_owned(),
            "--data-dir".to_owned(),
            "/tmp/keeper-data".to_owned(),
            "--autonomous-only".to_owned(),
            "--owner-plane-bind".to_owned(),
            "127.0.0.1:18430".to_owned(),
            "--owner-plane-host".to_owned(),
            "keeper.internal".to_owned(),
            "--owner-plane-host=keeper-alt.internal".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            DesktopCliAction::Headless(Box::new(HeadlessDaemonOptions {
                data_dir: Some(PathBuf::from("/tmp/keeper-data")),
                autonomous_only: true,
                owner_plane_bind: "127.0.0.1:18430".to_owned(),
                owner_plane_hosts: vec![
                    "keeper.internal".to_owned(),
                    "keeper-alt.internal".to_owned(),
                ],
                ..HeadlessDaemonOptions::default()
            }))
        );

        let disabled = parse_desktop_cli_action(&[
            "--headless".to_owned(),
            "--data-dir=/tmp/keeper-inline".to_owned(),
            "--owner-plane-disable".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            disabled,
            DesktopCliAction::Headless(Box::new(HeadlessDaemonOptions {
                data_dir: Some(PathBuf::from("/tmp/keeper-inline")),
                owner_plane_disable: true,
                ..HeadlessDaemonOptions::default()
            }))
        );

        // E2E flags MUST be rejected without --e2e-mode.
        assert!(parse_desktop_cli_action(&[
            "--headless".to_owned(),
            "--owner-plane-passphrase-stdin".to_owned(),
        ])
        .is_err());
        assert!(parse_desktop_cli_action(&[
            "--headless".to_owned(),
            "--e2e-broker-endpoint".to_owned(),
            "pipe://test".to_owned(),
        ])
        .is_err());

        // E2E flags succeed when gated by --e2e-mode.
        let e2e = parse_desktop_cli_action(&[
            "--headless".to_owned(),
            "--e2e-mode".to_owned(),
            "--e2e-broker-endpoint".to_owned(),
            "pipe://test-broker".to_owned(),
            "--e2e-skip-mcp-runner".to_owned(),
            "--owner-plane-passphrase-stdin".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            e2e,
            DesktopCliAction::Headless(Box::new(HeadlessDaemonOptions {
                e2e_mode: true,
                e2e_broker_endpoint: Some("pipe://test-broker".to_owned()),
                e2e_skip_mcp_runner: true,
                owner_plane_passphrase_stdin: true,
                ..HeadlessDaemonOptions::default()
            }))
        );

        assert!(
            parse_desktop_cli_action(&["--headless".to_owned(), "--data-dir".to_owned(),]).is_err()
        );
        assert!(
            parse_desktop_cli_action(&["--headless".to_owned(), "--bogus".to_owned(),]).is_err()
        );

        // Owner-plane remote-user / remote-receiver subcommands route to RemoteCli.
        assert_eq!(
            parse_desktop_cli_action(&["remote-user".to_owned(), "list".to_owned()]).unwrap(),
            DesktopCliAction::RemoteCli(vec!["remote-user".to_owned(), "list".to_owned()])
        );
        assert_eq!(
            parse_desktop_cli_action(&[
                "--data-dir".to_owned(),
                "/tmp/k".to_owned(),
                "remote-receiver".to_owned(),
                "status".to_owned(),
            ])
            .unwrap(),
            DesktopCliAction::RemoteCli(vec![
                "--data-dir".to_owned(),
                "/tmp/k".to_owned(),
                "remote-receiver".to_owned(),
                "status".to_owned(),
            ])
        );
    }

    #[test]
    fn embedded_tray_png_icons_decode_cleanly() {
        let default_img = Image::from_bytes(TRAY_ICON_DEFAULT_PNG).expect("decode tray.png");
        let alert_img = Image::from_bytes(TRAY_ICON_ALERT_PNG).expect("decode tray-alert.png");
        assert!(default_img.width() > 0 && default_img.height() > 0);
        assert!(alert_img.width() > 0 && alert_img.height() > 0);
    }
}
