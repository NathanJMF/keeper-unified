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

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keeper_ui::{
    is_allowed_navigation_url, run_headless_daemon, spawn_session_lock_watcher,
    start_broker_server, start_consumer_server, start_mcp_connect_bridge, AccessSettingsDto,
    ActivityFilter, ActivityRow, AgentStatusDto, ClientIntegrationInstallResult,
    ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput, EntryDetail, EntryRow, GrantRow,
    GrantStatus, GroupNode, HeadlessDaemonOptions, LiveWorkspaceConfig, LiveWorkspaceService,
    MockWorkspaceService, MoveEntryOutcome, MoveEntryToVaultInput, NextApprovalDecisionInput,
    NextApprovalDecisionOutcome, NextPendingApprovalDto, PairConsumerResponseDto,
    PairedConsumerDto, PendingReviewItem, ReviewDecisionInput, ReviewDecisionOutcome,
    RunningBrokerServer, RunningMcpRunner, SavedRuleDto, SecretInput, SessionWatcherHandle,
    SettingsUpdateDto, TrustedUiInteractionDto, UpdateApplyOutcome, UpdateCheckOutcome,
    UpdateEntryInput, VaultSummary, WorkspaceInstanceLock, WorkspaceService,
};
use parking_lot::Mutex;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    webview::NewWindowResponse,
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DesktopCliAction {
    Version,
    Headless(HeadlessDaemonOptions),
    Gui,
}

fn parse_desktop_cli_action(args: &[String]) -> Result<DesktopCliAction, String> {
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        return Ok(DesktopCliAction::Version);
    }
    if !args.iter().any(|arg| arg == "--headless") {
        return Ok(DesktopCliAction::Gui);
    }

    let mut data_dir: Option<PathBuf> = None;
    let mut autonomous_only = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "--headless" => {
                idx += 1;
            }
            "--autonomous-only" => {
                autonomous_only = true;
                idx += 1;
            }
            "--data-dir" => {
                let value = args
                    .get(idx + 1)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| "Missing path argument for --data-dir.".to_owned())?;
                data_dir = Some(PathBuf::from(value));
                idx += 2;
            }
            _ if arg.starts_with("--data-dir=") => {
                let value = &arg["--data-dir=".len()..];
                if value.is_empty() {
                    return Err("Missing path argument for --data-dir.".to_owned());
                }
                data_dir = Some(PathBuf::from(value));
                idx += 1;
            }
            other => {
                return Err(format!(
                    "Unrecognized option '{other}' in --headless mode. Supported options: --headless, --data-dir <PATH>, --autonomous-only."
                ));
            }
        }
    }

    Ok(DesktopCliAction::Headless(HeadlessDaemonOptions {
        data_dir,
        autonomous_only,
    }))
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

fn sync_tray_from_status(app: &AppHandle, state: &AppState, status: &AgentStatusDto) {
    if let Some(handles) = state.tray_handles.lock().as_ref() {
        let status_label = if status.desktop_locked {
            "Status: Desktop Locked".to_string()
        } else if status.agent_paused {
            if status.pending_count > 0 {
                format!("Status: Paused · {} pending", status.pending_count)
            } else {
                "Status: Agent Access Paused".to_string()
            }
        } else if status.pending_count > 0 {
            format!("Status: Active · {} pending", status.pending_count)
        } else {
            "Status: Agent Access Active".to_string()
        };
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
        let _ = tray.set_tooltip(Some(&status.tray_tooltip));
    }
    let _ = app.emit("workspace:status", status);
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
    sync_tray_from_status(&app, &state, &outcome.status);
    let _ = app.emit("workspace:refresh", &());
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
    if let Some(icon) = app.default_window_icon().cloned() {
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
        live.stop_vault_reload_poller();
        live.cancel_all_startup_retries();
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
}

impl WorkspacePollSnapshot {
    fn from_state(status: &AgentStatusDto, state_revision: u64, review_ids: Vec<String>) -> Self {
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
        }
    }
}

fn spawn_workspace_poller(app: AppHandle) -> tokio::sync::watch::Sender<bool> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tauri::async_runtime::spawn(async move {
        let mut seen_reviews: HashSet<String> = HashSet::new();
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
                let reviews_opt = if status.pending_count == 0 {
                    Some(Vec::new())
                } else {
                    state.service.list_pending_reviews().await.ok()
                };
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
                    );
                    if last_snapshot.as_ref() != Some(&snapshot) {
                        sync_tray_from_status(&app, &state, &status);
                        if last_snapshot.is_some() || recovered_from_lock {
                            let _ = app.emit("workspace:refresh", &());
                        }
                        last_snapshot = Some(snapshot);
                    }

                    let popups_enabled = state.service.request_popups_enabled();
                    let modal_active = state.service.has_active_review_modal();
                    if let Some(request_id) = next_popup_review_id(
                        &review_ids,
                        &mut seen_reviews,
                        popups_enabled,
                        status.desktop_locked,
                        modal_active,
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
            println!("keeper {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Ok(DesktopCliAction::Headless(options)) => {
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
            if let Err(err) = rt.block_on(run_headless_daemon(options)) {
                eprintln!("keeper --headless error: {err}");
                std::process::exit(1);
            }
            return;
        }
        Ok(DesktopCliAction::Gui) => {}
        Err(err) => {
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
    use super::*;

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
    fn poller_snapshot_detects_broker_state_revision_changes_without_pending_reviews() {
        let status = AgentStatusDto {
            agent_paused: false,
            broker_enabled: true,
            desktop_locked: false,
            session_lock_state: "unlocked".to_owned(),
            session_lock_unavailable: false,
            idle_auto_lock_minutes: None,
            auto_approve_enabled: true,
            pending_count: 0,
            next_pending_count: 0,
            security_alert_count: 0,
            active_token_count: 1,
            unlocked_vault_count: 1,
            total_vault_count: 1,
            clipboard_clear_in_secs: None,
            notice: None,
            tray_tooltip: "Keeper — Agent access active".to_owned(),
        };
        let before = WorkspacePollSnapshot::from_state(&status, 4, Vec::new());
        let after = WorkspacePollSnapshot::from_state(&status, 5, Vec::new());
        assert_ne!(
            before, after,
            "broker vault edits must change poll snapshot even when status counters are unchanged"
        );
    }

    #[test]
    fn desktop_cli_parses_version_and_headless_flags() {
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
        assert_eq!(
            parse_desktop_cli_action(&[
                "--headless".to_owned(),
                "--data-dir".to_owned(),
                "/tmp/keeper-data".to_owned(),
                "--autonomous-only".to_owned(),
            ])
            .unwrap(),
            DesktopCliAction::Headless(HeadlessDaemonOptions {
                data_dir: Some(PathBuf::from("/tmp/keeper-data")),
                autonomous_only: true,
            })
        );
        assert_eq!(
            parse_desktop_cli_action(&[
                "--headless".to_owned(),
                "--data-dir=/tmp/keeper-inline".to_owned(),
            ])
            .unwrap(),
            DesktopCliAction::Headless(HeadlessDaemonOptions {
                data_dir: Some(PathBuf::from("/tmp/keeper-inline")),
                autonomous_only: false,
            })
        );
        assert!(
            parse_desktop_cli_action(&["--headless".to_owned(), "--data-dir".to_owned(),]).is_err()
        );
        assert!(
            parse_desktop_cli_action(&["--headless".to_owned(), "--bogus".to_owned(),]).is_err()
        );
    }
}
