//! Exact JSON Schema definitions for all 27 Keeper MCP tools.
//!
//! Mirrors Linux `agent_runner.py` tool names, descriptions, `annotations.readOnlyHint`,
//! `additionalProperties: false` constraints, `profile` injection across all 27 tools,
//! `note` injection across the 20 non-status/wait tools, and Windows trusted executable
//! path descriptions on `local_command` and `networked_command`.

use std::sync::OnceLock;

use serde_json::{json, Map, Value};

use keeper_core::protocol::{
    ENTRY_FIELDS, MAX_CONSOLE_REUSE_MINUTES, MAX_GUEST_REUSE_MINUTES, MAX_GUEST_TEXT,
    MAX_SSH_REUSE_MINUTES, MAX_SSH_TIMEOUT, MAX_TOKEN_LIFESPAN_DAYS, MAX_WAIT_SECONDS,
};

/// Regex pattern (without anchors) for `profile` and `keeper/profile` names.
pub const PROFILE_NAME_INNER: &str = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}";
/// Anchored regex pattern for MCP `profile` tool arguments.
pub const PROFILE_NAME_PATTERN: &str = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$";
/// Anchored regex pattern for host-supplied `_meta` thread/conversation IDs.
pub const CHAT_ID_PATTERN: &str = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$";

/// `_meta` keys inspected in priority order for Level 1 profile resolution.
pub const CHAT_META_KEYS: [&str; 4] = ["threadId", "conversationId", "sessionId", "chatId"];

/// The 7 status/wait tools that intentionally omit the auto-injected `note` property.
pub const TOOLS_WITHOUT_NOTE: [&str; 7] = [
    "access_status",
    "edit_status",
    "write_status",
    "guest_status",
    "guest_wait",
    "console_wait",
    "workflow_status",
];

/// Tools eligible for `input_path` rewriting by `keeper-connect`.
pub const INPUT_PATH_TOOLS: [&str; 2] = ["use_password", "ssh_upload"];

/// 4-line tool selection guide baked into Keeper Next MCP descriptions and server instructions.
pub const TOOL_SELECTION_GUIDE: &str = "Tool selection guide:\n\
- Single HTTPS API call -> http_request\n\
- HTTPS CLI (git, curl, node, python, npm, cargo) -> proxy_run (Tier 1, secret hidden)\n\
- Remote SSH/SFTP -> ssh_exec / ssh_transfer (Tier 1, secret hidden)\n\
- Local non-HTTP CLI (psql, kubectl, terraform) -> run_command (Tier 2, output redacted)";

/// Canonical ordered list of the 13 crisp Keeper Next MCP tools exposed by default.
pub const NEXT_TOOL_NAMES: [&str; 13] = [
    "search_secrets",
    "http_request",
    "proxy_run",
    "run_command",
    "ssh_exec",
    "ssh_transfer",
    "resolve_check",
    "mint_secret_ref",
    "vault_edit",
    "approval_status",
    "pair_consumer",
    "request_vault_credential",
    "prompt_ephemeral_secret",
];

/// Instructions returned in MCP `initialize` responses for default Keeper Next mode.
pub const NEXT_SERVER_INSTRUCTIONS: &str = "Keeper Next manages KeePass secrets without exposing raw values to agents. \
Start with search_secrets to discover canonical kp:// and kp://id/... URIs (zero approval required). \
Tool selection guide:\n\
- Single HTTPS API call -> http_request\n\
- HTTPS CLI (git, curl, node, python, npm, cargo) -> proxy_run (Tier 1, secret hidden)\n\
- Remote SSH/SFTP -> ssh_exec / ssh_transfer (Tier 1, secret hidden)\n\
- Local non-HTTP CLI (psql, kubectl, terraform) -> run_command (Tier 2, output redacted)\n\
- Ask owner for a new permanent account saved to .kdbx -> request_vault_credential\n\
- Ask owner for a one-time code/PIN/secret (RAM-only kp-eph://, Tier 1 only) -> prompt_ephemeral_secret\n\
If a call returns {status: \"pending_approval\", request_id}, poll approval_status or retry with the same request_id.";

/// Returns `true` when `name` is one of the 13 default Keeper Next MCP tools.
pub fn is_next_tool(name: &str) -> bool {
    NEXT_TOOL_NAMES.contains(&name)
}

/// Returns a cached reference to the 13 default Keeper Next MCP tool JSON definitions.
pub fn cached_next_tools() -> &'static [Value] {
    static NEXT_TOOLS: OnceLock<Vec<Value>> = OnceLock::new();
    NEXT_TOOLS.get_or_init(build_next_tools)
}

/// Returns a cloned vector of the 13 default Keeper Next MCP tool definitions.
pub fn next_tools() -> Vec<Value> {
    cached_next_tools().to_vec()
}

/// Returns a cached reference to a single named Keeper Next MCP tool schema, if known.
pub fn next_tool_definition_ref(name: &str) -> Option<&'static Value> {
    cached_next_tools()
        .iter()
        .find(|def| def.get("name").and_then(Value::as_str) == Some(name))
}

/// Canonical ordered list of all 27 legacy v1 MCP tool names (gated behind `--legacy-tools`).
pub const ALL_TOOL_NAMES: [&str; 27] = [
    "discover",
    "access_status",
    "request_access",
    "extend_access",
    "release_entry",
    "request_edit",
    "edit_status",
    "write_status",
    "guest_run",
    "guest_status",
    "guest_release",
    "guest_wait",
    "console_open",
    "console_view",
    "console_wait",
    "console_input",
    "console_close",
    "workflow_request",
    "workflow_status",
    "workflow_run",
    "provision_account",
    "list_vaults",
    "list_entries",
    "use_password",
    "ssh_exec",
    "ssh_upload",
    "ssh_download",
];

/// Instructions returned in MCP `initialize` responses.
pub const SERVER_INSTRUCTIONS: &str = "Read the built-in MCP resource keeper://skill/SKILL.md \
for the complete Keeper for Windows agent guide, descriptor schemas, and Windows command rules. \
Start with discover (with a short note) to find vault and entry UUIDs. \
On shared MCP connections without automatic thread IDs (such as Antigravity), pass a stable \
per-task profile (for example your conversation ID or a fresh UUID) on every Keeper tool call \
so this task keeps an isolated token across reconnects. Request only needed permissions with \
request_access, check approval with access_status, and use approved secrets without printing credentials.";

/// JSON Schema injected into `use_password` and `ssh_upload` by `keeper-connect` on `tools/list`.
pub fn input_path_schema() -> Value {
    json!({
        "type": "string",
        "description": "Optional local file path read by keeper-connect (up to 100 MiB for write https/https_results raw_body/multipart uploads; up to 8 MiB for networked_command and ssh_upload; mutually exclusive with input_base64 and content_base64)."
    })
}

/// Returns `true` when `name` is one of the 27 registered Keeper MCP tools.
pub fn is_known_tool(name: &str) -> bool {
    ALL_TOOL_NAMES.contains(&name)
}

/// Returns `true` when `name` expects the auto-injected `note` property (20 of 27 tools).
pub fn tool_has_note(name: &str) -> bool {
    is_known_tool(name) && !TOOLS_WITHOUT_NOTE.contains(&name)
}

/// Returns a cached reference to all 27 Keeper MCP tool JSON definitions.
pub fn cached_tools() -> &'static [Value] {
    static TOOLS: OnceLock<Vec<Value>> = OnceLock::new();
    TOOLS.get_or_init(build_all_tools)
}

/// Returns a cached reference to a single named MCP tool schema, if known.
pub fn tool_definition_ref(name: &str) -> Option<&'static Value> {
    cached_tools()
        .iter()
        .find(|def| def.get("name").and_then(Value::as_str) == Some(name))
}

/// Returns the JSON Schema definition for a single named MCP tool, if known.
pub fn tool_definition(name: &str) -> Option<Value> {
    tool_definition_ref(name).cloned()
}

fn uuid_ref() -> Value {
    json!({"type": "string", "format": "uuid"})
}

fn uuid_ref_with_desc(description: &str) -> Value {
    json!({"type": "string", "format": "uuid", "description": description})
}

fn build_tool(
    name: &str,
    description: &str,
    mut properties: Map<String, Value>,
    required: &[&str],
    read_only: bool,
) -> Value {
    properties.insert(
        "profile".to_owned(),
        json!({
            "type": "string",
            "pattern": PROFILE_NAME_PATTERN,
            "description": "Optional per-task profile ID (such as your conversation ID) on shared MCP connections. Reuse the same value across calls for this task."
        }),
    );
    if !TOOLS_WITHOUT_NOTE.contains(&name) {
        properties.insert(
            "note".to_owned(),
            json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 180,
                "description": "Short audit reason. Keep credentials and private values out of notes."
            }),
        );
    }
    let required_vals: Vec<Value> = required
        .iter()
        .map(|s| Value::String((*s).to_owned()))
        .collect();
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(properties),
            "required": required_vals,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": read_only
        }
    })
}

fn props_from(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert(k.to_owned(), v);
    }
    map
}

fn enrollment_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "identity": {
                "type": "string",
                "description": "Required when creating a token; optional when updating with change_id."
            },
            "project": {
                "type": "string",
                "description": "Required when creating a token; optional when updating with change_id."
            },
            "change_id": uuid_ref_with_desc("A new UUID to update this active token's scope. Reuse it to check the change."),
            "mode": {
                "enum": ["replace", "add"],
                "description": "Permission change mode: 'replace' (default) replaces scope, 'add' merges with existing approved scope (requires change_id)."
            },
            "items": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "description": "Resource access item. Specify at most one target selector: entry, label, or group (mutually exclusive; do not combine them).",
                    "properties": {
                        "vault": uuid_ref(),
                        "entry": uuid_ref_with_desc("Exact discovered entry UUID (preferred; requires vault; mutually exclusive with label and group)."),
                        "group": uuid_ref_with_desc("Exact discovered group UUID (requires vault; mutually exclusive with entry and label)."),
                        "edits": {
                            "type": "array",
                            "items": {
                                "enum": [
                                    "create_entry",
                                    "update_entry",
                                    "create_group",
                                    "rename_group",
                                    "move_entry",
                                    "move_group",
                                    "recycle_entry",
                                    "recycle_group",
                                    "replace_password",
                                    "move_into"
                                ]
                            },
                            "minItems": 1,
                            "uniqueItems": true
                        },
                        "label": {
                            "type": "string",
                            "description": "Fallback human-readable label only when no exact UUID is known (mutually exclusive with entry and group)."
                        },
                        "metadata": {"type": "boolean"},
                        "username": {"type": "boolean"},
                        "url": {"type": "boolean"},
                        "notes": {"type": "boolean"},
                        "action": {
                            "type": "string",
                            "description": "Optional legacy configured action ID."
                        },
                        "uses": {
                            "type": "array",
                            "items": {
                                "enum": [
                                    "browser",
                                    "https",
                                    "https_body",
                                    "https_results",
                                    "local_command",
                                    "networked_command",
                                    "ssh_exec",
                                    "ssh_sftp",
                                    "ssh_sudo"
                                ]
                            },
                            "minItems": 1,
                            "uniqueItems": true
                        },
                        "origins": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 16,
                            "uniqueItems": true,
                            "description": "Explicit destinations the owner must approve (https://host[:port] or https://host[:port]/ - trailing slashes normalize cleanly, ssh://host[:port], or tcp://host:port)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        },
        "required": ["items"],
        "additionalProperties": false
    })
}

fn edit_request_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": uuid_ref(),
            "operation": {
                "enum": [
                    "create_entry",
                    "update_entry",
                    "create_group",
                    "rename_group",
                    "move_entry",
                    "move_group",
                    "recycle_entry",
                    "recycle_group",
                    "replace_password"
                ]
            },
            "vault": uuid_ref(),
            "entry": uuid_ref(),
            "group": uuid_ref(),
            "parent": uuid_ref(),
            "fields": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "username": {"type": "string"},
                    "url": {"type": "string"},
                    "notes": {"type": "string"},
                    "name": {"type": "string"}
                },
                "additionalProperties": false
            },
            "password_source": {"enum": ["owner", "generate"]}
        },
        "required": ["id", "operation", "vault"],
        "additionalProperties": false
    })
}

fn usage_schema() -> Value {
    let win_cmd_desc = "Trusted Windows executable under %SystemRoot%\\System32, %SystemRoot%\\SysWOW64, %ProgramFiles%, or %ProgramFiles(x86)% (.exe or .com) and literal arguments.";
    json!({
        "type": "object",
        "properties": {
            "type": {
                "enum": ["browser", "https", "https_results", "local_command", "networked_command"]
            }
        },
        "required": ["type"],
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "type": {"enum": ["local_command"]},
                    "command": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": 33,
                        "description": win_cmd_desc
                    }
                },
                "required": ["type", "command"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "type": {"enum": ["networked_command"]},
                    "command": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": 33,
                        "description": win_cmd_desc
                    },
                    "origin": {
                        "type": "string",
                        "description": "Approved origin (for example https://host/ or tcp://host:port)."
                    },
                    "prompt_variable": {
                        "type": "string",
                        "description": "Prompt variable name ending in _ASKPASS."
                    },
                    "prompt_contains": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 80,
                        "description": "Case-insensitive literal substring identifying the prompt; defaults to password."
                    },
                    "environment": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "maxProperties": 16,
                        "description": "Optional nonsecret environment variables."
                    }
                },
                "required": ["type", "command", "origin", "prompt_variable"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "type": {"enum": ["https"]},
                    "url": {
                        "type": "string",
                        "description": "Approved HTTPS target URL without query or fragment."
                    },
                    "auth": {"enum": ["basic", "bearer", "template"]},
                    "method": {"enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]},
                    "json": {"type": ["object", "string"]},
                    "raw_body": {
                        "type": "object",
                        "description": "Send input_path/input_base64 bytes as raw request body (write methods only; up to 100 MiB via input_path).",
                        "properties": {
                            "content_type": {"type": "string"}
                        },
                        "additionalProperties": false
                    },
                    "multipart": {
                        "type": "object",
                        "description": "Send input_path/input_base64 bytes as a multipart/form-data file part alongside text/JSON fields (write methods only; up to 100 MiB via input_path).",
                        "properties": {
                            "file_field": {"type": "string"},
                            "filename": {"type": "string"},
                            "content_type": {"type": "string"},
                            "fields": {"type": "object", "additionalProperties": {"type": "string"}},
                            "json_fields": {"type": "object", "additionalProperties": {"type": "object"}}
                        },
                        "required": ["file_field"],
                        "additionalProperties": false
                    },
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                    "certificate_sha256": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Optional lowercase hex SHA-256 certificate pin for private-CA or self-signed endpoints."
                    }
                },
                "required": ["type", "url", "auth"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "type": {"enum": ["https_results"]},
                    "origin": {"type": "string", "description": "Approved HTTPS origin."},
                    "certificate_sha256": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Optional lowercase hex SHA-256 certificate pin for private-CA or self-signed endpoints."
                    },
                    "login": {
                        "type": "object",
                        "description": "Optional private POST authentication and named captures (JSON pointers, header:<Name>, or cookie:<Name>).",
                        "properties": {
                            "path": {"type": "string"},
                            "method": {"enum": ["POST"]},
                            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                            "form": {"type": "object", "additionalProperties": {"type": "string"}},
                            "json": {"type": ["object", "string"]},
                            "capture": {
                                "type": "object",
                                "additionalProperties": {"type": "string"},
                                "minProperties": 1,
                                "maxProperties": 4
                            }
                        },
                        "required": ["path", "capture"],
                        "additionalProperties": false
                    },
                    "request": {
                        "type": "object",
                        "description": "Same-origin protected resource request; session placeholders remain private. Custom headers are allowed on basic/bearer (except Authorization).",
                        "properties": {
                            "path": {"type": "string"},
                            "auth": {"enum": ["basic", "bearer", "template", "session"]},
                            "method": {"enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]},
                            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                            "query": {"type": "object", "additionalProperties": {"type": "string"}},
                            "json": {"type": ["object", "string"]},
                            "form": {"type": "object", "additionalProperties": {"type": "string"}},
                            "raw_body": {
                                "type": "object",
                                "description": "Send input_path/input_base64 bytes as raw request body (write methods only; up to 100 MiB via input_path).",
                                "properties": {
                                    "content_type": {"type": "string"}
                                },
                                "additionalProperties": false
                            },
                            "multipart": {
                                "type": "object",
                                "description": "Send input_path/input_base64 bytes as a multipart/form-data file part alongside text/JSON fields (write methods only; up to 100 MiB via input_path).",
                                "properties": {
                                    "file_field": {"type": "string"},
                                    "filename": {"type": "string"},
                                    "content_type": {"type": "string"},
                                    "fields": {"type": "object", "additionalProperties": {"type": "string"}},
                                    "json_fields": {"type": "object", "additionalProperties": {"type": "object"}}
                                },
                                "required": ["file_field"],
                                "additionalProperties": false
                            }
                        },
                        "required": ["path", "auth"],
                        "additionalProperties": false
                    },
                    "approve_write_once": {
                        "type": "boolean",
                        "description": "Ask the owner to approve this exact protected HTTPS write once."
                    },
                    "result": {
                        "type": "object",
                        "description": "JSON pointer, scalar columns or dot-paths, and optional safe response headers list.",
                        "properties": {
                            "path": {"type": "string"},
                            "columns": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 1,
                                "maxItems": 32
                            },
                            "scalar": {"type": "string"},
                            "headers": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 1,
                                "maxItems": 8
                            }
                        },
                        "additionalProperties": false
                    }
                },
                "required": ["type", "origin", "request", "result"],
                "additionalProperties": false
            },
            {
                "type": "object",
                "properties": {
                    "type": {"enum": ["browser"]},
                    "url": {"type": "string"},
                    "submit_url": {"type": "string"},
                    "form_id": {"type": "string"},
                    "username_field": {"type": "string"},
                    "password_field": {"type": "string"},
                    "success_id": {"type": "string"},
                    "success_url": {"type": "string"}
                },
                "required": [
                    "type",
                    "url",
                    "submit_url",
                    "form_id",
                    "username_field",
                    "password_field",
                    "success_id"
                ],
                "additionalProperties": false
            }
        ],
        "description": "Agent-supplied credential operation. No configured action ID needed. Commands return a dispatch receipt only."
    })
}

/// Returns the complete ordered list of all 27 Keeper MCP tool JSON definitions.
pub fn all_tools() -> Vec<Value> {
    cached_tools().to_vec()
}

fn build_all_tools() -> Vec<Value> {
    let fields_schema = json!({
        "type": "array",
        "items": {"enum": ENTRY_FIELDS},
        "maxItems": ENTRY_FIELDS.len(),
        "uniqueItems": true
    });

    vec![
        // 1. discover
        build_tool(
            "discover",
            "List all vaults, groups and entry names before requesting access. Returns only names, references and cache/lock status.",
            props_from(vec![
                ("vault", uuid_ref()),
                (
                    "summary",
                    json!({
                        "type": "boolean",
                        "description": "List vault names and status only; use a vault UUID to fetch its groups and entry names separately."
                    }),
                ),
                (
                    "query",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional case-insensitive substring filter across vault names, group paths, and entry titles."
                    }),
                ),
            ]),
            &[],
            true,
        ),
        // 2. access_status
        build_tool(
            "access_status",
            "Check this token profile's status; request details to see its identity and permissions.",
            props_from(vec![("details", json!({"type": "boolean"}))]),
            &[],
            true,
        ),
        // 3. request_access
        build_tool(
            "request_access",
            "Request a scoped token or update this token's scope using a change_id (mode 'replace' or 'add').",
            props_from(vec![("request", enrollment_schema())]),
            &["request"],
            false,
        ),
        // 4. extend_access
        build_tool(
            "extend_access",
            "Request to extend this active token's life span or refresh its window up to the owner's configured default.",
            props_from(vec![
                (
                    "days",
                    json!({
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TOKEN_LIFESPAN_DAYS,
                        "description": "Optional requested life span in days (defaults to the owner's setting)."
                    }),
                ),
                (
                    "extension_id",
                    uuid_ref_with_desc("Optional extension request UUID for idempotent retries."),
                ),
            ]),
            &[],
            false,
        ),
        // 5. release_entry
        build_tool(
            "release_entry",
            "Immediately give up this token's access to one entry. A new owner grant is required to regain it.",
            props_from(vec![("vault", uuid_ref()), ("entry", uuid_ref())]),
            &["vault", "entry"],
            false,
        ),
        // 6. request_edit
        build_tool(
            "request_edit",
            "Queue one vault edit for owner review. For password replacements pass only the password source.",
            props_from(vec![("request", edit_request_schema())]),
            &["request"],
            false,
        ),
        // 7. edit_status
        build_tool(
            "edit_status",
            "Check an edit request by its UUID.",
            props_from(vec![("id", uuid_ref())]),
            &["id"],
            true,
        ),
        // 8. write_status
        build_tool(
            "write_status",
            "Check a protected HTTPS write receipt without repeating the write.",
            props_from(vec![("receipt", uuid_ref())]),
            &["receipt"],
            true,
        ),
        // 9. guest_run
        build_tool(
            "guest_run",
            "Submit a command to an owner-approved guest endpoint and retain its write receipt.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                ("receipt", uuid_ref()),
                (
                    "workflow",
                    json!({
                        "type": "object",
                        "description": "Pinned command and status request template from the Keeper skill.",
                        "properties": {
                            "origin": {"type": "string", "description": "Approved HTTPS origin."},
                            "certificate_sha256": {
                                "type": "string",
                                "pattern": "^[0-9a-f]{64}$",
                                "description": "Optional lowercase hex SHA-256 certificate pin."
                            },
                            "login": {"type": "object", "description": "Optional private POST login and captures."},
                            "body_type": {"enum": ["form", "json"]},
                            "command_field": {
                                "type": "string",
                                "description": "Unassigned submit body field name for the command."
                            },
                            "job_query": {
                                "type": "string",
                                "description": "Unassigned poll query parameter name for the job ID."
                            },
                            "argument_prefix": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 1,
                                "maxItems": 8,
                                "description": "Optional fixed JSON argument prefix before the command."
                            },
                            "submit": {
                                "type": "object",
                                "properties": {
                                    "request": {"type": "object"},
                                    "job_path": {"type": "string"}
                                },
                                "required": ["request", "job_path"],
                                "additionalProperties": false
                            },
                            "poll": {
                                "type": "object",
                                "properties": {
                                    "request": {"type": "object"},
                                    "result": {"type": "object"}
                                },
                                "required": ["request", "result"],
                                "additionalProperties": false
                            }
                        },
                        "required": ["origin", "submit", "poll", "body_type", "command_field", "job_query"],
                        "additionalProperties": false
                    }),
                ),
                (
                    "guest_command",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_GUEST_TEXT,
                        "description": "Bounded ASCII command string. JSON workflows allow multiline and tab characters (\\n, \\r, \\t)."
                    }),
                ),
                (
                    "reuse_minutes",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_GUEST_REUSE_MINUTES}),
                ),
            ]),
            &["vault", "entry", "receipt", "workflow", "guest_command"],
            false,
        ),
        // 10. guest_status
        build_tool(
            "guest_status",
            "Check the result fields approved for this guest job.",
            props_from(vec![("receipt", uuid_ref())]),
            &["receipt"],
            true,
        ),
        // 11. guest_release
        build_tool(
            "guest_release",
            "Give up this guest job's status handle. The write receipt stays available.",
            props_from(vec![("receipt", uuid_ref())]),
            &["receipt"],
            false,
        ),
        // 12. guest_wait
        build_tool(
            "guest_wait",
            "Wait for a selected status field on an approved guest job.",
            props_from(vec![
                ("receipt", uuid_ref()),
                ("until", json!({"type": "string"})),
                (
                    "equals",
                    json!({"type": ["null", "boolean", "integer", "number", "string"]}),
                ),
                (
                    "timeout",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_WAIT_SECONDS}),
                ),
            ]),
            &["receipt", "until", "equals"],
            true,
        ),
        // 13. console_open
        build_tool(
            "console_open",
            "Open an approved guest console using the pinned connection descriptor.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                (
                    "request",
                    json!({
                        "type": "object",
                        "description": "Pinned console connection descriptor.",
                        "properties": {
                            "origin": {"type": "string", "description": "Approved HTTPS origin."},
                            "certificate_sha256": {
                                "type": "string",
                                "pattern": "^[0-9a-f]{64}$",
                                "description": "Optional lowercase hex SHA-256 certificate pin."
                            },
                            "login": {"type": "object", "description": "Private POST authentication and captures."},
                            "connect": {
                                "type": "object",
                                "description": "POST request to create the console session and capture ticket/port/password."
                            },
                            "socket": {
                                "type": "object",
                                "description": "WebSocket path, headers, query, and optional RFB password placeholder."
                            }
                        },
                        "required": ["origin", "login", "connect", "socket"],
                        "additionalProperties": false
                    }),
                ),
                (
                    "reuse_minutes",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_CONSOLE_REUSE_MINUTES}),
                ),
            ]),
            &["vault", "entry", "request"],
            false,
        ),
        // 14. console_view
        build_tool(
            "console_view",
            "Check for console changes. Set image to true to request an image.",
            props_from(vec![
                ("console", uuid_ref()),
                ("image", json!({"type": "boolean"})),
            ]),
            &["console"],
            true,
        ),
        // 15. console_wait
        build_tool(
            "console_wait",
            "Wait for a console frame to change without returning any pixels.",
            props_from(vec![
                ("console", uuid_ref()),
                (
                    "timeout",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_WAIT_SECONDS}),
                ),
            ]),
            &["console"],
            true,
        ),
        // 16. console_input
        build_tool(
            "console_input",
            "Send an ordered list of key, text or pointer events to an approved guest console.",
            props_from(vec![
                ("console", uuid_ref()),
                (
                    "events",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "description": "Ordered list of 1 to 16 key, text, or left-click events.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "key": {
                                    "type": "string",
                                    "description": "Named key (Enter, Tab, Escape, arrows, F1-F12), printable ASCII key, or modifier combo (Ctrl+C, Ctrl+D, Ctrl+Alt+Del)."
                                },
                                "text": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": 160,
                                    "description": "Printable ASCII text to type."
                                },
                                "x": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 2047,
                                    "description": "Framebuffer X coordinate for left click."
                                },
                                "y": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 2047,
                                    "description": "Framebuffer Y coordinate for left click."
                                }
                            },
                            "additionalProperties": false
                        }
                    }),
                ),
            ]),
            &["console", "events"],
            false,
        ),
        // 17. console_close
        build_tool(
            "console_close",
            "Close this profile's approved guest console.",
            props_from(vec![("console", uuid_ref())]),
            &["console"],
            false,
        ),
        // 18. workflow_request
        build_tool(
            "workflow_request",
            "Ask the owner to review a bounded set of fixed HTTPS writes, guest commands and console opens.",
            props_from(vec![
                (
                    "request",
                    json!({
                        "type": "object",
                        "description": "Pinned HTTPS workflow manifest from the Keeper skill.",
                        "properties": {
                            "id": uuid_ref(),
                            "vault": uuid_ref(),
                            "entry": uuid_ref(),
                            "origin": {"type": "string", "description": "Approved HTTPS origin."},
                            "certificate_sha256": {
                                "type": "string",
                                "pattern": "^[0-9a-f]{64}$",
                                "description": "Optional lowercase hex SHA-256 certificate pin."
                            },
                            "login": {
                                "type": "object",
                                "description": "Optional shared private POST authentication and captures."
                            },
                            "minutes": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 60,
                                "description": "Authorization window in minutes (1-60)."
                            },
                            "steps": {
                                "type": "array",
                                "minItems": 1,
                                "maxItems": 8,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "name": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,31}$"},
                                        "kind": {"enum": ["write", "console", "guest"]},
                                        "request": {"type": "object"},
                                        "result": {"type": "object"},
                                        "capture_id": {"type": "boolean"},
                                        "expected_id": {
                                            "type": ["integer", "string"],
                                            "description": "Optional expected positive integer or string ID when capturing."
                                        },
                                        "command": {"type": "string", "description": "Command string for a guest step."}
                                    },
                                    "required": ["name", "request"],
                                    "additionalProperties": false
                                }
                            }
                        },
                        "required": ["id", "vault", "entry", "origin", "steps"],
                        "additionalProperties": false
                    }),
                ),
                (
                    "registration",
                    json!({
                        "type": "object",
                        "properties": {
                            "identity": {"type": "string"},
                            "project": {"type": "string"}
                        },
                        "required": ["identity", "project"],
                        "additionalProperties": false
                    }),
                ),
            ]),
            &["request"],
            false,
        ),
        // 19. workflow_status
        build_tool(
            "workflow_status",
            "Check a reviewed workflow and its write receipts.",
            props_from(vec![("workflow", uuid_ref())]),
            &["workflow"],
            true,
        ),
        // 20. workflow_run
        build_tool(
            "workflow_run",
            "Run one named step in an approved workflow.",
            props_from(vec![
                ("workflow", uuid_ref()),
                (
                    "step",
                    json!({"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,31}$"}),
                ),
            ]),
            &["workflow", "step"],
            false,
        ),
        // 21. provision_account
        build_tool(
            "provision_account",
            "Ask the owner to apply a separate stored account password in one approved HTTPS write.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                ("account", uuid_ref()),
                ("receipt", uuid_ref()),
                (
                    "workflow",
                    json!({
                        "type": "object",
                        "description": "Exact pinned https_results write with approve_write_once: true."
                    }),
                ),
                ("body_type", json!({"enum": ["form", "json"]})),
                (
                    "fields",
                    json!({
                        "type": "object",
                        "description": "Destination body field names for the account password (required) and optional username.",
                        "properties": {
                            "password": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,63}$"},
                            "username": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,63}$"}
                        },
                        "required": ["password"],
                        "additionalProperties": false
                    }),
                ),
            ]),
            &["vault", "entry", "account", "receipt", "workflow", "body_type", "fields"],
            false,
        ),
        // 22. list_vaults
        build_tool(
            "list_vaults",
            "List vaults available to the active token.",
            Map::new(),
            &[],
            true,
        ),
        // 23. list_entries
        build_tool(
            "list_entries",
            "List approved entry metadata and optionally request approved username, URL, notes, or capability fields.",
            props_from(vec![("vault", uuid_ref()), ("fields", fields_schema)]),
            &[],
            true,
        ),
        // 24. use_password
        build_tool(
            "use_password",
            "Use an approved secret with a supplied command, HTTPS request, or browser form. Credential values and command output are not returned.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                ("usage", usage_schema()),
                (
                    "action",
                    json!({
                        "type": "string",
                        "description": "Legacy configured action; mutually exclusive with usage."
                    }),
                ),
                (
                    "receipt",
                    uuid_ref_with_desc("Track one protected HTTPS write under this UUID."),
                ),
                (
                    "command",
                    json!({
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": 33,
                        "description": "The exact approved executable and arguments for an isolated command."
                    }),
                ),
                (
                    "input_base64",
                    json!({
                        "type": "string",
                        "description": "Optional base64 file content (up to 8 MiB decoded) for networked_command or write https/https_results uploads."
                    }),
                ),
            ]),
            &["entry"],
            false,
        ),
        // 25. ssh_exec
        build_tool(
            "ssh_exec",
            "Run a command on an approved ssh:// host using stored credentials without exposing secrets.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                (
                    "origin",
                    json!({
                        "type": "string",
                        "description": "Approved SSH origin (for example ssh://host:22)."
                    }),
                ),
                (
                    "command",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 8192,
                        "description": "Remote shell command to execute."
                    }),
                ),
                ("sudo", json!({"type": "boolean", "description": "Run command with sudo."})),
                (
                    "sudo_entry",
                    uuid_ref_with_desc("Optional separate entry UUID for the sudo password."),
                ),
                (
                    "attachment",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 160,
                        "description": "Optional entry attachment filename for an SSH private key."
                    }),
                ),
                (
                    "host_key_sha256",
                    json!({
                        "type": "string",
                        "description": "Optional expected SSH host key fingerprint (64-hex or SHA256:<b64>)."
                    }),
                ),
                (
                    "timeout",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_TIMEOUT}),
                ),
                (
                    "reuse_minutes",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_REUSE_MINUTES}),
                ),
            ]),
            &["vault", "entry", "origin", "command"],
            false,
        ),
        // 26. ssh_upload
        build_tool(
            "ssh_upload",
            "Upload a file to an approved ssh:// host over SFTP without exposing credentials.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                (
                    "origin",
                    json!({
                        "type": "string",
                        "description": "Approved SSH origin (for example ssh://host:22)."
                    }),
                ),
                (
                    "remote_path",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 1024,
                        "description": "Destination file path on the remote host."
                    }),
                ),
                (
                    "mode",
                    json!({
                        "type": "string",
                        "pattern": "^[0-7]{3,4}$",
                        "description": "Optional POSIX file mode (default 0600)."
                    }),
                ),
                ("attachment", json!({"type": "string", "minLength": 1, "maxLength": 160})),
                (
                    "host_key_sha256",
                    json!({
                        "type": "string",
                        "description": "Optional expected SSH host key fingerprint (64-hex or SHA256:<b64>)."
                    }),
                ),
                (
                    "timeout",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_TIMEOUT}),
                ),
                (
                    "reuse_minutes",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_REUSE_MINUTES}),
                ),
                (
                    "input_base64",
                    json!({
                        "type": "string",
                        "description": "Base64 file content (up to 8 MiB decoded)."
                    }),
                ),
                (
                    "content_base64",
                    json!({
                        "type": "string",
                        "description": "Base64 file content (up to 8 MiB decoded; mutually exclusive with input_base64 and keeper-connect input_path)."
                    }),
                ),
            ]),
            &["vault", "entry", "origin", "remote_path"],
            false,
        ),
        // 27. ssh_download
        build_tool(
            "ssh_download",
            "Download a bounded file from an approved ssh:// host over SFTP without exposing credentials.",
            props_from(vec![
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                (
                    "origin",
                    json!({
                        "type": "string",
                        "description": "Approved SSH origin (for example ssh://host:22)."
                    }),
                ),
                (
                    "remote_path",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 1024,
                        "description": "Source file path on the remote host."
                    }),
                ),
                (
                    "encoding",
                    json!({
                        "enum": ["text", "base64"],
                        "description": "Output encoding: text (default) or base64."
                    }),
                ),
                (
                    "max_bytes",
                    json!({"type": "integer", "minimum": 1, "maximum": 1_048_576}),
                ),
                ("attachment", json!({"type": "string", "minLength": 1, "maxLength": 160})),
                (
                    "host_key_sha256",
                    json!({
                        "type": "string",
                        "description": "Optional expected SSH host key fingerprint (64-hex or SHA256:<b64>)."
                    }),
                ),
                (
                    "timeout",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_TIMEOUT}),
                ),
                (
                    "reuse_minutes",
                    json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_REUSE_MINUTES}),
                ),
            ]),
            &["vault", "entry", "origin", "remote_path"],
            true,
        ),
    ]
}

fn target_user_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "description": "Optional paired remote user alias (e.g. 'alice') to ping over private LAN/Tailscale instead of prompting locally."
    })
}

fn build_next_tool(
    name: &str,
    description: &str,
    mut properties: Map<String, Value>,
    required: &[&str],
    read_only: bool,
) -> Value {
    properties.entry("note".to_owned()).or_insert_with(|| {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 180,
            "description": "Optional short audit reason. Never include credentials."
        })
    });
    properties.entry("profile".to_owned()).or_insert_with(|| {
        json!({
            "type": "string",
            "pattern": PROFILE_NAME_PATTERN,
            "description": "Optional persistent runner profile name on shared project MCP connections."
        })
    });
    let required_vals: Vec<Value> = required
        .iter()
        .map(|s| Value::String((*s).to_owned()))
        .collect();
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(properties),
            "required": required_vals,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": read_only
        }
    })
}

fn build_next_tools() -> Vec<Value> {
    vec![
        // 1. search_secrets
        build_next_tool(
            "search_secrets",
            "Zero-approval discovery of KeePass entries returning canonical kp:// and deterministic kp://id/... URIs, available fields, and policy hints (entries tagged agent:deny are hidden). Tool selection: Single HTTPS API call -> http_request; HTTPS CLI (git, curl, node, python, npm, cargo) -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI (psql, kubectl, terraform) -> run_command.",
            props_from(vec![
                (
                    "query",
                    json!({
                        "type": "string",
                        "maxLength": 256,
                        "description": "Optional case-insensitive substring filter over vault name, group path, title, URL, or URI."
                    }),
                ),
                (
                    "vault",
                    json!({
                        "type": "string",
                        "maxLength": 160,
                        "description": "Optional vault name or UUID filter."
                    }),
                ),
            ]),
            &[],
            true,
        ),
        // 2. http_request
        build_next_tool(
            "http_request",
            "Tier 1 (secret hidden): Execute a single HTTPS API call using a kp:// or single-use RAM-only kp-eph://<uuid> secret URI (auth=basic is not supported for kp-eph://). Redirects disabled by default; response headers and body scrubbed. Tool selection: Single HTTPS API call -> http_request; HTTPS CLI -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI -> run_command.",
            props_from(vec![
                (
                    "uri",
                    json!({
                        "type": "string",
                        "description": "Canonical kp://, kp://id/..., or RAM-only single-use kp-eph://<uuid> secret URI."
                    }),
                ),
                (
                    "method",
                    json!({
                        "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                        "description": "HTTP method."
                    }),
                ),
                (
                    "url",
                    json!({
                        "type": "string",
                        "description": "Target https:// URL (or explicitly approved localhost http:// URL)."
                    }),
                ),
                (
                    "auth",
                    json!({
                        "enum": ["bearer", "basic", "template", "none"],
                        "description": "Auth injection mode (default: bearer; basic is rejected for kp-eph://)."
                    }),
                ),
                (
                    "headers",
                    json!({
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Optional HTTP headers (supports {{secret}}/{{username}} when auth=template)."
                    }),
                ),
                (
                    "json",
                    json!({
                        "description": "Optional JSON request body (sets Content-Type: application/json)."
                    }),
                ),
                (
                    "body",
                    json!({
                        "type": "string",
                        "description": "Optional raw string request body."
                    }),
                ),
                (
                    "certificate_sha256",
                    json!({
                        "type": "string",
                        "description": "Optional pinned leaf certificate SHA-256 hex fingerprint."
                    }),
                ),
                (
                    "allow_redirects",
                    json!({
                        "type": "boolean",
                        "description": "Follow 3xx redirects with auth/cookie headers stripped and each hop re-validated (default: false)."
                    }),
                ),
                (
                    "timeout_secs",
                    json!({"type": "integer", "minimum": 1, "maximum": 120}),
                ),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id to re-attach without duplicating prompts.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
            ]),
            &["uri", "method", "url"],
            false,
        ),
        // 3. proxy_run
        build_next_tool(
            "proxy_run",
            "Tier 1 (secret hidden): Run an HTTPS CLI (git, curl, node, python, npm, cargo) behind Keeper's zero-knowledge placeholder MITM proxy using kp:// or single-use kp-eph://<uuid> URIs. Real secrets NEVER enter the child process; unapproved origins are blocked with 403. Tool selection: Single HTTPS API call -> http_request; HTTPS CLI -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI -> run_command.",
            props_from(vec![
                (
                    "secrets",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "env_var": {"type": "string"},
                                "uri": {
                                    "type": "string",
                                    "description": "Canonical kp://, kp://id/..., or RAM-only single-use kp-eph://<uuid> secret URI."
                                },
                                "origins": {"type": "array", "items": {"type": "string"}}
                            },
                            "required": ["env_var", "uri"],
                            "additionalProperties": false
                        },
                        "description": "Secret mappings (kp:// or single-use kp-eph://<uuid>) injected as KP_PH_... placeholders into child env."
                    }),
                ),
                (
                    "command",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string"},
                        "description": "Command argv to execute (resolved on PATH)."
                    }),
                ),
                (
                    "origins",
                    json!({
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Default approved HTTPS origins (e.g. https://api.github.com)."
                    }),
                ),
                ("cwd", json!({"type": "string"})),
                (
                    "extra_env",
                    json!({
                        "type": "object",
                        "additionalProperties": {"type": "string"}
                    }),
                ),
                ("certificate_sha256", json!({"type": "string"})),
                ("timeout_secs", json!({"type": "integer", "minimum": 1, "maximum": 300})),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
            ]),
            &["secrets", "command"],
            false,
        ),
        // 4. run_command
        build_next_tool(
            "run_command",
            "Tier 2 (process receives raw secret, stdout/stderr redacted): Run a local non-HTTP CLI (psql, kubectl, terraform) with --env, ephemeral --file (shredded on exit), or --stdin secrets and streaming redaction. Tool selection: Single HTTPS API call -> http_request; HTTPS CLI -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI -> run_command.",
            props_from(vec![
                (
                    "command",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string"},
                        "description": "Command argv to execute (resolved on PATH)."
                    }),
                ),
                (
                    "env",
                    json!({
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Map of ENV_VAR -> kp:// secret URI."
                    }),
                ),
                (
                    "files",
                    json!({
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Map of ENV_VAR -> kp:// secret URI materialized as an ephemeral owner-only file."
                    }),
                ),
                (
                    "stdin_uri",
                    json!({
                        "type": "string",
                        "description": "Optional kp:// secret URI piped to child stdin."
                    }),
                ),
                ("cwd", json!({"type": "string"})),
                (
                    "extra_env",
                    json!({
                        "type": "object",
                        "additionalProperties": {"type": "string"}
                    }),
                ),
                ("timeout_secs", json!({"type": "integer", "minimum": 1, "maximum": 300})),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
            ]),
            &["command"],
            false,
        ),
        // 5. ssh_exec
        build_next_tool(
            "ssh_exec",
            "Tier 1 (secret hidden): Run a remote command over pure-Rust SSH (russh) without exposing credentials. Provide either (vault, entry) or (username, password_uri); supports kp:// and single-use kp-eph://<uuid> URIs (host_key_sha256 is required when using kp-eph:// without a vault entry). Tool selection: Single HTTPS API call -> http_request; HTTPS CLI -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI -> run_command.",
            props_from(vec![
                ("vault", uuid_ref_with_desc("Optional vault UUID (required with entry unless authenticating via username + password_uri).")),
                ("entry", uuid_ref_with_desc("Optional entry UUID (required with vault unless authenticating via username + password_uri).")),
                ("origin", json!({"type": "string", "description": "Approved SSH origin (e.g. ssh://host:22)."})),
                ("command", json!({"type": "string", "minLength": 1, "maxLength": 4096})),
                ("sudo", json!({"type": "boolean"})),
                ("sudo_entry", uuid_ref_with_desc("Optional separate entry UUID in the same vault for sudo password (requires sudo=true).")),
                ("username", json!({"type": "string", "minLength": 1, "maxLength": 256, "description": "Optional SSH username (required when authenticating via password_uri without vault/entry)."})),
                ("password_uri", json!({"type": "string", "description": "Optional kp:// or single-use kp-eph://<uuid> secret URI for SSH password authentication."})),
                ("sudo_secret_uri", json!({"type": "string", "description": "Optional kp:// or single-use kp-eph://<uuid> secret URI for sudo password (requires sudo=true; mutually exclusive with sudo_entry)."})),
                ("attachment", json!({"type": "string", "minLength": 1, "maxLength": 160})),
                ("host_key_sha256", json!({"type": "string", "description": "Expected SSH host key fingerprint (64-hex or SHA256:<b64>; required when using kp-eph:// without a vault entry)."})),
                ("timeout", json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_TIMEOUT})),
                ("reuse_minutes", json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_REUSE_MINUTES})),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
                ("profile", json!({"type": "string", "pattern": PROFILE_NAME_PATTERN})),
            ]),
            &["origin", "command"],
            false,
        ),
        // 6. ssh_transfer
        build_next_tool(
            "ssh_transfer",
            "Tier 1 (secret hidden): Upload or download a bounded file over pure-Rust SFTP (mode: upload | download) without exposing credentials. Tool selection: Single HTTPS API call -> http_request; HTTPS CLI -> proxy_run; Remote SSH/SFTP -> ssh_exec / ssh_transfer; Local non-HTTP CLI -> run_command.",
            props_from(vec![
                ("mode", json!({"enum": ["upload", "download"], "description": "Transfer direction: upload or download."})),
                ("vault", uuid_ref()),
                ("entry", uuid_ref()),
                ("origin", json!({"type": "string", "description": "Approved SSH origin (e.g. ssh://host:22)."})),
                ("remote_path", json!({"type": "string", "minLength": 1, "maxLength": 1024})),
                ("content_base64", json!({"type": "string", "description": "Upload payload (base64, when mode=upload)."})),
                ("input_base64", json!({"type": "string", "description": "Upload payload alias (base64, when mode=upload)."})),
                ("mode_octal", json!({"type": "string", "pattern": "^[0-7]{3,4}$", "description": "Optional POSIX mode for upload."})),
                ("encoding", json!({"enum": ["text", "base64"], "description": "Download output encoding (when mode=download)."})),
                ("max_bytes", json!({"type": "integer", "minimum": 1, "maximum": 1_048_576})),
                ("attachment", json!({"type": "string", "minLength": 1, "maxLength": 160})),
                ("host_key_sha256", json!({"type": "string"})),
                ("timeout", json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_TIMEOUT})),
                ("reuse_minutes", json!({"type": "integer", "minimum": 1, "maximum": MAX_SSH_REUSE_MINUTES})),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
                ("profile", json!({"type": "string", "pattern": PROFILE_NAME_PATTERN})),
            ]),
            &["mode", "vault", "entry", "origin", "remote_path"],
            false,
        ),
        // 7. resolve_check
        build_next_tool(
            "resolve_check",
            "Tier 3 (read-only): Verify vault unlock state and kp:// URI + field resolution without ever returning secret bytes.",
            props_from(vec![(
                "uri",
                json!({
                    "type": "string",
                    "description": "Canonical kp:// or kp://id/... URI to verify."
                }),
            )]),
            &["uri"],
            true,
        ),
        // 8. mint_secret_ref
        build_next_tool(
            "mint_secret_ref",
            "Tier 3 (consumer-isolated): Mint a single-use, TTL-bounded opaque kpref_... token from a kp:// or RAM-only kp-eph://<uuid> URI bound to (consumer_id, origin). Agents can NEVER redeem secretRefs; only the authenticated out-of-band consumer can redeem once.",
            props_from(vec![
                ("uri", json!({"type": "string", "description": "Canonical kp://, kp://id/..., or RAM-only single-use kp-eph://<uuid> secret URI."})),
                ("consumer_id", json!({"type": "string", "minLength": 1, "maxLength": 128})),
                ("origin", json!({"type": "string", "description": "Approved target origin bound to this secretRef."})),
                ("field", json!({"enum": ["password", "totp"], "description": "Optional field label for kp-eph:// secretRef redemption ('password' or 'totp'; omit for kp:// URIs which use #<field> fragments)."})),
                ("ttl_secs", json!({"type": "integer", "minimum": 1, "maximum": 600, "description": "TTL in seconds (default 300, max 600; clamped to remaining ephemeral TTL for kp-eph://)."})),
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval request_id.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("session_token", json!({"type": "string"})),
                ("target_user", target_user_schema()),
            ]),
            &["uri", "consumer_id", "origin"],
            false,
        ),
        // 9. vault_edit
        build_next_tool(
            "vault_edit",
            "Tier 4 (owner-assisted): Request an owner-reviewed vault edit (create_entry, update_entry, replace_password, move_entry, recycle_entry). Policy attributes (agent:deny, keeper.origins, keeper.tier) are strictly immutable to agents.",
            props_from(vec![
                ("request_id", uuid_ref_with_desc("Optional pending JIT approval or idempotent retry UUID.")),
                ("wait_timeout_sec", json!({"type": "integer", "minimum": 0, "maximum": 120})),
                ("target_user", target_user_schema()),
                (
                    "edit",
                    json!({
                        "type": "object",
                        "description": "Vault edit specification (operation, vault, entry/group/parent, fields, password_source).",
                        "properties": {
                            "id": uuid_ref_with_desc("Optional edit request UUID (defaults to request_id or a fresh UUID)."),
                            "operation": {
                                "enum": [
                                    "create_entry",
                                    "update_entry",
                                    "replace_password",
                                    "move_entry",
                                    "recycle_entry",
                                    "create_group",
                                    "rename_group",
                                    "move_group",
                                    "recycle_group"
                                ]
                            },
                            "vault": uuid_ref(),
                            "entry": uuid_ref(),
                            "group": uuid_ref(),
                            "parent": uuid_ref(),
                            "fields": {
                                "type": "object",
                                "additionalProperties": {"type": "string"}
                            },
                            "password_source": {"enum": ["generate", "owner"]}
                        },
                        "required": ["operation", "vault"],
                        "additionalProperties": false
                    }),
                ),
                ("profile", json!({"type": "string", "pattern": PROFILE_NAME_PATTERN})),
            ]),
            &["edit"],
            false,
        ),
        // 10. approval_status
        build_next_tool(
            "approval_status",
            "Check the current status (pending | approved | denied | expired | consumed | not_found) of a bounded JIT approval or owner prompt request_id.",
            props_from(vec![(
                "request_id",
                uuid_ref_with_desc("Pending JIT approval or owner prompt request_id UUID."),
            )]),
            &["request_id"],
            true,
        ),
        // 11. pair_consumer
        build_next_tool(
            "pair_consumer",
            "Tier 3 (autonomous consumer pairing): Pair an out-of-band local consumer (for example Fishtank) with scope autonomous_only without GUI prompts when Autonomous Sandbox Mode is enabled on at least one unlocked vault. Returns consumer_id, consumer_secret, consumer_pipe, allowed_exe_path, and scope; paired consumers are restricted exclusively to autonomous vaults.",
            props_from(vec![
                (
                    "consumer_id",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Unique consumer identifier (for example 'fishtank'). Cannot overwrite an owner-paired all_vaults consumer."
                    }),
                ),
                (
                    "allowed_exe_path",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 1024,
                        "description": "Absolute executable path of the local consumer binary under a trusted install root."
                    }),
                ),
            ]),
            &["consumer_id", "allowed_exe_path"],
            false,
        ),
        // 12. request_vault_credential
        build_next_tool(
            "request_vault_credential",
            "Ask the owner (via Desktop UI or Headless Owner Plane) to enter a permanent account credential saved atomically into KeePass (.kdbx) with missing groups created and keeper.origins + keeper.tier='proxy' pinned. Returns only deterministic kp://id/... URIs and metadata (zero raw secrets). At least one of url or allowed_origins is required.",
            props_from(vec![
                (
                    "title",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 120,
                        "description": "Short human-readable entry title shown to the owner and saved in KeePass."
                    }),
                ),
                (
                    "reason",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 500,
                        "description": "Clear explanation shown to the owner describing why this credential is needed."
                    }),
                ),
                (
                    "group_path",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 520,
                        "description": "Target KeePass folder path separated by '/' (1 to 8 segments, e.g. 'Business/Hosting')."
                    }),
                ),
                (
                    "url",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 2048,
                        "description": "Optional login or API URL (at least one of url or allowed_origins is required; origin must be https://, ssh://, or loopback http://)."
                    }),
                ),
                (
                    "allowed_origins",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "uniqueItems": true,
                        "items": {"type": "string", "minLength": 1, "maxLength": 2048},
                        "description": "Optional list of approved origins saved to keeper.origins (at least one of url or allowed_origins is required; https://, ssh://, or loopback http://)."
                    }),
                ),
                (
                    "fields",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "uniqueItems": true,
                        "items": {
                            "type": "string",
                            "pattern": "^[a-z][a-z0-9_]{1,31}$"
                        },
                        "description": "Non-empty list of fields to collect (built-in: username, password, token, totp, url, notes; or custom lowercase protected attributes matching ^[a-z][a-z0-9_]{1,31}$)."
                    }),
                ),
                (
                    "vault",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 160,
                        "description": "Optional target vault UUID or display name."
                    }),
                ),
                (
                    "wait_timeout_sec",
                    json!({
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 300,
                        "description": "Bounded wait timeout in seconds (default 180, max 300; pass 0 to enqueue and return pending_approval immediately)."
                    }),
                ),
                (
                    "request_id",
                    uuid_ref_with_desc("Optional pending owner prompt request_id UUID for caller-bound idempotent re-attach."),
                ),
                ("target_user", target_user_schema()),
            ]),
            &["title", "reason", "group_path", "fields"],
            false,
        ),
        // 13. prompt_ephemeral_secret
        build_next_tool(
            "prompt_ephemeral_secret",
            "Ask the owner (via Desktop UI or Headless Owner Plane) for a one-time RAM-only ephemeral secret (OTP/2FA code, temporary password, or token). Never saved to disk or .kdbx; single-use with a 120s TTL; returns opaque kp-eph://<uuid> usable ONLY in Tier 1 tools (http_request, proxy_run, ssh_exec, mint_secret_ref) and strictly prohibited in Tier 2 run_command.",
            props_from(vec![
                (
                    "title",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 120,
                        "description": "Short human-readable prompt title shown to the owner."
                    }),
                ),
                (
                    "reason",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 500,
                        "description": "Clear explanation shown to the owner describing why this one-time secret is needed."
                    }),
                ),
                (
                    "kind",
                    json!({
                        "enum": ["otp", "password", "token"],
                        "description": "Type of one-time secret requested: otp, password, or token."
                    }),
                ),
                (
                    "allowed_origins",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "uniqueItems": true,
                        "items": {"type": "string", "minLength": 1, "maxLength": 2048},
                        "description": "Non-empty list of approved origins (https://, ssh://, or loopback http://) pinning where kp-eph:// may be consumed."
                    }),
                ),
                (
                    "consumer_id",
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional out-of-band consumer ID (for example 'fish') pinning mint_secret_ref redemption."
                    }),
                ),
                (
                    "wait_timeout_sec",
                    json!({
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 300,
                        "description": "Bounded wait timeout in seconds (default 180, max 300; pass 0 to enqueue and return pending_approval immediately)."
                    }),
                ),
                (
                    "request_id",
                    uuid_ref_with_desc("Optional pending owner prompt request_id UUID for caller-bound idempotent re-attach."),
                ),
                ("target_user", target_user_schema()),
            ]),
            &["title", "reason", "kind", "allowed_origins"],
            false,
        ),
    ]
}
