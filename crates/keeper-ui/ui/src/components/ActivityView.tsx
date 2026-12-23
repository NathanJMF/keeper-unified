import React, { useMemo, useState } from "react";
import type { ActivityFilter, ActivityRow } from "../types";
import { AlertIcon, ChevronDownIcon, ChevronRightIcon, ClockIcon, CloseIcon, SearchIcon } from "./Icons";
import { formatTableTime } from "./VaultsView";

export function renderAutonomousBadge(row: ActivityRow): React.ReactNode {
  if (!row.autonomous) return null;
  return (
    <span
      className="keeper-badge autonomous"
      title="Authorized automatically via Autonomous Sandbox Vault"
    >
      Autonomous
    </span>
  );
}

export function renderSecurityAlertBadge(row: ActivityRow): React.ReactNode {
  const alert = row.security_alert ?? (row.action === "exfil_blocked" || row.action === "redaction_triggered" ? row.action : null);
  if (alert === "exfil_blocked") {
    return (
      <span className="keeper-alert-pill exfil" title="Exfiltration attempt blocked (403 Forbidden)">
        <AlertIcon size={12} />
        Exfil Blocked
      </span>
    );
  }
  if (alert === "redaction_triggered") {
    return (
      <span className="keeper-alert-pill redaction" title="Secret bytes scrubbed from command output">
        <AlertIcon size={12} />
        Output Redacted
      </span>
    );
  }
  return null;
}

interface ActivityViewProps {
  rows: ActivityRow[];
  filter: ActivityFilter;
  onFilterChange: (next: ActivityFilter) => void;
}

interface GroupedActivity {
  groupKey: string;
  title: string;
  latest: ActivityRow;
  events: ActivityRow[];
}

export const ActivityView: React.FC<ActivityViewProps> = ({ rows, filter, onFilterChange }) => {
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const [selectedEvent, setSelectedEvent] = useState<ActivityRow | null>(null);

  const groups = useMemo<GroupedActivity[]>(() => {
    const map = new Map<string, GroupedActivity>();
    for (const row of rows) {
      const existing = map.get(row.group_key);
      if (existing) {
        existing.events.push(row);
      } else {
        map.set(row.group_key, {
          groupKey: row.group_key,
          title: row.group_title,
          latest: row,
          events: [row],
        });
      }
    }
    return Array.from(map.values());
  }, [rows]);

  const toggleGroup = (key: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const filterFields: [keyof ActivityFilter, string][] = [
    ["vault", "Vault"],
    ["group", "Group"],
    ["key", "Key"],
    ["identity", "Identity"],
    ["model", "Model"],
    ["chat", "Chat"],
    ["action", "Action"],
    ["outcome", "Outcome"],
  ];

  const hasActiveFilter = Object.values(filter).some((v) => Boolean(v && v.trim()));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, flex: 1, minHeight: 0 }}>
      <div className="keeper-section-header">
        <div className="keeper-section-heading">
          <div className="keeper-section-icon">
            <ClockIcon size={20} />
          </div>
          <div>
            <div className="keeper-breadcrumb">Audit Trail</div>
            <h1 className="keeper-title">Activity</h1>
          </div>
        </div>
        <button
          type="button"
          className={`keeper-btn ${filtersOpen || hasActiveFilter ? "keeper-btn-accent" : ""}`}
          onClick={() => setFiltersOpen((v) => !v)}
        >
          <SearchIcon size={14} />
          Filters
        </button>
      </div>

      {filtersOpen && (
        <div className="keeper-filter-grid">
          {filterFields.map(([field, placeholder]) => (
            <input
              key={field}
              type="search"
              className="keeper-input"
              placeholder={placeholder}
              value={filter[field] ?? ""}
              onChange={(e) => onFilterChange({ ...filter, [field]: e.target.value })}
              aria-label={`Filter activity by ${placeholder}`}
            />
          ))}
        </div>
      )}

      <div className="keeper-card">
        {groups.length === 0 ? (
          <div className="keeper-empty">
            <ClockIcon size={30} />
            <div>{hasActiveFilter ? "No activity matches these filters" : "No activity recorded"}</div>
          </div>
        ) : (
          <div className="keeper-table-scroll">
            <table className="keeper-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Identity</th>
                  <th>Vault</th>
                  <th>Group</th>
                  <th>Key</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((grp) => {
                  const multi = grp.events.length > 1;
                  const expanded = expandedGroups.has(grp.groupKey);
                  const row = grp.latest;
                  return (
                    <React.Fragment key={grp.groupKey}>
                      <tr onClick={() => setSelectedEvent(row)}>
                        <td className="keeper-muted">
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                            {multi && (
                              <button
                                type="button"
                                className="keeper-btn keeper-btn-quiet"
                                style={{ padding: 2, minHeight: 20 }}
                                aria-label={expanded ? "Collapse activity group" : "Expand activity group"}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleGroup(grp.groupKey);
                                }}
                              >
                                {expanded ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                              </button>
                            )}
                            {formatTableTime(row.completed_at ?? row.decided_at ?? row.requested_at)}
                          </span>
                        </td>
                        <td style={{ fontWeight: 600 }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                            {renderSecurityAlertBadge(row)}
                            {renderAutonomousBadge(row)}
                            <span>{multi ? `${grp.title} (${grp.events.length})` : row.action}</span>
                          </span>
                        </td>
                        <td className="keeper-muted">{row.identity ? `${row.identity} (reported)` : "—"}</td>
                        <td className="keeper-muted">{row.vault_name ?? "—"}</td>
                        <td className="keeper-muted">{row.group_name ?? "—"}</td>
                        <td className="keeper-muted">{row.entry_title ?? "—"}</td>
                        <td>
                          <span className={`keeper-badge ${row.outcome_tone}`}>{row.outcome}</span>
                        </td>
                      </tr>
                      {multi &&
                        expanded &&
                        grp.events.map((ev) => (
                          <tr
                            key={ev.id}
                            className="keeper-scope-row"
                            onClick={() => setSelectedEvent(ev)}
                          >
                            <td className="keeper-muted" style={{ paddingLeft: 32 }}>
                              {formatTableTime(ev.completed_at ?? ev.decided_at ?? ev.requested_at)}
                            </td>
                            <td>
                              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                                {renderSecurityAlertBadge(ev)}
                                {renderAutonomousBadge(ev)}
                                <span>{ev.action}</span>
                              </span>
                            </td>
                            <td className="keeper-muted">{ev.identity ? `${ev.identity} (reported)` : "—"}</td>
                            <td className="keeper-muted">{ev.vault_name ?? "—"}</td>
                            <td className="keeper-muted">{ev.group_name ?? "—"}</td>
                            <td className="keeper-muted">{ev.entry_title ?? "—"}</td>
                            <td>
                              <span className={`keeper-badge ${ev.outcome_tone}`}>{ev.outcome}</span>
                            </td>
                          </tr>
                        ))}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedEvent && (
        <div className="keeper-modal-backdrop" onClick={() => setSelectedEvent(null)}>
          <div className="keeper-modal" style={{ width: 720 }} onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Activity Details</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setSelectedEvent(null)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800 }}>{selectedEvent.action}</h2>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <span className={`keeper-badge ${selectedEvent.outcome_tone}`}>{selectedEvent.outcome}</span>
                {renderAutonomousBadge(selectedEvent)}
                <span className="keeper-muted">{formatTableTime(selectedEvent.requested_at)}</span>
              </div>

              <div className="keeper-event-section">
                <strong>Resource</strong>
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Vault</span>
                  <span>{selectedEvent.vault_name ?? "—"}</span>
                  <span className="keeper-facts-label">Group</span>
                  <span>{selectedEvent.group_name ?? "—"}</span>
                  <span className="keeper-facts-label">Key</span>
                  <span>{selectedEvent.entry_title ?? "—"}</span>
                </div>
              </div>

              <div className="keeper-event-section">
                <strong>Request</strong>
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Identity</span>
                  <span>{selectedEvent.identity ? `${selectedEvent.identity} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Project</span>
                  <span>{selectedEvent.project ? `${selectedEvent.project} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Model</span>
                  <span>{selectedEvent.model ? `${selectedEvent.model} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Chat</span>
                  <span>{selectedEvent.chat ? `${selectedEvent.chat} (reported)` : "—"}</span>
                </div>
              </div>

              <div className="keeper-event-section">
                <strong>Execution</strong>
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Destination</span>
                  <span>{selectedEvent.destination ?? "—"}</span>
                  <span className="keeper-facts-label">Authorization</span>
                  <span>{selectedEvent.decision ?? "—"}</span>
                  {selectedEvent.detail && (
                    <>
                      <span className="keeper-facts-label">Reason</span>
                      <span>{selectedEvent.detail}</span>
                    </>
                  )}
                  {selectedEvent.http_status !== null && (
                    <>
                      <span className="keeper-facts-label">HTTP Status</span>
                      <span>{selectedEvent.http_status}</span>
                    </>
                  )}
                </div>
              </div>

              <div className="keeper-event-section">
                <strong>Audit Note</strong>
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Agent Note</span>
                  <span>{selectedEvent.note || "No note provided."}</span>
                </div>
              </div>

              <details className="keeper-tech-disclosure">
                <summary>
                  <span>Technical Details</span>
                  <ChevronDownIcon size={13} />
                </summary>
                <div className="keeper-tech-body">
                  <span className="keeper-tech-k">Token Record</span>
                  <span className="keeper-tech-v">{selectedEvent.token_id ?? "—"}</span>
                  <span className="keeper-tech-k">Vault ID</span>
                  <span className="keeper-tech-v">{selectedEvent.vault_id ?? "—"}</span>
                  <span className="keeper-tech-k">Entry ID</span>
                  <span className="keeper-tech-v">{selectedEvent.entry_id ?? "—"}</span>
                  <span className="keeper-tech-k">Recorded Scope</span>
                  <span className="keeper-tech-v">{selectedEvent.scope ?? "—"}</span>
                </div>
              </details>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setSelectedEvent(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
