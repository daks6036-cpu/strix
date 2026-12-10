/** Small presentational pieces shared by the console panes. */
import { useState } from "react";
import type { ChatRow } from "./transcript";
import { severityClass } from "./transcript";
import type { AgentInfo, Approval, Vulnerability } from "./api";

export function StatusPill({ state }: { state: string }) {
  const running = ["running", "preparing", "queued"].includes(state);
  const failed = ["failed", "interrupted"].includes(state);
  const cls = running ? "running" : failed ? "failed" : state === "completed" ? "done" : "";
  return (
    <span className={`pill ${cls}`}>
      {running ? <span className="dot spin">●</span> : <span className="dot" />}
      {state}
    </span>
  );
}

export function ChatRowView({ row }: { row: ChatRow }) {
  if (row.kind === "tool") {
    return (
      <div className="msg">
        <div className="avatar">{row.agentName.slice(0, 2).toUpperCase()}</div>
        <details className={`tool-card ${row.failed ? "failed" : ""}`}>
          <summary>
            <span className="tool-name">▸ {row.tool ?? "tool"}</span>
            <span className="tool-agent">{row.agentName}</span>
            {row.status ? <span className="pill">{row.status}</span> : null}
            {row.failed ? <span className="pill failed">error</span> : null}
          </summary>
          <pre>{row.detail || "(no arguments or output)"}</pre>
        </details>
      </div>
    );
  }
  if (row.kind === "note") {
    return (
      <div className="msg">
        <div className="avatar">{row.agentName.slice(0, 2).toUpperCase()}</div>
        <div className="bubble system">{row.text}</div>
      </div>
    );
  }
  return (
    <div className="msg">
      <div className="avatar">{row.agentName.slice(0, 2).toUpperCase()}</div>
      <div className="bubble">
        <div className="meta-line">
          <span>{row.agentName}</span>
          {row.status ? <span className="muted">{row.status}</span> : null}
        </div>
        <div style={{ whiteSpace: "pre-wrap" }}>{row.text}</div>
      </div>
    </div>
  );
}

export function AgentList({ agents }: { agents: AgentInfo[] }) {
  if (agents.length === 0) return <div className="muted small">No agents yet.</div>;
  const children = new Map<string | null, AgentInfo[]>();
  for (const agent of agents) {
    const key = agent.parent_id ?? null;
    const list = children.get(key) ?? [];
    list.push(agent);
    children.set(key, list);
  }
  const ordered: AgentInfo[] = [];
  const visit = (parent: string | null) => {
    for (const agent of children.get(parent) ?? []) {
      ordered.push(agent);
      visit(agent.id);
    }
  };
  visit(null);
  return (
    <div>
      {ordered.map((agent) => (
        <div key={agent.id} className="agent-row">
          <span className={`dot ${agent.status === "failed" ? "failed" : agent.status === "running" ? "running" : ""}`} />
          <span className={`name ${agent.parent_id ? "child" : ""}`} title={agent.id}>
            {agent.name}
          </span>
          <span className="muted small">{agent.status}</span>
        </div>
      ))}
    </div>
  );
}

export function SeverityStats({ counts }: { counts: Record<string, number> }) {
  const entries: [string, number][] = [
    ["critical", counts.critical ?? 0],
    ["high", counts.high ?? 0],
    ["medium", counts.medium ?? 0],
    ["low", counts.low ?? 0],
  ];
  return (
    <div className="stat-grid">
      {entries.map(([label, value]) => (
        <div key={label} className="stat">
          <div className={`value pill ${label}`} style={{ border: "none", padding: 0, fontSize: 17 }}>
            {value}
          </div>
          <div className="label">{label}</div>
        </div>
      ))}
    </div>
  );
}

export function VulnerabilityList({
  vulnerabilities,
  onOpen,
}: {
  vulnerabilities: Vulnerability[];
  onOpen: (vulnerability: Vulnerability) => void;
}) {
  if (vulnerabilities.length === 0) {
    return <div className="muted small">No findings recorded yet.</div>;
  }
  return (
    <div>
      {vulnerabilities.map((vulnerability, index) => (
        <button
          key={String(vulnerability.id ?? index)}
          className="vuln"
          onClick={() => onOpen(vulnerability)}
        >
          <div className="row" style={{ marginBottom: 4 }}>
            <span className={`pill ${severityClass(vulnerability.severity)}`}>
              {String(vulnerability.severity ?? "low")}
            </span>
          </div>
          <div className="vuln-title">{String(vulnerability.title ?? "Untitled finding")}</div>
          <div className="muted small">
            {String(vulnerability.target ?? vulnerability.endpoint ?? "")}
          </div>
        </button>
      ))}
    </div>
  );
}

export function VulnerabilityModal({
  vulnerability,
  onClose,
}: {
  vulnerability: Vulnerability;
  onClose: () => void;
}) {
  const fields: [string, string][] = [
    ["Description", String(vulnerability.description ?? "")],
    ["Impact", String(vulnerability.impact ?? "")],
    ["Remediation", String(vulnerability.remediation ?? "")],
    ["Evidence", String(vulnerability.evidence ?? vulnerability.poc ?? "")],
  ];
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(event) => event.stopPropagation()}>
        <div className="modal-head">
          <span className={`pill ${severityClass(vulnerability.severity)}`}>
            {String(vulnerability.severity ?? "low")}
          </span>
          <strong style={{ flex: 1 }}>{String(vulnerability.title ?? "Finding")}</strong>
          <button className="ghost" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="modal-body">
          {fields
            .filter(([, value]) => value)
            .map(([label, value]) => (
              <div key={label}>
                <h3>{label}</h3>
                <p style={{ whiteSpace: "pre-wrap", color: "var(--text)" }}>{value}</p>
              </div>
            ))}
          <details className="disclosure">
            <summary>Raw record</summary>
            <pre>{JSON.stringify(vulnerability, null, 2)}</pre>
          </details>
        </div>
      </div>
    </div>
  );
}

export function Approvals({
  approvals,
  onDecide,
  busy,
}: {
  approvals: Approval[];
  onDecide: (approvalId: string, approved: boolean) => void;
  busy: boolean;
}) {
  if (approvals.length === 0) return null;
  return (
    <div className="section" style={{ borderColor: "#57390f" }}>
      <div className="section-title" style={{ color: "var(--high)" }}>
        Action approvals
      </div>
      {approvals.map((approval) => (
        <div key={approval.approval_id} style={{ marginBottom: 10 }}>
          <div className="small" style={{ marginBottom: 4 }}>
            <strong>{approval.agent_name ?? approval.agent_id}</strong> wants to run{" "}
            <span className="mono">{approval.tool}</span>
            {approval.risky ? <span className="pill high">risky</span> : null}
          </div>
          <pre style={{ maxHeight: 140, overflow: "auto", margin: "0 0 6px" }}>{approval.summary}</pre>
          <div className="row">
            <button className="primary" disabled={busy} onClick={() => onDecide(approval.approval_id, true)}>
              Approve
            </button>
            <button className="danger" disabled={busy} onClick={() => onDecide(approval.approval_id, false)}>
              Deny
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}

export function Disclosure({ title, children }: { title: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="section">
      <details className="disclosure" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>{title}</summary>
        <div style={{ marginTop: 10 }}>{children}</div>
      </details>
    </div>
  );
}
