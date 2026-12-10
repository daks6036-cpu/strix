/**
 * Turn the engine's event stream into the rows a chat transcript renders.
 *
 * The engine records its own transcript per agent. Two event types carry it:
 *
 * - `chat`  — a conversation turn. `data.role` is `user` (the opening
 *             instruction, or a message steered into the agent) or `assistant`.
 * - `tool`  — one tool call, keyed by `call_id`, with `data.tool_name`,
 *             `data.args`, `data.status` and, once it returns, `data.result`.
 *
 * User turns are rendered from the console's own message log, which knows about
 * ordering and notices, so this reducer emits assistant turns and tool
 * activity. Nothing is invented: a row exists only for an engine event.
 */
import type { TranscriptEvent } from "./api";

export interface ChatRow {
  key: string;
  kind: "assistant" | "tool" | "note";
  agentId: string;
  agentName: string;
  at: string;
  /** Assistant text, or the tool's name. */
  text: string;
  tool?: string;
  /** Pretty-printed arguments plus the result, when present. */
  detail?: string;
  status?: string;
  /** True when the call returned an error-shaped result. */
  failed?: boolean;
}

function asText(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max)}\n… ${value.length - max} more characters` : value;
}

function toolDetail(args: unknown, result: unknown): string {
  const parts: string[] = [];
  const argsText = asText(args).trim();
  if (argsText && argsText !== "{}") parts.push(`arguments\n${argsText}`);
  const resultText = asText(result).trim();
  if (resultText) parts.push(`result\n${resultText}`);
  return truncate(parts.join("\n\n"), 24_000);
}

function looksFailed(status: unknown, result: unknown): boolean {
  if (typeof status === "string" && ["failed", "error", "blocked", "denied"].includes(status)) {
    return true;
  }
  if (result && typeof result === "object" && !Array.isArray(result)) {
    const record = result as Record<string, unknown>;
    if (record.success === false || typeof record.error === "string") return true;
  }
  return false;
}

export function buildRows(
  events: TranscriptEvent[],
  agents: { id: string; name: string }[],
): ChatRow[] {
  const names = new Map(agents.map((agent) => [agent.id, agent.name]));
  const rows: ChatRow[] = [];
  for (const event of events) {
    const agentId = event.agent_id || "root";
    const agentName = names.get(agentId) ?? agentId;
    const data = (event.data ?? {}) as Record<string, unknown>;

    if (event.type === "chat") {
      // User turns come from the console's message log, not from here, so they
      // are not repeated in the transcript.
      if (String(data.role ?? "") === "user") continue;
      const content = asText(data.content).trim();
      if (!content) continue;
      const metadata = (data.metadata ?? {}) as Record<string, unknown>;
      const source = typeof metadata.source === "string" ? metadata.source : undefined;
      rows.push({
        key: event.id,
        kind: source === "action_approval" ? "note" : "assistant",
        agentId,
        agentName,
        at: event.timestamp,
        text: truncate(content, 40_000),
        status: source,
      });
      continue;
    }

    if (event.type === "tool" || event.type === "tool_call" || event.type === "tool_output") {
      const tool = String(data.tool_name ?? data.name ?? data.tool ?? "tool");
      const result = data.result ?? data.output ?? data.content;
      const status = typeof data.status === "string" ? data.status : undefined;
      // An upserted call keeps its newest version; the live view already
      // replaces the earlier event, but guard against a duplicate here too.
      const existing = rows.findIndex((row) => row.kind === "tool" && row.key === event.id);
      const row: ChatRow = {
        key: event.id,
        kind: "tool",
        agentId,
        agentName,
        at: event.timestamp,
        text: tool,
        tool,
        detail: toolDetail(data.args ?? data.arguments, result),
        status,
        failed: looksFailed(status, result),
      };
      if (existing >= 0) {
        rows[existing] = row;
      } else {
        rows.push(row);
      }
      continue;
    }

    if (event.type === "error") {
      rows.push({
        key: event.id,
        kind: "note",
        agentId,
        agentName,
        at: event.timestamp,
        text: asText(data.message ?? data.content ?? "error"),
      });
    }
  }
  return rows;
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

export function severityCounts(vulnerabilities: { severity?: unknown }[]): Record<string, number> {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const vulnerability of vulnerabilities) {
    const raw = String(vulnerability.severity ?? "").toLowerCase().trim();
    const bucket = (SEVERITY_ORDER as readonly string[]).includes(raw) ? raw : "low";
    counts[bucket] += 1;
  }
  return counts;
}

export function severityClass(severity: unknown): string {
  const raw = String(severity ?? "").toLowerCase();
  return (SEVERITY_ORDER as readonly string[]).includes(raw) ? raw : "low";
}
