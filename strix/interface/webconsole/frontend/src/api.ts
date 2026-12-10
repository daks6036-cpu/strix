/**
 * Typed client for the console HTTP API.
 *
 * Everything here talks to the Python server in the same origin. Scans are
 * started by posting a chat turn, so the network contract is small: bootstrap,
 * a transcript poll, one command endpoint, and an SSE change stream.
 */

export type ScanState =
  | "idle"
  | "preparing"
  | "running"
  | "stopped"
  | "completed"
  | "failed"
  | "interrupted";

export interface ConsoleMessage {
  id: string;
  role: "user" | "system" | "assistant";
  text: string;
  kind: string;
  at: number;
  run?: string | null;
  agent_id?: string | null;
}

export interface RunInfo {
  name: string | null;
  state: ScanState;
  phase: string;
  backend: string;
  error: string | null;
  targets: string[];
  finished: boolean;
}

export interface AgentInfo {
  id: string;
  name: string;
  status: string;
  parent_id: string | null;
  model: string | null;
}

export interface TranscriptEvent {
  id: string;
  type: "chat" | "tool_call" | "tool_output" | "error" | string;
  agent_id: string;
  timestamp: string;
  version: number;
  data: Record<string, unknown>;
}

export interface Vulnerability {
  id?: string;
  title?: string;
  severity?: string;
  description?: string;
  impact?: string;
  remediation?: string;
  [key: string]: unknown;
}

export interface Approval {
  approval_id: string;
  agent_id: string | null;
  agent_name: string | null;
  tool: string | null;
  summary: string;
  risky: boolean | null;
  category: string | null;
  expires_at: string | null;
}

export interface ComposerState {
  model: string | null;
  has_key: boolean;
  key_hint: string | null;
  api_base: string | null;
  scan_modes: string[];
  scope_modes: string[];
  backend: string;
}

export interface UploadedSource {
  path: string;
  display: string;
  files: number;
  kind: string;
}

export interface SessionPayload {
  id: string;
  created_at: number;
  run: { name: string | null; state: ScanState; phase: string; error: string | null; backend: string } | null;
  targets: string[];
  uploads: UploadedSource[];
  scan_mode: string;
  scope_mode: string;
  max_budget_usd: number | null;
  max_turns: number;
  messages: ConsoleMessage[];
  composer: ComposerState;
}

export interface Transcript {
  session_id: string;
  messages: ConsoleMessage[];
  run: RunInfo | null;
  agents: AgentInfo[];
  events: TranscriptEvent[];
  vulnerabilities: Vulnerability[];
  approvals: Approval[];
  usage: Record<string, unknown>;
  report_ready: boolean;
}

export interface ProviderInfo {
  id: string;
  /** LiteLLM prefix for this provider's models (Google routes as "gemini"). */
  model_prefix: string;
  label: string;
  key_env: string | null;
  key_label: string;
  key_hint: string;
  key_url: string;
  api_base: string | null;
  default_model: string;
  models: string[];
  note: string;
}

export interface ModelStatus {
  model: string | null;
  api_base: string | null;
  key_source: string | null;
  key_hint: string | null;
  api_type: string | null;
  reasoning_effort: string | null;
  effort_models: string[];
  catalog: { id: string; label: string; provider: string; note: string }[];
  providers: ProviderInfo[];
}

export interface Bootstrap {
  session: SessionPayload;
  model: ModelStatus;
  backend: string;
  history_count: number;
  version: string;
}

export interface HistoryEntry {
  name: string;
  target: string | null;
  scan_mode: string | null;
  status: string | null;
  start_time: string | null;
  end_time: string | null;
  finished: boolean;
  severity_counts: Record<string, number>;
  dir: string;
}

export interface RunDetail {
  name: string;
  summary: Record<string, unknown>;
  vulnerabilities: Vulnerability[];
  report_markdown: string;
  files: string[];
}

export interface ModelCheckResult {
  ok: boolean;
  model: string | null;
  error?: string;
  api_type?: string;
}

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
    ...init,
  });
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const body = (payload ?? {}) as { error?: string; message?: string };
    throw new ApiError(
      body.error ?? "request_failed",
      body.message ?? body.error ?? `Request failed (${response.status})`,
      response.status,
    );
  }
  return payload as T;
}

export function bootstrap(): Promise<Bootstrap> {
  return request<Bootstrap>("/api/bootstrap");
}

export function fetchTranscript(sessionId: string): Promise<Transcript> {
  return request<Transcript>(`/api/transcript?session=${encodeURIComponent(sessionId)}`);
}

export interface CommandResult {
  ok: boolean;
  result: unknown;
}

export function sendCommand(
  command: string,
  payload: Record<string, unknown>,
): Promise<CommandResult> {
  return request<CommandResult>("/api/command", {
    method: "POST",
    body: JSON.stringify({ command, payload }),
  });
}

export function checkModel(input: {
  model?: string;
  api_key?: string;
  api_base?: string;
}): Promise<ModelCheckResult> {
  return request<ModelCheckResult>("/api/model/check", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export interface UploadResult {
  ok: boolean;
  result: SessionPayload;
}

/**
 * Send files (any mix of archives and loose source files) to a session.
 *
 * The body is real multipart/form-data so the browser streams the file rather
 * than reading it into a JSON string; the server extracts archives and turns the
 * result into scan targets.
 */
export async function uploadSources(
  sessionId: string,
  files: File[],
  pasted: { filename: string; text: string }[] = [],
): Promise<SessionPayload> {
  const form = new FormData();
  for (const file of files) form.append("file", file, file.name);
  for (const [index, item] of pasted.entries()) {
    form.append(`pasted_${index}`, item.text);
    form.append(`pasted_${index}_name`, item.filename);
  }
  const response = await fetch(
    `/api/upload?session=${encodeURIComponent(sessionId)}`,
    { method: "POST", body: form, credentials: "same-origin" },
  );
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const body = (payload ?? {}) as { error?: string; message?: string };
    throw new ApiError(
      body.error ?? "upload_failed",
      body.message ?? body.error ?? `Upload failed (${response.status})`,
      response.status,
    );
  }
  const body = payload as UploadResult;
  return body.result;
}

export function fetchHistory(): Promise<{ runs: HistoryEntry[] }> {
  return request<{ runs: HistoryEntry[] }>("/api/history");
}

export function fetchRun(name: string): Promise<RunDetail> {
  return request<RunDetail>(`/api/runs/${encodeURIComponent(name)}`);
}

export function fetchModel(): Promise<ModelStatus> {
  return request<ModelStatus>("/api/model");
}

/** Subscribe to server-sent change ticks. Returns an unsubscribe function. */
export function subscribeChanges(onTick: () => void): () => void {
  const source = new EventSource("/events");
  let handler: ((event: MessageEvent) => void) | null = null;
  handler = (event: MessageEvent) => {
    try {
      const data = JSON.parse(event.data) as { type?: string };
      if (data.type === "tick") onTick();
    } catch {
      /* ignore malformed frames */
    }
  };
  source.addEventListener("message", handler as EventListener);
  source.addEventListener("error", () => {
    /* EventSource reconnects on its own */
  });
  return () => {
    if (handler) source.removeEventListener("message", handler as EventListener);
    source.close();
  };
}
