import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  bootstrap,
  checkModel,
  fetchHistory,
  fetchRun,
  fetchTranscript,
  sendCommand,
  subscribeChanges,
  uploadSources,
  type Bootstrap,
  type HistoryEntry,
  type RunDetail,
  type SessionPayload,
  type UploadedSource,
  type Transcript,
} from "./api";
import { buildRows, severityCounts } from "./transcript";
import {
  AgentList,
  Approvals,
  ChatRowView,
  SeverityStats,
  StatusPill,
  VulnerabilityList,
  VulnerabilityModal,
} from "./components";
import type { Vulnerability } from "./api";

const POLL_MS = 1200;

function emptyTranscript(sessionId: string): Transcript {
  return {
    session_id: sessionId,
    messages: [],
    run: null,
    agents: [],
    events: [],
    vulnerabilities: [],
    approvals: [],
    usage: {},
    report_ready: false,
  };
}

export default function App() {
  const [boot, setBoot] = useState<Bootstrap | null>(null);
  const [session, setSession] = useState<SessionPayload | null>(null);
  const [transcript, setTranscript] = useState<Transcript | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [thinking, setThinking] = useState(false);
  const [connected, setConnected] = useState(false);
  const [text, setText] = useState("");
  const [targets, setTargets] = useState<string[]>([]);
  const [targetDraft, setTargetDraft] = useState("");
  const [scanMode, setScanMode] = useState("deep");
  const [scopeMode, setScopeMode] = useState("auto");
  const [budget, setBudget] = useState<string>("");
  const [maxTurns, setMaxTurns] = useState<string>("500");
  const [modelOpen, setModelOpen] = useState(false);
  const [setupOpen, setSetupOpen] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [historyRun, setHistoryRun] = useState<RunDetail | null>(null);
  const [busy, setBusy] = useState(false);

  const sessionIdRef = useRef<string | null>(null);
  const chatRef = useRef<HTMLDivElement | null>(null);
  const textRef = useRef<HTMLTextAreaElement | null>(null);

  // ---- boot ------------------------------------------------------------

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const payload = await bootstrap();
        if (cancelled) return;
        setBoot(payload);
        setSession(payload.session);
        setScanMode(payload.session.scan_mode);
        setScopeMode(payload.session.scope_mode);
        sessionIdRef.current = payload.session.id;
        // First run with no key: ask before the user types a request that
        // cannot run. The model panel doubles as the setup form.
        if (!payload.model.model) setSetupOpen(true);
        const restored = await fetchTranscript(payload.session.id);
        if (!cancelled) setTranscript(restored);
        void refreshHistory();
      } catch (caught) {
        if (!cancelled) {
          setError(
            caught instanceof ApiError && caught.status === 403
              ? "This console requires an access token. Open the link printed by `strix web`."
              : caught instanceof Error
                ? caught.message
                : "Could not reach the console server.",
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---- live updates ----------------------------------------------------

  const refreshTranscript = useCallback(async () => {
    const id = sessionIdRef.current;
    if (!id) return;
    try {
      const next = await fetchTranscript(id);
      setTranscript(next);
      setConnected(true);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 404) {
        sessionIdRef.current = null;
        setSession(null);
      } else if (caught instanceof ApiError && caught.status === 403) {
        setConnected(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!session) return;
    sessionIdRef.current = session.id;
    void refreshTranscript();
    const poll = window.setInterval(() => void refreshTranscript(), POLL_MS);
    const unsubscribe = subscribeChanges(() => {
      setConnected(true);
      void refreshTranscript();
    });
    return () => {
      window.clearInterval(poll);
      unsubscribe();
    };
  }, [session, refreshTranscript]);

  // ---- history ---------------------------------------------------------

  const refreshHistory = useCallback(async () => {
    try {
      const payload = await fetchHistory();
      setHistory(payload.runs);
    } catch {
      /* history is optional */
    }
  }, []);

  useEffect(() => {
    if (!session) return;
    const interval = window.setInterval(() => void refreshHistory(), 15_000);
    return () => window.clearInterval(interval);
  }, [session, refreshHistory]);

  // ---- derived ---------------------------------------------------------

  const rows = useMemo(
    () => (transcript ? buildRows(transcript.events, transcript.agents) : []),
    [transcript],
  );
  const counts = useMemo(
    () => severityCounts(transcript?.vulnerabilities ?? []),
    [transcript?.vulnerabilities],
  );
  const running = transcript?.run ? !transcript.run.finished : false;
  const hasContent =
    (transcript?.messages.length ?? 0) > 0 || rows.length > 0 || (transcript?.run ?? null) !== null;

  useEffect(() => {
    const node = chatRef.current;
    if (!node) return;
    node.scrollTop = node.scrollHeight;
  }, [transcript?.messages.length, rows.length, thinking]);

  // ---- actions ---------------------------------------------------------

  const send = useCallback(async () => {
    const body = text.trim();
    if (!body || busy) return;
    // A scan cannot run without a model, and failing after the request only
    // hides the reason in the transcript. Ask for the key instead.
    if (!boot?.model.model) {
      setSetupOpen(true);
      return;
    }
    setBusy(true);
    setError(null);
    setThinking(true);
    setText("");
    try {
      await sendCommand("chat.send", {
        session_id: sessionIdRef.current,
        text: body,
        targets: targets.length ? targets : undefined,
      });
      await refreshTranscript();
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not send the message.");
    } finally {
      setBusy(false);
      setThinking(false);
      textRef.current?.focus();
    }
  }, [busy, refreshHistory, refreshTranscript, targets, text]);

  const stopScan = useCallback(async () => {
    setBusy(true);
    try {
      await sendCommand("scan.stop", { session_id: sessionIdRef.current });
      await refreshTranscript();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not stop the scan.");
    } finally {
      setBusy(false);
    }
  }, [refreshTranscript]);

  const decide = useCallback(
    async (approvalId: string, approved: boolean) => {
      setBusy(true);
      try {
        await sendCommand("approval.decide", {
          session_id: sessionIdRef.current,
          approval_id: approvalId,
          approved,
        });
        await refreshTranscript();
      } catch (caught) {
        setError(caught instanceof Error ? caught.message : "Could not record the decision.");
      } finally {
        setBusy(false);
      }
    },
    [refreshTranscript],
  );

  const updateComposer = useCallback(async (patch: Record<string, unknown>) => {
    try {
      const response = await sendCommand("composer.update", {
        session_id: sessionIdRef.current,
        ...patch,
      });
      const result = response.result as SessionPayload | undefined;
      if (result) setSession(result);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not update settings.");
    }
  }, []);

  const newChat = useCallback(async () => {
    try {
      const response = await sendCommand("session.create", {});
      const created = response.result as SessionPayload;
      setSession(created);
      setTranscript(emptyTranscript(created.id));
      sessionIdRef.current = created.id;
      setText("");
      setTargets([]);
      setError(null);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not open a new chat.");
    }
  }, []);

  /**
   * Send source files to the session. Archives are extracted server-side and
   * the result becomes a scan target, so a zip or a single .tsx is enough to
   * start a white-box review.
   */
  const addFiles = useCallback(
    async (files: FileList | null) => {
      if (!files || files.length === 0) return;
      const sessionId = sessionIdRef.current;
      if (!sessionId) {
        setError("The chat session is still loading. Try again in a moment.");
        return;
      }
      setUploading(true);
      setError(null);
      try {
        const updated = await uploadSources(sessionId, Array.from(files));
        setSession(updated);
        setTargets(updated.targets);
      } catch (caught) {
        setError(caught instanceof Error ? caught.message : "Could not upload the file.");
      } finally {
        setUploading(false);
      }
    },
    [],
  );

  const addTarget = useCallback(() => {
    const value = targetDraft.trim();
    if (!value) return;
    const next = Array.from(new Set([...targets, ...value.split(/[\s,]+/).filter(Boolean)])).slice(0, 16);
    setTargets(next);
    setTargetDraft("");
    void updateComposer({ targets: next });
  }, [targetDraft, targets, updateComposer]);

  const removeTarget = useCallback(
    (target: string) => {
      const next = targets.filter((item) => item !== target);
      setTargets(next);
      void updateComposer({ targets: next });
    },
    [targets, updateComposer],
  );

  const openHistoryRun = useCallback(async (name: string) => {
    try {
      setHistoryRun(await fetchRun(name));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not load that run.");
    }
  }, []);

  // ---- render ----------------------------------------------------------

  if (error && !boot) {
    return (
      <div style={{ padding: 40, maxWidth: 640, margin: "0 auto" }}>
        <h2>Strix web console</h2>
        <div className="banner error">{error}</div>
        <p className="muted">
          Start it with <code>strix web</code>. If an access token is required, open the link it
          printed.
        </p>
      </div>
    );
  }

  return (
    <div className="app">
      <aside className="side-left">
        <div className="brand">
          <img src="./logo.png" alt="" />
          <div>
            <div className="brand-title">Strix</div>
            <div className="brand-sub">web console{boot ? ` · v${boot.version}` : ""}</div>
          </div>
        </div>

        <div className="section">
          <div className="section-title">
            <span>Scan target</span>
          </div>
          {targets.length === 0 ? (
            <div className="muted small" style={{ marginBottom: 8 }}>
              None yet. The target in your message is used if it looks like one.
            </div>
          ) : (
            targets.map((target) => (
              <div key={target} className="target-chip">
                <span>{target}</span>
                <button onClick={() => removeTarget(target)} title="Remove">
                  ×
                </button>
              </div>
            ))
          )}
          <div className="row">
            <input
              value={targetDraft}
              placeholder="https://app.example.com"
              onChange={(event) => setTargetDraft(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  addTarget();
                }
              }}
            />
            <button onClick={addTarget} title="Add target">
              Add
            </button>
          </div>

          <label className={`upload-drop${uploading ? " busy" : ""}`} htmlFor="source-upload">
            <input
              id="source-upload"
              type="file"
              multiple
              disabled={uploading || running}
              accept=".zip,.tar,.gz,.tgz,.jar,.whl,.py,.js,.jsx,.ts,.tsx,.vue,.svelte,.go,.rb,.php,.java,.cs,.c,.cpp,.h,.json,.yaml,.yml,.env,.md,.txt,.html,.css,.sql,.sh"
              onChange={(event) => {
                void addFiles(event.target.files);
                event.target.value = "";
              }}
            />
            <span>{uploading ? "Uploading…" : "Upload code"}</span>
            <span className="muted small">zip, tar.gz, or single files</span>
          </label>
          {(session?.uploads ?? []).length > 0 ? (
            <div className="upload-list">
              {(session?.uploads ?? []).map((item: UploadedSource) => (
                <div key={item.path} className="target-chip source-chip">
                  <span title={item.path}>{item.display}</span>
                  <button onClick={() => removeTarget(item.path)} title="Remove source">
                    ×
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <div className="muted small" style={{ marginTop: 6 }}>
              Drop a repository zip or a single file to review it as source.
            </div>
          )}
        </div>

        <div className="section">
          <div className="section-title">Scan settings</div>
          <div className="field">
            <label htmlFor="scan-mode">Depth</label>
            <select
              id="scan-mode"
              value={scanMode}
              disabled={running}
              onChange={(event) => {
                setScanMode(event.target.value);
                void updateComposer({ scan_mode: event.target.value });
              }}
            >
              {["quick", "standard", "deep"].map((mode) => (
                <option key={mode} value={mode}>
                  {mode}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="scope-mode">Scope</label>
            <select
              id="scope-mode"
              value={scopeMode}
              disabled={running}
              onChange={(event) => {
                setScopeMode(event.target.value);
                void updateComposer({ scope_mode: event.target.value });
              }}
            >
              {["auto", "diff", "full"].map((mode) => (
                <option key={mode} value={mode}>
                  {mode}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="budget">Budget (USD, optional)</label>
            <input
              id="budget"
              value={budget}
              inputMode="decimal"
              placeholder="no limit"
              disabled={running}
              onChange={(event) => setBudget(event.target.value)}
              onBlur={() => void updateComposer({ max_budget_usd: budget ? Number(budget) : null })}
            />
          </div>
          <div className="field">
            <label htmlFor="turns">Max turns</label>
            <input
              id="turns"
              value={maxTurns}
              inputMode="numeric"
              disabled={running}
              onChange={(event) => setMaxTurns(event.target.value)}
              onBlur={() => void updateComposer({ max_turns: Number(maxTurns) || 500 })}
            />
          </div>
        </div>

        <div className="section">
          <div className="section-title">Model</div>
          <div className="small mono" style={{ wordBreak: "break-all" }}>
            {transcript?.run ? boot?.model.model ?? "—" : boot?.model.model ?? "—"}
          </div>
          <div className="muted small" style={{ marginTop: 4 }}>
            {boot?.model.key_hint ? `key ${boot.model.key_hint}` : "no key configured"}
          </div>
          {!boot?.model.model ? (
            <button className="primary" style={{ marginTop: 6 }} onClick={() => setSetupOpen(true)}>
              Add API key
            </button>
          ) : (
            <button className="ghost" style={{ paddingLeft: 0 }} onClick={() => setModelOpen(true)}>
              Configure model →
            </button>
          )}
        </div>

        <div className="section">
          <div className="section-title">
            <span>Past runs</span>
            <button className="ghost" onClick={() => void refreshHistory()} title="Refresh">
              ↻
            </button>
          </div>
          {history.length === 0 ? (
            <div className="muted small">No runs yet.</div>
          ) : (
            history.slice(0, 12).map((entry) => (
              <button key={entry.name} className="history-item" onClick={() => void openHistoryRun(entry.name)}>
                <div className="name">{entry.name}</div>
                <div className="row wrap" style={{ marginTop: 4 }}>
                  <span className="pill">{entry.status ?? "?"}</span>
                  {(["critical", "high"] as const).map((severity) =>
                    (entry.severity_counts?.[severity] ?? 0) > 0 ? (
                      <span key={severity} className={`pill ${severity}`}>
                        {entry.severity_counts[severity]} {severity}
                      </span>
                    ) : null,
                  )}
                </div>
              </button>
            ))
          )}
        </div>

        <div className="spacer" />
        <div className="section">
          <button className="ghost" style={{ paddingLeft: 0 }} onClick={() => void newChat()}>
            + New chat
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="topbar">
          <div className="grow">
            <div className="run-title">
              {transcript?.run?.name ?? (hasContent ? "Starting…" : "New chat")}
            </div>
            <div className="run-meta">
              <StatusPill state={transcript?.run?.state ?? "idle"} />
              <span className="phase">{transcript?.run?.phase ?? ""}</span>
              <span className={`conn ${connected ? "" : "off"}`}>
                <span className="dot" />
                {connected ? "live" : "reconnecting"}
              </span>
            </div>
          </div>
          {transcript?.report_ready ? (
            <span className="pill done">report ready</span>
          ) : null}
          {running ? (
            <button className="danger" disabled={busy} onClick={() => void stopScan()}>
              Stop scan
            </button>
          ) : null}
        </div>

        {error ? (
          <div style={{ padding: "10px 18px 0" }}>
            <div className="banner error">
              {error}
              <button className="ghost" style={{ float: "right" }} onClick={() => setError(null)}>
                dismiss
              </button>
            </div>
          </div>
        ) : null}

        <div className="chat" ref={chatRef}>
          {!hasContent ? (
            <div className="empty">
              <h2>What do you want to test?</h2>

              {!boot?.model.model ? (
                <div className="banner warn setup-callout">
                  <div>
                    <strong>A model is required before a scan can run.</strong> Add your API key
                    (OpenAI, Anthropic, Google, OpenRouter, …) or point at a local Ollama model.
                  </div>
                  <button className="primary" onClick={() => setSetupOpen(true)}>
                    Add API key
                  </button>
                </div>
              ) : null}

              <p>Point Strix at any of these — type it, or upload the code:</p>
              <div className="target-grid">
                <div className="target-card">
                  <div className="target-card-title">Your app&apos;s live URL</div>
                  <div className="mono small">https://staging.myapp.com</div>
                  <div className="muted small">
                    Black-box testing of the running app: login, APIs, auth bypass, injection.
                  </div>
                </div>
                <div className="target-card">
                  <div className="target-card-title">Upload your source code</div>
                  <div className="mono small">myapp.zip · App.tsx · .env · schema.sql</div>
                  <div className="muted small">
                    Use <strong>Upload code</strong> in the sidebar. A zip is unpacked and reviewed
                    file by file: hardcoded secrets, SQL injection, missing auth checks, debug mode.
                  </div>
                </div>
                <div className="target-card">
                  <div className="target-card-title">A private repository</div>
                  <div className="mono small">https://github.com/me/myapp.git</div>
                  <div className="muted small">Cloned into the sandbox and reviewed as source.</div>
                </div>
                <div className="target-card">
                  <div className="target-card-title">A local folder or an API spec</div>
                  <div className="mono small">./backend · openapi.yaml · postman://&lt;id&gt;</div>
                  <div className="muted small">
                    Source on this machine, or an OpenAPI/Postman contract.
                  </div>
                </div>
              </div>

              <p className="small">Then say what matters, for example:</p>
              <ul>
                <li>
                  <span className="mono">Find injection and auth bypass in my uploaded code</span>
                </li>
                <li>
                  <span className="mono">Test https://staging.myapp.com, focus on IDOR</span>
                </li>
                <li>
                  <span className="mono">Review ./backend for secrets and unsafe queries</span>
                </li>
              </ul>
              <p className="small">
                Only scan systems you are authorized to test. Findings, agent activity and the
                report appear here as the engine records them.
              </p>
            </div>
          ) : null}

          {(transcript?.messages ?? []).map((message) => (
            <div key={message.id} className={`msg ${message.role === "user" ? "user" : ""}`}>
              <div className="avatar">{message.role === "user" ? "YOU" : "S"}</div>
              <div className={`bubble ${message.role === "system" ? "system" : ""}`}>
                {message.text}
              </div>
            </div>
          ))}

          {rows.map((row) => (
            <ChatRowView key={row.key} row={row} />
          ))}

          {thinking ? (
            <div className="msg">
              <div className="avatar">S</div>
              <div className="bubble system">
                <span className="spin">◌</span> preparing the scan…
              </div>
            </div>
          ) : null}
        </div>

        <div className="composer-wrap">
          <div className="composer">
            <textarea
              ref={textRef}
              value={text}
              placeholder={running ? "Message the lead agent…" : "What should Strix test?"}
              rows={2}
              onChange={(event) => setText(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.shiftKey) {
                  event.preventDefault();
                  void send();
                }
              }}
            />
            <button className="primary" disabled={busy || !text.trim()} onClick={() => void send()}>
              {running ? "Send" : "Start scan"}
            </button>
          </div>
          <div className="composer-hint">
            <span>Enter to send · Shift+Enter for a newline</span>
            <span className="spacer" />
            <span>
              {targets.length > 0 ? `${targets.length} target${targets.length > 1 ? "s" : ""}` : "auto target"}
              {" · "}
              {scanMode} · {transcript?.run?.backend ?? boot?.backend ?? ""}
            </span>
          </div>
        </div>
      </main>

      <aside className="side-right">
        <Approvals approvals={transcript?.approvals ?? []} onDecide={(id, ok) => void decide(id, ok)} busy={busy} />

        <div className="section">
          <div className="section-title">Findings</div>
          <SeverityStats counts={counts} />
          <div style={{ marginTop: 10 }}>
            <VulnerabilityList
              vulnerabilities={transcript?.vulnerabilities ?? []}
              onOpen={setSelectedVuln}
            />
          </div>
        </div>

        <div className="section">
          <div className="section-title">
            <span>Agents</span>
            <span className="muted small">{transcript?.agents.length ?? 0}</span>
          </div>
          <AgentList agents={transcript?.agents ?? []} />
        </div>

        <div className="section">
          <div className="section-title">Usage</div>
          <div className="small mono muted" style={{ whiteSpace: "pre-wrap" }}>
            {Object.keys(transcript?.usage ?? {}).length === 0
              ? "—"
              : Object.entries(transcript?.usage ?? {})
                  .map(([key, value]) => `${key}: ${typeof value === "number" ? Number(value.toFixed(4)) : String(value)}`)
                  .join("\n")}
          </div>
        </div>
      </aside>

      {(modelOpen || setupOpen) && boot ? (
        <ModelModal
          boot={boot}
          firstRun={setupOpen && !modelOpen}
          onClose={() => {
            setModelOpen(false);
            setSetupOpen(false);
          }}
          onSaved={(next) => {
            setBoot((previous) => (previous ? { ...previous, model: next } : previous));
          }}
        />
      ) : null}

      {selectedVuln ? (
        <VulnerabilityModal vulnerability={selectedVuln} onClose={() => setSelectedVuln(null)} />
      ) : null}

      {historyRun ? (
        <div className="modal-backdrop" onClick={() => setHistoryRun(null)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-head">
              <strong style={{ flex: 1 }} className="mono">
                {historyRun.name}
              </strong>
              <button className="ghost" onClick={() => setHistoryRun(null)}>
                Close
              </button>
            </div>
            <div className="modal-body">
              <SeverityStats counts={severityCounts(historyRun.vulnerabilities)} />
              <VulnerabilityList vulnerabilities={historyRun.vulnerabilities} onOpen={setSelectedVuln} />
              {historyRun.report_markdown ? (
                <>
                  <h3>Report</h3>
                  <pre>{historyRun.report_markdown}</pre>
                </>
              ) : (
                <p className="muted">No report was written for this run.</p>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ModelModal({
  boot,
  onClose,
  onSaved,
  firstRun = false,
}: {
  boot: Bootstrap;
  onClose: () => void;
  onSaved: (status: Bootstrap["model"]) => void;
  firstRun?: boolean;
}) {
  const providers = boot.model.providers ?? [];
  const initialProvider =
    providers.find((entry) => boot.model.model?.startsWith(`${entry.model_prefix}/`)) ??
    providers.find((entry) => entry.id === "openai") ??
    providers[0];

  const [providerId, setProviderId] = useState(initialProvider?.id ?? "openai");
  const provider = providers.find((entry) => entry.id === providerId) ?? initialProvider;
  const [model, setModel] = useState(boot.model.model ?? provider?.default_model ?? "");
  const [apiKey, setApiKey] = useState("");
  const [apiBase, setApiBase] = useState(boot.model.api_base ?? provider?.api_base ?? "");
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const chooseProvider = (id: string) => {
    const next = providers.find((entry) => entry.id === id);
    setProviderId(id);
    setResult(null);
    if (!next) return;
    // Keep a model the operator typed for this provider; otherwise start from
    // the provider's default so the field is never empty.
    setModel((current) =>
      current.startsWith(`${next.model_prefix}/`) ? current : next.default_model,
    );
    setApiBase(next.api_base ?? "");
  };

  const check = async () => {
    setBusy(true);
    setResult(null);
    try {
      const response = await checkModel({
        model: model.trim() || undefined,
        api_key: apiKey.trim() || undefined,
        api_base: apiBase.trim() || undefined,
      });
      setResult({
        ok: response.ok,
        message: response.ok
          ? `Connected to ${response.model}.`
          : response.error ?? "The provider did not accept the connection.",
      });
      if (response.ok) {
        onSaved({ ...boot.model, model: response.model, key_hint: apiKey ? "updated" : boot.model.key_hint });
      }
    } catch (caught) {
      setResult({ ok: false, message: caught instanceof Error ? caught.message : "Check failed." });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(event) => event.stopPropagation()}>
        <div className="modal-head">
          <strong style={{ flex: 1 }}>
            {firstRun ? "Add an API key to start" : "Model configuration"}
          </strong>
          <button className="ghost" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="modal-body">
          <p>
            {firstRun
              ? "Strix needs a model to think with. Pick a provider and paste its key — or choose Ollama to run a local model with no key at all."
              : "Scans run on this machine with the provider you configure here."}{" "}
            The key is used for requests in this process only — it is never written to disk.
            Choosing a model sends one real request to verify it.
          </p>

          <div className="field">
            <label htmlFor="provider">Provider</label>
            <select
              id="provider"
              value={providerId}
              onChange={(event) => chooseProvider(event.target.value)}
            >
              {providers.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {entry.label}
                </option>
              ))}
            </select>
            {provider ? <div className="muted small">{provider.note}</div> : null}
          </div>

          <div className="field">
            <label htmlFor="model-id">Model</label>
            <input
              id="model-id"
              value={model}
              placeholder={provider?.default_model ?? "openai/gpt-5.1"}
              onChange={(event) => setModel(event.target.value)}
              list="model-catalog"
            />
            <datalist id="model-catalog">
              {(provider?.models.length ? provider.models : boot.model.catalog.map((entry) => entry.id)).map(
                (id) => (
                  <option key={id} value={id} />
                ),
              )}
            </datalist>
          </div>

          <div className="field">
            <label htmlFor="api-key">{provider?.key_label ?? "API key"}</label>
            <input
              id="api-key"
              type="password"
              value={apiKey}
              placeholder={
                provider?.key_env === null
                  ? "not required"
                  : boot.model.key_hint
                    ? `configured (${boot.model.key_hint})`
                    : (provider?.key_hint ?? "paste a key")
              }
              disabled={provider?.key_env === null}
              onChange={(event) => setApiKey(event.target.value)}
              autoComplete="off"
            />
            {provider?.key_url ? (
              <div className="muted small">
                Get a key at{" "}
                <a href={provider.key_url} target="_blank" rel="noreferrer">
                  {provider.key_url.replace("https://", "")}
                </a>
              </div>
            ) : null}
          </div>

          <div className="field">
            <label htmlFor="api-base">API base (optional)</label>
            <input
              id="api-base"
              value={apiBase}
              placeholder="https://api.openai.com/v1"
              onChange={(event) => setApiBase(event.target.value)}
            />
          </div>

          {result ? (
            <div className={`banner ${result.ok ? "ok" : "error"}`}>{result.message}</div>
          ) : null}
          <div className="row">
            <button className="primary" disabled={busy} onClick={() => void check()}>
              {busy ? "Checking…" : "Save and verify"}
            </button>
            <span className="muted small">
              You can also set <code>STRIX_LLM</code> and <code>LLM_API_KEY</code> before starting
              the server.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
