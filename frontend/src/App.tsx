import { useEffect, useRef, useState } from "react";
import { api, type Ecosystem, type Finding, type PackageRef, type Scan, type ScanSummary, type Severity, type Verdict } from "./api";

const VERDICT_LABEL: Record<Verdict, string> = {
  clean: "Looks clean",
  review: "Worth a look",
  suspicious: "Suspicious",
  dangerous: "Dangerous",
};
const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

interface BatchRow {
  pkg: PackageRef;
  state: "waiting" | "scanning" | "done" | "failed";
  scan?: Scan;
  error?: string;
}

function formatDate(value: string | null): string {
  if (!value) return "unknown";
  const date = new Date(value.includes("T") ? value : value.replace(" ", "T") + "Z");
  return date.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

export default function App() {
  const [ecosystem, setEcosystem] = useState<Ecosystem>("pypi");
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [useAi, setUseAi] = useState(false);
  const [aiAvailable, setAiAvailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [current, setCurrent] = useState<Scan | null>(null);
  const [batch, setBatch] = useState<BatchRow[]>([]);
  const fileInput = useRef<HTMLInputElement>(null);

  const refreshHistory = () => api.scans().then(setHistory).catch(() => undefined);

  useEffect(() => {
    api.health().then((h) => setAiAvailable(h.ai_available)).catch(() => setError("The PackSentry server is not running."));
    refreshHistory();
  }, []);

  async function scanOne(event: React.FormEvent) {
    event.preventDefault();
    if (!name.trim() || busy) return;
    setBusy(true);
    setError("");
    setBatch([]);
    try {
      const scan = await api.create({ ecosystem, name: name.trim(), version: version.trim() || null }, useAi);
      setCurrent(scan);
      refreshHistory();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function scanFile(file: File) {
    setBusy(true);
    setError("");
    setCurrent(null);
    try {
      const packages = await api.manifest(file.name, await file.text());
      const rows: BatchRow[] = packages.map((pkg) => ({ pkg, state: "waiting" }));
      setBatch(rows);
      for (let i = 0; i < rows.length; i++) {
        rows[i] = { ...rows[i], state: "scanning" };
        setBatch([...rows]);
        try {
          rows[i] = { ...rows[i], state: "done", scan: await api.create(rows[i].pkg, useAi) };
        } catch (err) {
          rows[i] = { ...rows[i], state: "failed", error: (err as Error).message };
        }
        setBatch([...rows]);
      }
      refreshHistory();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  async function open(id: number) {
    setError("");
    try {
      setCurrent(await api.scan(id));
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function remove(id: number) {
    await api.remove(id);
    if (current?.id === id) setCurrent(null);
    refreshHistory();
  }

  return (
    <div className="page">
      <header className="top">
        <h1>PackSentry</h1>
        <p>Check a package before you install it. Nothing is installed or run.</p>
      </header>

      <form className="card scan-form" onSubmit={scanOne}>
        <div className="row">
          <div className="toggle" role="group" aria-label="Package registry">
            {(["pypi", "npm"] as Ecosystem[]).map((eco) => (
              <button key={eco} type="button" className={ecosystem === eco ? "on" : ""} aria-pressed={ecosystem === eco} onClick={() => setEcosystem(eco)}>
                {eco === "pypi" ? "PyPI" : "npm"}
              </button>
            ))}
          </div>
          <input className="grow" aria-label="Package name" placeholder={ecosystem === "pypi" ? "Package name, e.g. requests" : "Package name, e.g. express"} value={name} onChange={(e) => setName(e.target.value)} autoFocus />
          <input className="version" aria-label="Version" placeholder="Version (latest)" value={version} onChange={(e) => setVersion(e.target.value)} />
          <button className="primary" type="submit" disabled={busy || !name.trim()}>
            {busy ? "Scanning..." : "Scan"}
          </button>
        </div>
        <div className="row options">
          <label className={aiAvailable ? "" : "muted"} title={aiAvailable ? "" : "Install claude-agent-sdk on the server to enable this"}>
            <input type="checkbox" checked={useAi} disabled={!aiAvailable} onChange={(e) => setUseAi(e.target.checked)} />
            AI review of flagged files (slower)
          </label>
          <label className="file">
            <input ref={fileInput} type="file" accept=".txt,.json" disabled={busy} onChange={(e) => e.target.files?.[0] && scanFile(e.target.files[0])} />
            <span>Or check a whole requirements.txt or package.json</span>
          </label>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </form>

      {batch.length > 0 && <BatchTable rows={batch} onOpen={(scan) => setCurrent(scan)} />}
      {current && <Report scan={current} />}

      <section className="card">
        <h2>History</h2>
        {history.length === 0 ? (
          <p className="muted">No scans yet. Scan a package above to start.</p>
        ) : (
          <ul className="history">
            {history.map((item) => (
              <li key={item.id} className={current?.id === item.id ? "active" : ""}>
                <button className="link" onClick={() => open(item.id)}>
                  <ScorePill score={item.score} verdict={item.verdict} />
                  <span className="pkg">{item.name}</span>
                  <span className="muted">{item.version} · {item.ecosystem === "pypi" ? "PyPI" : "npm"} · {formatDate(item.created_at)}</span>
                </button>
                <button className="ghost" aria-label={`Remove scan of ${item.name}`} onClick={() => remove(item.id)}>Remove</button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function ScorePill({ score, verdict }: { score: number; verdict: Verdict }) {
  return <span className={`pill v-${verdict}`}>{score}</span>;
}

function BatchTable({ rows, onOpen }: { rows: BatchRow[]; onOpen: (scan: Scan) => void }) {
  const done = rows.filter((r) => r.state === "done" || r.state === "failed").length;
  const sorted = [...rows].sort((a, b) => (b.scan?.score ?? -1) - (a.scan?.score ?? -1));
  return (
    <section className="card">
      <h2>Dependency file: {done} of {rows.length} checked</h2>
      <ul className="history">
        {sorted.map((row) => (
          <li key={`${row.pkg.ecosystem}:${row.pkg.name}`}>
            {row.scan ? (
              <button className="link" onClick={() => onOpen(row.scan!)}>
                <ScorePill score={row.scan.score} verdict={row.scan.verdict} />
                <span className="pkg">{row.scan.name}</span>
                <span className="muted">{row.scan.version} · {VERDICT_LABEL[row.scan.verdict]}</span>
              </button>
            ) : (
              <div className="link static">
                <span className="pill v-none">{row.state === "failed" ? "!" : "…"}</span>
                <span className="pkg">{row.pkg.name}</span>
                <span className="muted">{row.state === "failed" ? row.error : row.state === "scanning" ? "Scanning..." : "Waiting"}</span>
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Report({ scan }: { scan: Scan }) {
  const scored = scan.findings.filter((f) => f.severity !== "info");
  const notes = scan.findings.filter((f) => f.severity === "info");
  const groups = groupByRule(scored);
  const registryUrl = scan.ecosystem === "pypi" ? `https://pypi.org/project/${scan.name}/${scan.version}/` : `https://www.npmjs.com/package/${scan.name}/v/${scan.version}`;

  return (
    <section className="card report">
      <div className="report-head">
        <div className={`score v-${scan.verdict}`}>
          <strong>{scan.score}</strong>
          <span>risk / 100</span>
        </div>
        <div>
          <h2>
            {scan.name} <span className="muted">{scan.version}</span>
          </h2>
          <p className={`verdict v-${scan.verdict}`}>{VERDICT_LABEL[scan.verdict]}</p>
          {scan.summary && <p className="muted">{scan.summary}</p>}
        </div>
      </div>

      <dl className="facts">
        <div><dt>Registry</dt><dd><a href={registryUrl} target="_blank" rel="noreferrer">{scan.ecosystem === "pypi" ? "PyPI" : "npm"}</a></dd></div>
        <div><dt>Source</dt><dd>{scan.repo_url ? <a href={scan.repo_url} target="_blank" rel="noreferrer">{scan.repo_url.replace("https://github.com/", "")}</a> : "Not linked"}</dd></div>
        <div><dt>Releases</dt><dd>{scan.release_count}</dd></div>
        <div><dt>First published</dt><dd>{formatDate(scan.first_published)}</dd></div>
        <div><dt>Latest release</dt><dd>{formatDate(scan.last_published)}</dd></div>
        <div><dt>Files read</dt><dd>{scan.stats.python + scan.stats.javascript} code files of {scan.stats.files}</dd></div>
      </dl>

      {scan.ai_review && <AiBlock scan={scan} />}

      <h3>{groups.length === 0 ? "No risky behaviour found" : `Findings (${scored.length})`}</h3>
      {groups.length === 0 && <p className="muted">None of the checks raised a concern for this version.</p>}
      {groups.map((group) => <FindingGroup key={group[0].rule + group[0].severity} findings={group} />)}

      {notes.length > 0 && (
        <details className="notes">
          <summary>{notes.length} note{notes.length === 1 ? "" : "s"} that did not affect the score</summary>
          <ul>
            {groupByRule(notes).map((group) => (
              <li key={group[0].rule}>
                <strong>{group[0].title}</strong>{group.length > 1 ? ` (${group.length} files)` : group[0].file ? ` in ${group[0].file}` : ""}. {group[0].detail}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function AiBlock({ scan }: { scan: Scan }) {
  const review = scan.ai_review!;
  if (review.status !== "done") {
    return <p className="ai-note muted">AI review: {review.detail || review.status}</p>;
  }
  return (
    <div className="ai">
      <h3>AI review {scan.rule_score !== scan.score && <span className="muted">(score {scan.rule_score} before review)</span>}</h3>
      {review.files.map((file) => (
        <div key={file.file} className="ai-file">
          <span className={`badge ai-${file.verdict}`}>{file.verdict}</span> <code>{file.file}</code>
          <p>{file.explanation}</p>
        </div>
      ))}
    </div>
  );
}

function groupByRule(findings: Finding[]): Finding[][] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const key = `${finding.rule}:${finding.severity}`;
    groups.set(key, [...(groups.get(key) ?? []), finding]);
  }
  return [...groups.values()].sort((a, b) => SEVERITY_ORDER.indexOf(a[0].severity) - SEVERITY_ORDER.indexOf(b[0].severity));
}

function FindingGroup({ findings }: { findings: Finding[] }) {
  const [expanded, setExpanded] = useState(false);
  const first = findings[0];
  const located = findings.filter((f) => f.file);
  const shown = expanded ? located : located.slice(0, 3);
  return (
    <article className="finding">
      <header>
        <span className={`badge s-${first.severity}`}>{first.severity}</span>
        <h4>{first.title}</h4>
        {findings.length > 1 && <span className="muted">{findings.length} places</span>}
      </header>
      <p>{first.detail.replace(/ First use: .*$/, "")}</p>
      {shown.map((finding, index) => (
        <div className="location" key={index}>
          <code className="path">{finding.file}{finding.line ? `:${finding.line}` : ""}</code>
          {finding.snippet && <pre>{finding.snippet}</pre>}
        </div>
      ))}
      {located.length > 3 && (
        <button className="ghost" onClick={() => setExpanded(!expanded)}>
          {expanded ? "Show fewer" : `Show all ${located.length}`}
        </button>
      )}
    </article>
  );
}
