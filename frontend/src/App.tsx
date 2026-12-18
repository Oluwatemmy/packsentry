import { useEffect, useRef, useState } from "react";
import { api, type Ecosystem, type Finding, type PackageRef, type Scan, type ScanSummary, type Severity, type Verdict } from "./api";

const VERDICT_LABEL: Record<Verdict, string> = {
  clean: "Looks clean",
  review: "Worth a look",
  suspicious: "Suspicious",
  dangerous: "Dangerous",
};
const VERDICT_TONE: Record<Verdict, string> = { clean: "t-pos", review: "t-warn", suspicious: "t-neg", dangerous: "t-solid" };
const SEVERITY_TONE: Record<Severity, string> = { critical: "t-solid", high: "t-neg", medium: "t-warn", low: "t-neutral", info: "t-neutral" };
const AI_TONE = { benign: "t-pos", suspicious: "t-warn", malicious: "t-solid" } as const;
const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
// Where each verdict starts on the 0-100 scale. The server applies the same limits.
const BANDS: { from: number; to: number; verdict: Verdict; means: string }[] = [
  { from: 0, to: 14, verdict: "clean", means: "Nothing matched, or only weak signals that honest packages also show." },
  { from: 15, to: 39, verdict: "review", means: "Something unusual. Read the findings before you install." },
  { from: 40, to: 69, verdict: "suspicious", means: "Several signals, or one strong one. Check the flagged files by hand." },
  { from: 70, to: 100, verdict: "dangerous", means: "Behaves the way malware does. Do not install it without a review." },
];
const REGISTRY: Record<Ecosystem, string> = { pypi: "PyPI", npm: "npm" };
const BATCH_AT_ONCE = 4;

const CHECKS: [string, string][] = [
  ["Install-time code", "setup.py or npm install scripts that run commands, use the network or run decoded code."],
  ["Behaviour in the code", "Decoded or downloaded code being run, environment variables or key files being sent somewhere, obfuscation."],
  ["Name tricks", "A name one typo away from a popular package."],
  ["Publishing history", "Very new packages, a release after years of silence, a new publishing account, a sudden size jump."],
  ["Source match", "Code in the package that is missing from the linked GitHub repository, or differs from the tagged release."],
  ["Known vulnerabilities", "The public OSV database, including packages already reported as malware."],
];

interface BatchRow {
  pkg: PackageRef;
  state: "waiting" | "scanning" | "done" | "failed";
  scan?: Scan;
  error?: string;
}

function formatDate(value: string | null): string {
  if (!value) return "Unknown";
  const date = new Date(value.includes("T") ? value : value.replace(" ", "T") + "Z");
  return date.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function routeFromHash(): number | null {
  const match = window.location.hash.match(/^#\/scan\/(\d+)$/);
  return match ? Number(match[1]) : null;
}

export default function App() {
  const [ecosystem, setEcosystem] = useState<Ecosystem>("pypi");
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [useAi, setUseAi] = useState(false);
  const [aiAvailable, setAiAvailable] = useState<boolean | null>(null);
  const [scanning, setScanning] = useState<PackageRef | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);
  const [error, setError] = useState("");
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [route, setRoute] = useState<number | null>(routeFromHash);
  const [current, setCurrent] = useState<Scan | null>(null);
  const [batch, setBatch] = useState<{ rows: BatchRow[]; total: number } | null>(null);
  const loaded = useRef(new Map<number, Scan>()); // full reports already in hand, by id
  const fileInput = useRef<HTMLInputElement>(null);
  const sheet = useRef<HTMLDialogElement>(null);
  const busy = scanning !== null || batchBusy;

  const refreshHistory = () => api.scans().then(setHistory).catch(() => undefined);

  useEffect(() => {
    api.health().then((h) => setAiAvailable(h.ai_available)).catch((err: Error) => setError(err.message));
    refreshHistory();
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // The address decides which report is open, so Back, reload and shared links all work.
  useEffect(() => {
    sheet.current?.close();
    window.scrollTo({ top: 0 });
    if (route === null) return setCurrent(null);
    const known = loaded.current.get(route);
    if (known) return setCurrent(known);
    let stale = false;
    setCurrent(null);
    api.scan(route).then(
      (scan) => {
        loaded.current.set(scan.id, scan);
        if (!stale) setCurrent(scan);
      },
      (err: Error) => {
        if (stale) return;
        setError(err.message);
        window.location.hash = "#/";
      },
    );
    return () => {
      stale = true;
    };
  }, [route]);

  function show(scan: Scan) {
    loaded.current.set(scan.id, scan);
    window.location.hash = `#/scan/${scan.id}`;
  }

  async function scan(pkg: PackageRef) {
    if (busy) return;
    setScanning(pkg);
    setError("");
    try {
      show(await api.create(pkg, useAi));
      refreshHistory();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setScanning(null);
    }
  }

  function submit(event: React.FormEvent) {
    event.preventDefault();
    if (name.trim()) scan({ ecosystem, name: name.trim(), version: version.trim() || null });
  }

  async function scanFile(file: File) {
    setBatchBusy(true);
    setError("");
    try {
      const { packages, total } = await api.manifest(file.name, await file.text());
      const rows: BatchRow[] = packages.map((pkg) => ({ pkg, state: "waiting" }));
      const publish = () => setBatch({ rows: [...rows], total });
      publish();
      window.location.hash = "#/";
      let next = 0;
      const worker = async () => {
        while (next < rows.length) {
          const i = next++;
          rows[i] = { ...rows[i], state: "scanning" };
          publish();
          try {
            const result = await api.create(rows[i].pkg, useAi, true);
            loaded.current.set(result.id, result);
            rows[i] = { ...rows[i], state: "done", scan: result };
          } catch (err) {
            rows[i] = { ...rows[i], state: "failed", error: (err as Error).message };
          }
          publish();
        }
      };
      await Promise.all(Array.from({ length: BATCH_AT_ONCE }, worker));
      refreshHistory();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBatchBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  async function remove(id: number) {
    try {
      await api.remove(id);
      loaded.current.delete(id);
      if (route === id) window.location.hash = "#/";
      refreshHistory();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const historyList = <History items={history} currentId={route} onRemove={remove} />;
  const form = (
    <form className="panel scan-form" onSubmit={submit}>
      <div className="scan-row">
        <div className="segmented" role="group" aria-label="Package registry">
          {(["pypi", "npm"] as Ecosystem[]).map((eco) => (
            <button key={eco} type="button" aria-pressed={ecosystem === eco} onClick={() => setEcosystem(eco)}>
              {REGISTRY[eco]}
            </button>
          ))}
        </div>
        <input type="text" className="name" aria-label="Package name" placeholder={ecosystem === "pypi" ? "Package name, such as requests" : "Package name, such as express"} value={name} onChange={(e) => setName(e.target.value)} autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        <input type="text" className="version mono" aria-label="Version" placeholder="latest" value={version} onChange={(e) => setVersion(e.target.value)} autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        <button className="btn primary" type="submit" disabled={busy || !name.trim()}>
          {scanning ? "Scanning" : "Scan"}
        </button>
      </div>
      <div className="scan-options">
        <label className={aiAvailable ? "check" : "check off"}>
          <input type="checkbox" checked={useAi} disabled={!aiAvailable} onChange={(e) => setUseAi(e.target.checked)} />
          {aiAvailable === false ? "Claude review is off: claude-agent-sdk is not installed on the server" : "Have Claude review the flagged files (slower)"}
        </label>
        <span>
          <label className="file">
          <input ref={fileInput} className="sr-only" type="file" accept=".txt,.json" disabled={busy} onChange={(e) => e.target.files?.[0] && scanFile(e.target.files[0])} />
            Check a dependency file
          </label>{" "}
          <span className="hint">requirements.txt, package.json or package-lock.json</span>
        </span>
      </div>
    </form>
  );

  let view;
  if (scanning) {
    view = <Loading pkg={scanning} />;
  } else if (route !== null) {
    view = current ? (
      <Report key={current.id} scan={current} busy={busy} backToBatch={batch !== null} onRescan={() => scan({ ecosystem: current.ecosystem, name: current.name, version: current.version })} />
    ) : (
      <Loading />
    );
  } else {
    view = (
      <>
        {batch ? (
          <div className="report-grid">
            <BatchPanel rows={batch.rows} total={batch.total} />
            <ScoreLegend />
          </div>
        ) : (
          <div className="report-grid">
            <section className="panel">
              <div className="panel-head">
                <h2>What gets checked</h2>
              </div>
              <dl className="checks">
                {CHECKS.map(([title, text]) => (
                  <div key={title}>
                    <dt>{title}</dt>
                    <dd>{text}</dd>
                  </div>
                ))}
              </dl>
            </section>
            <ScoreLegend />
          </div>
        )}
      </>
    );
  }

  return (
    <div className="app">
      <aside className="side">
        <a className="brand" href="#/">
          <Mark /> PackSentry
        </a>
        <a className="nav-new" href="#/" aria-current={route === null ? "page" : undefined}>
          <PlusIcon /> New scan
        </a>
        <p className="side-label">
          <span>History</span>
          {history.length > 0 && <span className="num">{history.length}</span>}
        </p>
        {historyList}
        <p className="side-foot">Packages are downloaded and read. Nothing is installed or run.</p>
      </aside>

      <header className="topbar">
        <a className="brand" href="#/">
          <Mark /> PackSentry
        </a>
        <button className="btn" type="button" onClick={() => sheet.current?.showModal()}>
          History <span className="num muted">{history.length}</span>
        </button>
      </header>

      <dialog className="sheet" ref={sheet} aria-label="Scan history">
        <div className="sheet-head">
          <h2>History</h2>
          <button className="icon-btn" type="button" aria-label="Close history" onClick={() => sheet.current?.close()}>
            <CloseIcon />
          </button>
        </div>
        {historyList}
      </dialog>

      <main className={route === null && !scanning ? "main" : "main report-open"}>
        {route === null && !scanning && (
          <div className="title-row">
            <div>
              <h1>Scan a package</h1>
              <p className="lede">Check a PyPI or npm package before you install it. It is downloaded and its files are read; nothing is installed or run.</p>
            </div>
          </div>
        )}
        {form}
        {error && <p className="notice t-neg" role="alert">{error}</p>}
        {view}
      </main>
    </div>
  );
}

function ScoreLegend() {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Reading the score</h2>
      </div>
      <dl className="legend">
        {BANDS.map((band) => (
          <div key={band.verdict} className={VERDICT_TONE[band.verdict]}>
            <dt>
              <span className="dot" />
              <span className="num">
                {band.from} to {band.to}
              </span>
              {VERDICT_LABEL[band.verdict]}
            </dt>
            <dd>{band.means}</dd>
          </div>
        ))}
      </dl>
      <p className="panel-note">A score is a prompt to look, not proof either way.</p>
    </section>
  );
}

function History({ items, currentId, onRemove }: { items: ScanSummary[]; currentId: number | null; onRemove: (id: number) => void }) {
  if (items.length === 0) return <p className="side-empty history">No scans yet.</p>;
  return (
    <ul className="history">
      {items.map((item) => (
        <li key={item.id} className={currentId === item.id ? "current" : ""}>
          <a href={`#/scan/${item.id}`} aria-current={currentId === item.id ? "page" : undefined} title={`${VERDICT_LABEL[item.verdict]}, scanned ${formatDate(item.created_at)}`}>
            <span className={`dot ${VERDICT_TONE[item.verdict]}`} />
            <span className="score num">{item.score}</span>
            <span>
              <span className="name">{item.name}</span>
              <span className="sub">
                {item.version} · {REGISTRY[item.ecosystem]}
              </span>
            </span>
          </a>
          <button className="icon-btn" type="button" aria-label={`Remove the scan of ${item.name} ${item.version}`} onClick={() => onRemove(item.id)}>
            <CloseIcon />
          </button>
        </li>
      ))}
    </ul>
  );
}

function RiskScale({ scan }: { scan: Scan }) {
  return (
    <section className={`panel risk ${VERDICT_TONE[scan.verdict]}`} aria-label="Risk score">
      <div className="risk-top">
        <p className="risk-figure">
          <span className="value num">
            {scan.score}
            <span className="unit">/ 100</span>
          </span>
          <span className="word">{VERDICT_LABEL[scan.verdict]}</span>
        </p>
        {scan.rule_score !== scan.score && <p className="muted num">{scan.rule_score} before the Claude review</p>}
      </div>
      <div className="track" role="img" aria-label={`${scan.score} out of 100`}>
        <div className="fill" style={{ width: `${scan.score}%` }} />
        {BANDS.slice(1).map((band) => (
          <span key={band.from} className="seam" style={{ left: `${band.from}%` }} />
        ))}
      </div>
      <ol className="bands">
        {BANDS.map((band) => (
          <li key={band.verdict} className={band.verdict === scan.verdict ? "here" : ""}>
            <span className="num">{band.from}</span> <span className="word">{VERDICT_LABEL[band.verdict]}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Report({ scan, busy, backToBatch, onRescan }: { scan: Scan; busy: boolean; backToBatch: boolean; onRescan: () => void }) {
  const scored = scan.findings.filter((f) => f.severity !== "info");
  const notes = scan.findings.filter((f) => f.severity === "info");
  const groups = groupByRule(scored);
  const top = scored[0];
  const registryUrl = scan.ecosystem === "pypi" ? `https://pypi.org/project/${scan.name}/${scan.version}/` : `https://www.npmjs.com/package/${scan.name}/v/${scan.version}`;
  const repo = scan.repo_url?.replace("https://github.com/", "");
  const codeFiles = scan.stats.python + scan.stats.javascript;

  return (
    <>
      <div className="title-row">
        <div>
          <div className="h1-row">
            <h1>{scan.name}</h1>
            <span className="mono">{scan.version}</span>
          </div>
          <p className="lede">
            {top ? (
              <>
                <strong>{top.title}</strong>
                {top.file ? ` in ${top.file}` : ""}
                {scored.length > 1 ? `, and ${scored.length - 1} more finding${scored.length === 2 ? "" : "s"}.` : "."}
              </>
            ) : (
              "None of the checks raised a concern for this version."
            )}
          </p>
        </div>
        <div className="actions">
          <a className="btn phone-only" href="#/">
            New scan
          </a>
          {backToBatch && (
            <a className="btn" href="#/">
              Back to the file
            </a>
          )}
          <button className="btn" type="button" disabled={busy} onClick={onRescan}>
            Scan again
          </button>
        </div>
      </div>

      <RiskScale scan={scan} />

      <div className="report-grid">
        <section className="panel">
          <div className="panel-head">
            <h2>Findings</h2>
            <span className="muted num">{scored.length === 0 ? "None" : `${scored.length} in ${groups.length} ${groups.length === 1 ? "rule" : "rules"}`}</span>
          </div>
          {groups.length === 0 && <p className="empty">Nothing in this version matched a rule that affects the score.</p>}
          {groups.map((group) => (
            <FindingGroup key={group[0].rule + group[0].severity} findings={group} />
          ))}
          {notes.length > 0 && (
            <details className="notes">
              <summary>
                {notes.length} note{notes.length === 1 ? "" : "s"} that did not affect the score
              </summary>
              <ul>
                {groupByRule(notes).map((group) => (
                  <li key={group[0].rule}>
                    <strong>{group[0].title}</strong>
                    {group.length > 1 ? ` (${group.length} files)` : group[0].file ? ` in ${group[0].file}` : ""}. {group[0].detail}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>

        <div className="rail">
          {scan.ai_review && <AiPanel scan={scan} />}
          <section className="panel">
            <div className="panel-head">
              <h2>Package</h2>
            </div>
            {scan.summary && <p className="panel-note">{scan.summary}</p>}
            <dl className="kv">
              <div>
                <dt>Registry</dt>
                <dd>
                  <a href={registryUrl} target="_blank" rel="noreferrer">
                    {REGISTRY[scan.ecosystem]}
                  </a>
                </dd>
              </div>
              <div>
                <dt>Source</dt>
                <dd>
                  {scan.repo_url ? (
                    <a href={scan.repo_url} target="_blank" rel="noreferrer">
                      {repo}
                    </a>
                  ) : (
                    "Not linked"
                  )}
                </dd>
              </div>
              {scan.repo_url && scan.source_ref !== undefined && (
                <div>
                  <dt>Compared at</dt>
                  <dd>{scan.source_ref ? <span className="mono">{scan.source_ref}</span> : "Default branch, names only"}</dd>
                </div>
              )}
              <div>
                <dt>Releases</dt>
                <dd className="num">{scan.release_count.toLocaleString()}</dd>
              </div>
              <div>
                <dt>First published</dt>
                <dd>{formatDate(scan.first_published)}</dd>
              </div>
              <div>
                <dt>Latest release</dt>
                <dd>{formatDate(scan.last_published)}</dd>
              </div>
              <div>
                <dt>Code files read</dt>
                <dd className="num">
                  {codeFiles.toLocaleString()} <span className="muted">of {scan.stats.files.toLocaleString()} files</span>
                </dd>
              </div>
              {scan.stats.skipped_large > 0 && (
                <div>
                  <dt>Too large to read</dt>
                  <dd className="num">{scan.stats.skipped_large}</dd>
                </div>
              )}
              {scan.maintainers.length > 0 && (
                <div>
                  <dt>Maintainers</dt>
                  <dd>
                    {scan.maintainers.slice(0, 3).join(", ")}
                    {scan.maintainers.length > 3 ? ` and ${scan.maintainers.length - 3} more` : ""}
                  </dd>
                </div>
              )}
              <div>
                <dt>Scanned</dt>
                <dd>{formatDate(scan.created_at)}</dd>
              </div>
            </dl>
          </section>
        </div>
      </div>
    </>
  );
}

function AiPanel({ scan }: { scan: Scan }) {
  const review = scan.ai_review!;
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Claude review</h2>
        {review.status === "done" && <span className="muted num">{review.files.length} file{review.files.length === 1 ? "" : "s"}</span>}
      </div>
      {review.status !== "done" && <p className="panel-note">{review.detail || `The review was ${review.status}.`}</p>}
      {review.status === "done" && review.files.length === 0 && <p className="panel-note">The review returned no verdicts.</p>}
      {review.files.map((file) => (
        <div key={file.file} className="ai-file">
          <span className={`pill ${AI_TONE[file.verdict]}`}>{file.verdict}</span>
          <span className="path mono">{file.file}</span>
          <p>{file.explanation}</p>
        </div>
      ))}
    </section>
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
      <header className="finding-head">
        <span className={`pill ${SEVERITY_TONE[first.severity]}`}>{first.severity}</span>
        <h3>{first.title}</h3>
        {findings.length > 1 && <span className="count num">{findings.length} places</span>}
      </header>
      <p>{first.detail.replace(/ First use: .*$/, "")}</p>
      {shown.map((finding, index) => (
        <div className="where" key={index}>
          <span className="path mono">{finding.file}</span>
          {finding.snippet && (
            <div className="excerpt">
              {finding.line && <span className="ln num">{finding.line}</span>}
              <pre>{finding.snippet}</pre>
            </div>
          )}
        </div>
      ))}
      {located.length > 3 && (
        <button className="text-btn more" type="button" onClick={() => setExpanded(!expanded)}>
          {expanded ? "Show the first 3" : `Show all ${located.length} places`}
        </button>
      )}
    </article>
  );
}

function BatchPanel({ rows, total }: { rows: BatchRow[]; total: number }) {
  const finished = rows.filter((r) => r.state === "done" || r.state === "failed").length;
  const flagged = rows.filter((r) => r.scan && r.scan.verdict !== "clean").length;
  const sorted = [...rows].sort((a, b) => (b.scan?.score ?? -1) - (a.scan?.score ?? -1));
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Dependency file</h2>
        <span className="muted num">
          {finished} of {rows.length} checked{finished > 0 ? ` · ${flagged} above "looks clean"` : ""}
        </span>
      </div>
      {finished < rows.length && (
        <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={rows.length} aria-valuenow={finished}>
          <div style={{ width: `${(finished / rows.length) * 100}%` }} />
        </div>
      )}
      {total > rows.length && (
        <p className="panel-note">
          The file lists {total.toLocaleString()} packages. The first {rows.length} are checked here.
        </p>
      )}
      <ul className="rows">
        {sorted.map((row) => {
          const key = `${row.pkg.ecosystem}:${row.pkg.name}:${row.pkg.version}`;
          if (row.scan) {
            return (
              <li key={key}>
                <a className="row" href={`#/scan/${row.scan.id}`}>
                  <span className="score num">{row.scan.score}</span>
                  <span>
                    <span className="name">{row.scan.name}</span>
                    <span className="sub">
                      {row.scan.version} · {REGISTRY[row.scan.ecosystem]}
                    </span>
                  </span>
                  <span className={`pill ${VERDICT_TONE[row.scan.verdict]}`}>{VERDICT_LABEL[row.scan.verdict]}</span>
                </a>
              </li>
            );
          }
          return (
            <li key={key}>
              <div className="row">
                <span className="score muted">–</span>
                <span>
                  <span className="name">{row.pkg.name}</span>
                  <span className="sub">{row.state === "failed" ? row.error : (row.pkg.version ?? "latest")}</span>
                </span>
                <span className={`pill ${row.state === "failed" ? "t-neg" : "t-neutral"}`}>{row.state === "failed" ? "Not scanned" : row.state === "scanning" ? "Scanning" : "Waiting"}</span>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Loading({ pkg }: { pkg?: PackageRef }) {
  return (
    <div className="loading" role="status" style={{ display: "grid", gap: "inherit" }}>
      <div className="title-row">
        <div>
          <div className="h1-row">
            <h1>{pkg ? pkg.name : "Opening the report"}</h1>
            {pkg && <span className="mono">{pkg.version ?? "latest"}</span>}
          </div>
          <p className="lede">{pkg ? "Downloading the package, reading its files, comparing them with the source repository and looking up advisories." : "One moment."}</p>
        </div>
      </div>
      <section className="panel risk">
        <span className="bar" style={{ width: 120, height: 36 }} />
        <div className="track" />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Findings</h2>
        </div>
        {[72, 56, 64].map((width) => (
          <div className="finding" key={width}>
            <span className="bar" style={{ width: `${width / 2}%` }} />
            <span className="bar" style={{ width: `${width}%` }} />
          </div>
        ))}
      </section>
    </div>
  );
}

function Mark() {
  // A parcel, seen from its corner.
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3l8 4.3v9.4L12 21l-8-4.3V7.3z" />
      <path d="M4 7.3l8 4.3 8-4.3M12 11.6V21" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" aria-hidden="true">
      <path d="M8 3v10M3 8h10" />
    </svg>
  );
}

function CloseIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" aria-hidden="true">
      <path d="M4 4l8 8M12 4l-8 8" />
    </svg>
  );
}
