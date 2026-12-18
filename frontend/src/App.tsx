import { useEffect, useRef, useState } from "react";
import { api, type Ecosystem, type Finding, type PackageRef, type Scan, type ScanSummary, type Severity, type Verdict } from "./api";

const VERDICT_LABEL: Record<Verdict, string> = {
  clean: "Looks clean",
  review: "Worth a look",
  suspicious: "Suspicious",
  dangerous: "Dangerous",
};
const AI_TONE = { benign: "v-clean", suspicious: "v-review", malicious: "v-dangerous" } as const;
// What one finding adds to the score. The server uses the same numbers.
const WEIGHTS: Record<Severity, number> = { critical: 60, high: 30, medium: 12, low: 3, info: 0 };
const SEVERITY_MEANS: Record<Severity, string> = {
  critical: "Decoded or downloaded code that runs",
  high: "Install scripts that run commands",
  medium: "Unusual behaviour that needs a reason",
  low: "Weak signals honest packages also show",
  info: "Notes that never change the score",
};
// The colour of the field behind the header, also sent to the phone's browser bar.
const FIELD_COLOUR: Record<Verdict | "pack", string> = { pack: "#2536ef", clean: "#25b869", review: "#ffc929", suspicious: "#ff8736", dangerous: "#c8281c" };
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

/** Points each finding adds: a repeat of the same rule counts for half the one before it. */
function pointsOf(findings: Finding[]): Map<Finding, number> {
  const seen = new Map<string, number>();
  const points = new Map<Finding, number>();
  for (const finding of [...findings].sort((a, b) => WEIGHTS[b.severity] - WEIGHTS[a.severity])) {
    const repeat = seen.get(finding.rule) ?? 0;
    seen.set(finding.rule, repeat + 1);
    points.set(finding, WEIGHTS[finding.severity] * 0.5 ** repeat);
  }
  return points;
}

const formatPoints = (value: number) => String(Math.round(value * 10) / 10);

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
  const nameInput = useRef<HTMLInputElement>(null);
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

  const report = route !== null && !scanning ? current : null;
  const field = report ? report.verdict : "pack";

  useEffect(() => {
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", FIELD_COLOUR[field]);
  }, [field]);

  const form = (
    <form className="scan" onSubmit={submit}>
      <div className="scan-bar">
        <div className="segmented" role="group" aria-label="Package registry">
          {(["pypi", "npm"] as Ecosystem[]).map((eco) => (
            <button key={eco} type="button" aria-pressed={ecosystem === eco} onClick={() => setEcosystem(eco)}>
              {REGISTRY[eco]}
            </button>
          ))}
        </div>
        <input ref={nameInput} type="text" className="name" aria-label="Package name" placeholder={ecosystem === "pypi" ? "Package name, such as requests" : "Package name, such as express"} value={name} onChange={(e) => setName(e.target.value)} autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        <input type="text" className="version mono" aria-label="Version" placeholder="latest" value={version} onChange={(e) => setVersion(e.target.value)} autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        <button className="go" type="submit" disabled={busy || !name.trim()}>
          Scan
        </button>
      </div>
      <div className="scan-options">
        <label className={aiAvailable ? "check" : "check off"}>
          <input type="checkbox" checked={useAi} disabled={!aiAvailable} onChange={(e) => setUseAi(e.target.checked)} />
          {aiAvailable === false ? "Claude review is off: claude-agent-sdk is not installed on the server" : "Have Claude review the flagged files (slower)"}
        </label>
        <label className="file">
          <input ref={fileInput} className="sr-only" type="file" accept=".txt,.json" disabled={busy} onChange={(e) => e.target.files?.[0] && scanFile(e.target.files[0])} />
          <span>Or check a dependency file</span>
          <span className="hint">requirements.txt, package.json or package-lock.json</span>
        </label>
      </div>
    </form>
  );

  let fieldView;
  let groundView = null;
  if (scanning) {
    fieldView = <Reading pkg={scanning} />;
  } else if (route !== null) {
    if (current) {
      fieldView = <ReportHead key={current.id} scan={current} busy={busy} backToBatch={batch !== null} onRescan={() => scan({ ecosystem: current.ecosystem, name: current.name, version: current.version })} />;
      groundView = <ReportBody key={current.id} scan={current} />;
    } else {
      fieldView = <Reading />;
    }
  } else {
    fieldView = (
      <div className="hero">
        <div className="hero-copy">
          <h1>Know what's inside before you install.</h1>
          <p className="lede">PackSentry downloads a PyPI or npm package, reads every file, and shows you the lines that look dangerous. Nothing is installed or run.</p>
          {form}
        </div>
        <ScoringLabel />
      </div>
    );
    groundView = (
      <>
        {batch ? (
          <BatchPanel rows={batch.rows} total={batch.total} />
        ) : (
          history.length > 0 && (
            <section>
              <div className="section-head">
                <h2>Recent scans</h2>
                {history.length > RECENT && (
                  <button className="btn" type="button" onClick={() => sheet.current?.showModal()}>
                    All {history.length} scans
                  </button>
                )}
              </div>
              <History items={history.slice(0, RECENT)} currentId={route} onRemove={remove} />
            </section>
          )
        )}
        <section>
          <div className="section-head">
            <h2>Reading the score</h2>
            <p>A score is a prompt to look, not proof either way.</p>
          </div>
          <ol className="bands">
            {BANDS.map((band, i) => (
              <li key={band.verdict} className={`v-${band.verdict}`} style={{ flexGrow: (BANDS[i + 1]?.from ?? 100) - band.from }}>
                <span className="range num">
                  {band.from}–{band.to}
                </span>
                <strong>{VERDICT_LABEL[band.verdict]}</strong>
                <span>{band.means}</span>
              </li>
            ))}
          </ol>
        </section>
        <section>
          <div className="section-head">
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
      </>
    );
  }

  return (
    <div className="app">
      <div className={`field v-${field}`}>
        <header className="bar">
          <a className="brand" href="#/">
            <Mark /> PackSentry
          </a>
          <nav aria-label="Main">
            {(route !== null || scanning) && (
              <a className="btn" href="#/">
                New scan
              </a>
            )}
            <button className="btn" type="button" onClick={() => sheet.current?.showModal()}>
              History <span className="num">{history.length}</span>
            </button>
          </nav>
        </header>
        {fieldView}
        {error && (
          <p className="notice" role="alert">
            {error}
          </p>
        )}
      </div>

      {groundView && <main className="ground">{groundView}</main>}

      <footer className="foot">
        <span>PackSentry reads packages. It never installs or runs them.</span>
      </footer>

      <nav className="dock" aria-label="Quick actions">
        <a
          href="#/"
          onClick={() => {
            if (route === null) nameInput.current?.focus();
          }}
        >
          <PlusIcon /> New scan
        </a>
        <button type="button" onClick={() => sheet.current?.showModal()}>
          History <span className="num">{history.length}</span>
        </button>
      </nav>

      <dialog className="sheet" ref={sheet} aria-label="Scan history" onClick={(e) => e.target === e.currentTarget && sheet.current?.close()}>
        <div className="sheet-body">
          <div className="sheet-head">
            <h2>History</h2>
            <button className="icon-btn" type="button" aria-label="Close history" onClick={() => sheet.current?.close()}>
              <CloseIcon />
            </button>
          </div>
          <History items={history} currentId={route} onRemove={remove} />
        </div>
      </dialog>
    </div>
  );
}

const RECENT = 6;

/** The home label: what a finding of each severity adds to the score. */
function ScoringLabel() {
  return (
    <aside className="label" aria-label="How the score is built">
      <h2>Package Facts</h2>
      <p className="label-sub">What one finding adds to the score</p>
      <div className="rule thick" />
      <p className="label-cols">Points*</p>
      <dl className="label-rows">
        {SEVERITY_ORDER.map((severity) => (
          <div key={severity}>
            <dt>
              <strong>{severity[0].toUpperCase() + severity.slice(1)}</strong> {SEVERITY_MEANS[severity]}
            </dt>
            <dd className="num">{WEIGHTS[severity]}</dd>
          </div>
        ))}
      </dl>
      <div className="rule mid" />
      <p className="label-foot">* A repeat of the same rule counts for half the one before it. The total stops at 100.</p>
    </aside>
  );
}

function History({ items, currentId, onRemove }: { items: ScanSummary[]; currentId: number | null; onRemove: (id: number) => void }) {
  if (items.length === 0) return <p className="empty">No scans yet. Scan a package and it will be kept here.</p>;
  return (
    <ul className="rows">
      {items.map((item) => (
        <li key={item.id}>
          <a className="row" href={`#/scan/${item.id}`} aria-current={currentId === item.id ? "page" : undefined}>
            <span className={`chip num v-${item.verdict}`}>{item.score}</span>
            <span className="who">
              <span className="name">{item.name}</span>
              <span className="sub mono">
                {item.version} · {REGISTRY[item.ecosystem]}
              </span>
            </span>
            <span className="verdict">{VERDICT_LABEL[item.verdict]}</span>
            <span className="when">{formatDate(item.created_at)}</span>
          </a>
          <button className="icon-btn" type="button" aria-label={`Remove the scan of ${item.name} ${item.version}`} onClick={() => onRemove(item.id)}>
            <CloseIcon />
          </button>
        </li>
      ))}
    </ul>
  );
}

/** Counts up to the score once, unless the visitor asked for less motion. */
function useCountUp(target: number): number {
  const [value, setValue] = useState(() => (window.matchMedia("(prefers-reduced-motion: reduce)").matches ? target : 0));
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return setValue(target);
    const start = performance.now();
    let frame = requestAnimationFrame(function tick(now) {
      const progress = Math.min(1, (now - start) / 700);
      setValue(Math.round(target * (1 - (1 - progress) ** 3)));
      if (progress < 1) frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [target]);
  return value;
}

function ReportHead({ scan, busy, backToBatch, onRescan }: { scan: Scan; busy: boolean; backToBatch: boolean; onRescan: () => void }) {
  const scored = scan.findings.filter((f) => f.severity !== "info");
  const top = scored[0];
  const shown = useCountUp(scan.score);
  return (
    <div className="verdict-block">
      <div className="verdict-top">
        <div className="subject">
          <h1>{scan.name}</h1>
          <p className="version mono">
            {scan.version} · {REGISTRY[scan.ecosystem]}
          </p>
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
          <div className="actions">
            <button className="btn solid" type="button" disabled={busy} onClick={onRescan}>
              Scan again
            </button>
            {backToBatch && (
              <a className="btn" href="#/">
                Back to the file
              </a>
            )}
          </div>
        </div>
        <p className="score" aria-label={`Risk score ${scan.score} out of 100: ${VERDICT_LABEL[scan.verdict]}`}>
          <span className="value num" aria-hidden="true">
            {shown}
          </span>
          <span className="of" aria-hidden="true">
            <span className="num">/100</span>
            <strong>{VERDICT_LABEL[scan.verdict]}</strong>
          </span>
        </p>
      </div>
      <div className="scale" aria-hidden="true">
        <div className="track">
          <div className="fill" style={{ width: `${shown}%` }} />
          {BANDS.slice(1).map((band) => (
            <span key={band.from} className="seam" style={{ left: `${band.from}%` }} />
          ))}
        </div>
        <ol>
          {BANDS.map((band, i) => (
            <li key={band.verdict} className={band.verdict === scan.verdict ? "here" : ""} style={{ flexGrow: (BANDS[i + 1]?.from ?? 100) - band.from }}>
              <span className="num">{band.from}</span> <span className="word">{VERDICT_LABEL[band.verdict]}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

function ReportBody({ scan }: { scan: Scan }) {
  const scored = scan.findings.filter((f) => f.severity !== "info");
  const notes = scan.findings.filter((f) => f.severity === "info");
  const groups = groupByRule(scored);
  const points = pointsOf(scan.findings);
  const worth = (group: Finding[]) => group.reduce((sum, f) => sum + (points.get(f) ?? 0), 0);
  const registryUrl = scan.ecosystem === "pypi" ? `https://pypi.org/project/${scan.name}/${scan.version}/` : `https://www.npmjs.com/package/${scan.name}/v/${scan.version}`;
  const repo = scan.repo_url?.replace("https://github.com/", "");
  const codeFiles = scan.stats.python + scan.stats.javascript;
  const anchor = (group: Finding[]) => `finding-${group[0].rule}-${group[0].severity}`;

  return (
    <div className="report">
      <section className="findings">
        <div className="section-head">
          <h2>Findings</h2>
          <p className="num">{scored.length === 0 ? "None" : `${scored.length} in ${groups.length} ${groups.length === 1 ? "rule" : "rules"}`}</p>
        </div>
        {groups.length === 0 && <p className="empty">Nothing in this version matched a rule that affects the score.</p>}
        {groups.map((group) => (
          <FindingGroup key={anchor(group)} id={anchor(group)} findings={group} points={worth(group)} />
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
        <aside className="label" aria-label="Package facts">
          <h2>Package Facts</h2>
          <p className="label-sub">
            {scan.name} <span className="mono">{scan.version}</span>
          </p>
          <div className="rule thin" />
          <p className="label-total">
            <span>Risk score</span>
            <span className="num">{scan.score}</span>
          </p>
          <div className="rule thick" />
          {groups.length > 0 ? (
            <>
              <p className="label-cols">Points*</p>
              <ul className="label-rows">
                {groups.map((group) => (
                  <li key={anchor(group)}>
                    <button type="button" onClick={() => document.getElementById(anchor(group))?.scrollIntoView({ behavior: "smooth", block: "start" })}>
                      <span>
                        <strong>{group[0].title}</strong>
                        {group.length > 1 ? ` ×${group.length}` : ""}
                      </span>
                      <span className="num">{formatPoints(worth(group))}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <p className="label-none">No finding added to the score.</p>
          )}
          <div className="rule mid" />
          {scan.summary && <p className="label-about">{scan.summary}</p>}
          <dl className="label-rows facts">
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
                {codeFiles.toLocaleString()} of {scan.stats.files.toLocaleString()}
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
          <div className="rule mid" />
          <p className="label-foot">
            * A repeat of the same rule counts for half the one before it. The total stops at 100.
            {scan.rule_score !== scan.score ? ` The score was ${scan.rule_score} before the Claude review.` : ""}
          </p>
          <Barcode text={`${scan.id}:${scan.name}:${scan.version}`} caption={`Scan ${scan.id}`} />
        </aside>
        {scan.ai_review && <AiPanel scan={scan} />}
      </div>
    </div>
  );
}

/** Bars drawn from the text, so every scan carries its own strip. Decoration only. */
function Barcode({ text, caption }: { text: string; caption?: string }) {
  const bars = [...text.padEnd(28, text)].slice(0, 44).map((char, i) => 1 + ((char.charCodeAt(0) + i * 7) % 4));
  return (
    <div className="barcode" aria-hidden="true">
      <div className="bars">
        {bars.map((width, i) => (
          <span key={i} style={{ flexGrow: width }} />
        ))}
      </div>
      {caption && <span className="mono">{caption}</span>}
    </div>
  );
}

function AiPanel({ scan }: { scan: Scan }) {
  const review = scan.ai_review!;
  return (
    <section className="second">
      <div className="section-head">
        <h2>Claude's second opinion</h2>
        {review.status === "done" && <p className="num">{review.files.length} file{review.files.length === 1 ? "" : "s"}</p>}
      </div>
      {review.status !== "done" && <p className="empty">{review.detail || `The review was ${review.status}.`}</p>}
      {review.status === "done" && review.files.length === 0 && <p className="empty">The review returned no verdicts.</p>}
      {review.files.map((file) => (
        <div key={file.file} className="ai-file">
          <p>
            <span className={`tag ${AI_TONE[file.verdict]}`}>{file.verdict}</span>
            <span className="path mono">{file.file}</span>
          </p>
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

function FindingGroup({ id, findings, points }: { id: string; findings: Finding[]; points: number }) {
  const [expanded, setExpanded] = useState(false);
  const first = findings[0];
  const located = findings.filter((f) => f.file);
  const shown = expanded ? located : located.slice(0, 3);
  return (
    <article className="finding" id={id}>
      <header>
        <span className={`tag sev-${first.severity}`}>{first.severity}</span>
        <h3>{first.title}</h3>
        <span className="points num" title="Points added to the score">
          +{formatPoints(points)}
        </span>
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
        <button className="btn" type="button" onClick={() => setExpanded(!expanded)}>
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
    <section>
      <div className="section-head">
        <h2>Dependency file</h2>
        <p className="num">
          {finished} of {rows.length} checked{finished > 0 ? ` · ${flagged} above "looks clean"` : ""}
        </p>
      </div>
      {finished < rows.length && (
        <div className="progress" role="progressbar" aria-label="Packages checked" aria-valuemin={0} aria-valuemax={rows.length} aria-valuenow={finished}>
          <div style={{ width: `${(finished / rows.length) * 100}%` }} />
        </div>
      )}
      {total > rows.length && (
        <p className="empty">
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
                  <span className={`chip num v-${row.scan.verdict}`}>{row.scan.score}</span>
                  <span className="who">
                    <span className="name">{row.scan.name}</span>
                    <span className="sub mono">
                      {row.scan.version} · {REGISTRY[row.scan.ecosystem]}
                    </span>
                  </span>
                  <span className="verdict">{VERDICT_LABEL[row.scan.verdict]}</span>
                </a>
              </li>
            );
          }
          return (
            <li key={key}>
              <div className="row">
                <span className="chip waiting">–</span>
                <span className="who">
                  <span className="name">{row.pkg.name}</span>
                  <span className={row.state === "failed" ? "sub" : "sub mono"}>{row.state === "failed" ? row.error : (row.pkg.version ?? "latest")}</span>
                </span>
                <span className="verdict">{row.state === "failed" ? "Not scanned" : row.state === "scanning" ? "Scanning" : "Waiting"}</span>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** The scanning state: the package's name over a moving barcode. */
function Reading({ pkg }: { pkg?: PackageRef }) {
  return (
    <div className="reading" role="status">
      <h1>{pkg ? `Reading ${pkg.name}` : "Opening the report"}</h1>
      <p className="lede">{pkg ? "Downloading the package, reading its files, comparing them with the source repository and looking up advisories." : "One moment."}</p>
      <Barcode text={pkg ? `${pkg.ecosystem}:${pkg.name}:${pkg.version ?? "latest"}` : "packsentry:report"} />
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
