export type Ecosystem = "pypi" | "npm";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Verdict = "clean" | "review" | "suspicious" | "dangerous";

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  file: string | null;
  line: number | null;
  snippet: string | null;
}

export interface ScanSummary {
  id: number;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  score: number;
  verdict: Verdict;
  created_at: string;
}

export interface AiReview {
  status: "done" | "skipped" | "failed" | "unavailable";
  detail: string;
  files: { file: string; verdict: "benign" | "suspicious" | "malicious"; explanation: string }[];
}

export interface Scan extends ScanSummary {
  summary: string;
  repo_url: string | null;
  /** The release tag the repository was compared at; null when only the default branch was found. */
  source_ref?: string | null;
  archive: string;
  maintainers: string[];
  release_count: number;
  first_published: string | null;
  last_published: string | null;
  stats: { files: number; python: number; javascript: number; skipped_large: number };
  rule_score: number;
  findings: Finding[];
  ai_review: AiReview | null;
}

export interface PackageRef {
  ecosystem: Ecosystem;
  name: string;
  version: string | null;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: { "Content-Type": "application/json", ...init?.headers },
    });
  } catch {
    throw new Error("The PackSentry server is not answering. Start it and try again.");
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") message = body.detail;
      else if (response.status === 422) message = "That does not look like a valid package name or version.";
    } catch {
      /* keep the generic message */
    }
    throw new Error(message);
  }
  return response.status === 204 ? (undefined as T) : response.json();
}

export const api = {
  health: () => request<{ ok: boolean; ai_available: boolean }>("/api/health"),
  scans: () => request<ScanSummary[]>("/api/scans"),
  scan: (id: number) => request<Scan>(`/api/scans/${id}`),
  remove: (id: number) => request<void>(`/api/scans/${id}`, { method: "DELETE" }),
  /** `reuse` accepts a scan of the same version from the last day instead of scanning again. */
  create: (pkg: PackageRef, ai: boolean, reuse = false) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ ...pkg, ai, reuse }) }),
  manifest: (filename: string, content: string) =>
    request<{ packages: PackageRef[]; total: number }>("/api/manifest", {
      method: "POST",
      body: JSON.stringify({ filename, content }),
    }),
};
