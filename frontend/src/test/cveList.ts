import type { CveListHandle } from "../cveList";
import type { CveList, Job, ScenarioCve } from "../types";

/** The CVE list a view gets from useCveList once its job is done: ``cves`` as read. */
export function cveListOf(cves: ScenarioCve[] | null, overrides: Partial<CveListHandle> = {}): CveListHandle {
  return { cves, read: null, readAt: null, readBy: null, running: null, error: null, load: () => undefined, readAgain: () => undefined, ...overrides };
}

/** The CVE list job as the server answers it once it is done: ``POST /api/scenarios/cves/jobs``. */
export function doneCveListJob(cves: ScenarioCve[]): Job<CveList> {
  return {
    job_id: "cve-list-job",
    kind: "cve-list",
    scenario_id: "vuln-remediation",
    status: "done",
    started_at: "2026-10-16T10:00:00Z",
    finished_at: "2026-10-16T10:01:27Z",
    result: {
      cves,
      read: { url: "https://api.security.microsoft.com/api/vulnerabilities/machinesVulnerabilities", requests: 1, pages: 1, rows: cves.length, seconds: 1.2 },
    },
    error: null,
    error_status: null,
  };
}
