import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CveListStatus, useCveList } from "./cveList";
import type { CveList, Job } from "./types";

const JOBS = "/api/scenarios/cves/jobs";
const LIST: CveList = {
  cves: [{ id: "CVE-2026-0001", severity: "Critical", hint: "500 devices exposed", exposed_machines: 500 }],
  read: { url: "https://api.security.microsoft.com/api/vulnerabilities/machinesVulnerabilities", requests: 3, pages: 3, rows: 25_000, seconds: 87.4 },
};

function job(jobId: string, status: Job<CveList>["status"], extra: Partial<Job<CveList>> = {}): Job<CveList> {
  return {
    job_id: jobId,
    kind: "cve-list",
    scenario_id: "vuln-remediation",
    status,
    started_at: new Date().toISOString(),
    finished_at: status === "running" ? null : "2026-10-16T10:00:00Z",
    result: status === "done" ? LIST : null,
    error: status === "failed" ? "Microsoft didn't answer in time (ReadTimeout). Try again." : null,
    error_status: status === "failed" ? 504 : null,
    ...extra,
  };
}

/** The server: ``jobs`` maps each job id to what each read of it answers, in turn, and
 * ``latest`` is what each read of the tenant's last CVE list answers (null once spent). */
function serve(started: Job<CveList>, jobs: Record<string, Job<CveList>[]>, latest: Job<CveList>[] = []) {
  const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(input instanceof Request ? input.url : input.toString(), window.location.href).pathname;
    let body: unknown;
    let status = 200;
    if (path === "/api/scenarios/cves/latest") body = latest.length > 1 ? latest.shift() : (latest[0] ?? null);
    else if (path === JOBS && init?.method === "POST") body = started;
    else if (path.startsWith(`${JOBS}/`)) {
      const answers = jobs[decodeURIComponent(path.slice(JOBS.length + 1))];
      body = answers?.shift() ?? { detail: "no such CVE list" };
      status = answers === undefined ? 404 : 200;
    } else body = { detail: "unexpected" };
    return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

function posts(fetchStub: ReturnType<typeof serve>): number {
  return fetchStub.mock.calls.filter(([, init]) => init?.method === "POST").length;
}

describe("the tenant's CVE list", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("starts the read as a job and follows it to the list and what the read cost", async () => {
    const fetchStub = serve(job("job-1", "running"), { "job-1": [job("job-1", "done")] });
    const { result } = renderHook(() => useCveList());

    act(() => { result.current.load(); });
    await waitFor(() => { expect(result.current.cves).toEqual(LIST.cves); });

    expect(result.current.read).toEqual(LIST.read);
    expect(result.current.readAt).toBe("2026-10-16T10:00:00Z");
    expect(result.current.running).toBeNull();
    expect(posts(fetchStub)).toBe(1);

    // A second picker asking for it reads nothing more.
    act(() => { result.current.load(); });
    expect(posts(fetchStub)).toBe(1);
  });

  it("shows the tenant's last read, whoever started it, instead of reading every row again", async () => {
    const fetchStub = serve(job("job-1", "running"), {}, [job("job-0", "done", { started_by_name: "Rae Approver" })]);
    const { result } = renderHook(() => useCveList());

    act(() => { result.current.load(); });
    await waitFor(() => { expect(result.current.cves).toEqual(LIST.cves); });
    expect(posts(fetchStub)).toBe(0);
    expect(result.current.readBy).toBe("Rae Approver");
  });

  it("follows a read someone else has under way through the tenant's last read", async () => {
    // Its id is theirs: reading it by id answers 404, so the page follows the last read.
    const fetchStub = serve(job("job-1", "running"), {}, [job("job-0", "running"), job("job-0", "done")]);
    const { result } = renderHook(() => useCveList());

    act(() => { result.current.load(); });
    await waitFor(() => { expect(result.current.cves).toEqual(LIST.cves); });
    expect(posts(fetchStub)).toBe(0);
  });

  it("reads afresh when the last read failed, and on request", async () => {
    const fetchStub = serve(
      job("job-1", "running"),
      { "job-1": [job("job-1", "done"), job("job-1", "done")] },
      [job("job-0", "failed")],
    );
    const { result } = renderHook(() => useCveList());

    act(() => { result.current.load(); });
    await waitFor(() => { expect(result.current.cves).toEqual(LIST.cves); });
    expect(posts(fetchStub)).toBe(1);

    act(() => { result.current.readAgain(); });
    await waitFor(() => { expect(posts(fetchStub)).toBe(2); });
    await waitFor(() => { expect(result.current.running).toBeNull(); });
    expect(result.current.cves).toEqual(LIST.cves);
  });

  it("reports a read the server couldn't finish in its words", async () => {
    serve(job("job-1", "running"), { "job-1": [job("job-1", "failed")] });
    const { result } = renderHook(() => useCveList());

    act(() => { result.current.load(); });
    await waitFor(() => { expect(result.current.error).toBe("Microsoft didn't answer in time (ReadTimeout). Try again."); });
    expect(result.current.cves).toBeNull();
  });
});

describe("the CVE list's read line", () => {
  const handle = { cves: LIST.cves, readAt: "2026-10-16T10:00:00Z", readBy: null, running: null, error: null, load: vi.fn(), readAgain: vi.fn() };

  it("says what reading Defender cost", () => {
    render(<CveListStatus list={{ ...handle, read: LIST.read }} />);

    expect(screen.getByText(/25,000 Defender rows in 3 requests, 87.4 s\./)).toBeInTheDocument();
  });

  it("says the list came from what msx kept, and when msx asked and read it", () => {
    const kept = { dataset: "vulnerabilities", produced_at: "2026-10-16T04:30:00Z", produced: "", read_at: "2026-10-16T04:31:00Z" };
    render(<CveListStatus list={{ ...handle, read: { ...LIST.read, requests: 0, kept } }} />);

    const line = screen.getByText(/from what msx kept/);
    expect(line).toHaveTextContent(
      `25,000 Defender rows from what msx kept, asked ${new Date(kept.produced_at).toLocaleString()} and read ${new Date(kept.read_at).toLocaleString()}.`,
    );
    expect(line).not.toHaveTextContent("request");
  });
});
