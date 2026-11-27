import type { Job } from "./types";

// Each poll is one document read, and the work it waits on takes seconds (a text-model
// compile, one TypeSafe call per CVE, a tenant's sign-in log), so a second's wait is all
// a person notices.
export const JOB_POLL_MS = 1000;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Follows a job until the server says it is done or failed, reporting how long it has
 * run before each poll; stops early once ``stillWanted`` says nobody is waiting. */
export async function followJob<T>(
  started: Job<T>,
  poll: (jobId: string) => Promise<Job<T>>,
  onProgress: (seconds: number) => void,
  stillWanted: () => boolean,
): Promise<Job<T>> {
  let job = started;
  while (job.status === "running") {
    onProgress(Math.max(0, Math.round((Date.now() - Date.parse(job.started_at)) / 1000)));
    job = await poll(job.job_id);
    if (!stillWanted()) return job;
    if (job.status === "running") await sleep(JOB_POLL_MS);
  }
  return job;
}

/** Polls a page's last run (``GET …/latest``) instead of a job by id: a job someone else
 * started is the page's too, but only its starter may read it by id. A newer run that
 * replaces it is followed instead. */
export function viaLatest<T>(latest: () => Promise<Job<T> | null>): (jobId: string) => Promise<Job<T>> {
  return async () => {
    const job = await latest();
    if (job === null) throw new Error("The server no longer has this run.");
    return job;
  };
}

/** "10/23/2026, 10:40:10 AM by Alex Rivera": when a page's last run ran, and who ran it. */
// A last run that didn't load is said so, never shown as no run at all.
export function lastRunFailed(cause: unknown): string {
  return cause instanceof Error ? cause.message : "The server didn't answer.";
}

export function ranLabel(at: string | null, by: string | null | undefined): string | null {
  if (!at) return null;
  return `${new Date(at).toLocaleString()}${by ? ` by ${by}` : ""}`;
}
