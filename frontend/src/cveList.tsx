import { useCallback, useEffect, useRef, useState } from "react";

import { portalApi } from "./api";
import { followJob, ranLabel, viaLatest } from "./jobs";
import type { CveList, CveListRead, Job, ScenarioCve } from "./types";
import { Button, LoadingState, plural } from "./ui";

/** The tenant's CVE list. Defender reports it a row per machine, software and CVE, which
 * on a few hundred devices takes longer than a request, so the server reads it as a job
 * that both CVE pickers (Vulnerability remediation, Patch exposure) follow. */
export interface CveListHandle {
  /** Null until a read has finished. */
  cves: ScenarioCve[] | null;
  read: CveListRead | null;
  /** When the list shown was read: its job's finish. */
  readAt: string | null;
  /** Who started that read, as the server recorded them. */
  readBy: string | null;
  /** How long the read under way has run, in seconds; null when none is. */
  running: number | null;
  error: string | null;
  /** Reads the list, unless this tab already has it or is reading it. */
  load: () => void;
  /** Reads it afresh; the list shown stays until the new one arrives. */
  readAgain: () => void;
}

type CveListState = Omit<CveListHandle, "load" | "readAgain">;

export function useCveList(): CveListHandle {
  const [state, setState] = useState<CveListState>({ cves: null, read: null, readAt: null, readBy: null, running: null, error: null });
  const reading = useRef(false);
  const loaded = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const readList = useCallback(async (resume: boolean) => {
    if (reading.current) return;
    reading.current = true;
    setState((current) => ({ ...current, running: 0, error: null }));
    try {
      // The tenant's last read is the server's, whoever started it, so any page, tab or
      // person follows the read already under way (or shows the one that finished)
      // rather than reading every row again. A failed one, or none, is read afresh.
      const last = resume ? await portalApi.cveListLatest().catch(() => null) : null;
      const resumed = last !== null && last.status !== "failed";
      let job: Job<CveList> = resumed ? last : await portalApi.startCveList();
      job = await followJob(
        job,
        resumed ? viaLatest(() => portalApi.cveListLatest()) : (jobId) => portalApi.cveListJob(jobId),
        (seconds) => { setState((current) => ({ ...current, running: seconds })); },
        () => mounted.current,
      );
      if (!mounted.current) return;
      if (job.status !== "done" || job.result === null) {
        throw new Error(job.error ?? "The server couldn't finish reading it.");
      }
      loaded.current = true;
      setState({ cves: job.result.cves, read: job.result.read, readAt: job.finished_at, readBy: job.started_by_name ?? null, running: null, error: null });
    } catch (cause) {
      if (mounted.current) {
        setState((current) => ({ ...current, running: null, error: cause instanceof Error ? cause.message : "The server couldn't finish reading it." }));
      }
    } finally {
      reading.current = false;
    }
  }, []);

  const load = useCallback(() => {
    if (!loaded.current) void readList(true);
  }, [readList]);
  const readAgain = useCallback(() => {
    void readList(false);
  }, [readList]);

  return { ...state, load, readAgain };
}

/** What the CVE list is doing: the read under way, or when the list shown was read and
 * what that read cost. */
export function CveListStatus({ list }: { list: CveListHandle }) {
  if (list.running !== null) {
    const reading = list.cves ? "Reading the CVEs again" : "Reading the CVEs Defender found on the tenant's devices";
    return (
      <LoadingState title={`${reading} — running for ${list.running.toString()} s.`}>
        The list appears here when the server finishes.
      </LoadingState>
    );
  }
  if (!list.read || !list.readAt) return null;
  const { read } = list;
  // INV-13: from what the inventory sync kept, the list says how old that is, not what it cost.
  const cost = read.kept
    ? `${plural(read.rows, "Defender row")} from what msx kept, asked ${new Date(read.kept.produced_at).toLocaleString()} and read ${new Date(read.kept.read_at).toLocaleString()}. `
    : `${plural(read.rows, "Defender row")} in ${plural(read.requests, "request")}, ${read.seconds.toString()} s. `;
  return (
    <p className="muted">
      {`Read ${ranLabel(list.readAt, list.readBy) ?? ""}: ${cost}`}
      <Button variant="ghost" onClick={list.readAgain}>Read again</Button>
    </p>
  );
}
