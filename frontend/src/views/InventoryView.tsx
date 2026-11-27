import { useCallback, useEffect, useRef, useState, type SyntheticEvent } from "react";

import { ApiError, inventoryPath, portalApi } from "../api";
import type {
  InventoryChange,
  InventoryChangeKind,
  InventoryChanges,
  InventoryDatasetName,
  InventoryHeld,
  InventoryRows,
} from "../types";
import { Button, buttonClassName, Card, EmptyState, Field, LoadingState, MessageBar, TabPanel, Tabs, ViewHeader } from "../ui";

type Tab = InventoryDatasetName | "changes";

const DATASETS: InventoryDatasetName[] = ["devices", "vulnerabilities", "software"];
const NAMES: Record<Tab, string> = {
  devices: "Intune devices",
  vulnerabilities: "Defender vulnerabilities",
  software: "Defender software",
  changes: "Changes",
};
// The columns a table shows; a row's "All columns" shows every one msx keeps.
const SHOWN: Record<InventoryDatasetName, string[]> = {
  devices: ["Device name", "Primary user UPN", "OS", "OS version", "Compliance", "Last check-in"],
  vulnerabilities: [
    "deviceName",
    "cveId",
    "vulnerabilitySeverityLevel",
    "cvssScore",
    "softwareName",
    "softwareVersion",
    "securityUpdateAvailable",
  ],
  software: ["deviceName", "softwareVendor", "softwareName", "softwareVersion", "numberOfWeaknesses", "endOfSupportStatus"],
};
// INV-10: msx's changes for devices and software, Defender's for vulnerabilities.
const KINDS: Record<InventoryDatasetName, InventoryChangeKind[]> = {
  devices: ["added", "removed", "changed"],
  software: ["added", "removed", "changed"],
  vulnerabilities: ["new", "fixed", "updated"],
};

interface Filter {
  column: string;
  value: string;
}

const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "Not yet");
// The server names times in ISO 8601 for agents (INV-12, INV-15); a person reads them as
// this page's other times.
const ISO_TIME = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})/g;
const localTimes = (text: string) => text.replace(ISO_TIME, (iso) => when(iso));

function asked(filters: Filter[], named: Record<string, string | null> = {}): URLSearchParams {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(named)) if (value) query.set(name, value);
  for (const filter of filters) query.set(filter.column, filter.value);
  return query;
}

/** A value as the CSV shows it: a string as itself, anything else as its JSON. */
function cell(value: unknown): string {
  if (value === null || value === undefined) return "";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function failure(cause: unknown, fallback: string): ApiError {
  return cause instanceof ApiError ? cause : new ApiError(fallback, null);
}

function Refusal({ error }: { error: ApiError }) {
  if (error.status === 403) {
    // The server says why: no role, or a role Microsoft didn't confirm (reload to sign in).
    return (
      <MessageBar variant="warning" title={error.message}>
        The inventory is for msx's Operator role: a viewer reads what msx's pages show, not the whole fleet in bulk. An Entra admin assigns MSX.Operator on msx's enterprise application.
      </MessageBar>
    );
  }
  if (error.status === 409) {
    return (
      <MessageBar
        variant="info"
        title="msx can't answer from what it keeps."
        action={<a className={buttonClassName("outline")} href="#/scenarios/fleet">Open the Fleet page</a>}
      >
        {localTimes(error.message)}
      </MessageBar>
    );
  }
  return <MessageBar variant="error">{localTimes(error.message)}</MessageBar>;
}

/** How old a dataset msx kept is (INV-11), and why its latest read failed (INV-9). */
function Held({ name, held }: { name: string; held: InventoryHeld }) {
  return (
    <>
      <div className="essentials">
        <dl><dt>As of</dt><dd>{held.produced_at ? `Asked ${when(held.produced_at)}` : "Not yet"}</dd></dl>
        <dl><dt>Read</dt><dd>{when(held.read_at)}</dd></dl>
      </div>
      {held.error ? (
        <MessageBar variant="warning" title={`The last read of ${name.toLowerCase()} failed.`}>
          {held.error.replace(/\.?$/, ".")} {held.read_at ? "These are the rows msx read before." : ""}
        </MessageBar>
      ) : null}
    </>
  );
}

function Paused({ paused }: { paused: string | null }) {
  if (!paused) return null;
  return (
    <MessageBar variant="warning" title="The inventory sync is paused." action={<a className={buttonClassName("outline")} href="#/scenarios/fleet">Open the Fleet page</a>}>
      {paused}
    </MessageBar>
  );
}

function Filters({ filterable, filters, onChange }: { filterable: string[]; filters: Filter[]; onChange: (next: Filter[]) => void }) {
  const unused = filterable.filter((column) => !filters.some((filter) => filter.column === column));
  const [column, setColumn] = useState("");
  const [value, setValue] = useState("");
  const chosen = unused.includes(column) ? column : (unused[0] ?? "");

  function add(event: SyntheticEvent) {
    event.preventDefault();
    if (!chosen || !value.trim()) return;
    onChange([...filters, { column: chosen, value: value.trim() }]);
    setValue("");
  }

  return (
    <form className="object-controls" onSubmit={add} aria-label="Filters">
      <Field label="Column">
        <select value={chosen} onChange={(event) => setColumn(event.target.value)} disabled={!unused.length}>
          {unused.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
      </Field>
      <Field label="Equals" hint="Exact, ignoring case." className="field-grow">
        <input value={value} onChange={(event) => setValue(event.target.value)} />
      </Field>
      <Button type="submit" variant="outline" disabled={!chosen || !value.trim()}>Add filter</Button>
      {filters.map((filter) => (
        <Button
          key={filter.column}
          variant="ghost"
          aria-label={`Remove filter ${filter.column} = ${filter.value}`}
          onClick={() => onChange(filters.filter((each) => each.column !== filter.column))}
        >
          {`${filter.column} = ${filter.value} ×`}
        </Button>
      ))}
    </form>
  );
}

function AllColumns({ row }: { row: Record<string, unknown> }) {
  return (
    <details>
      <summary>All columns</summary>
      <dl className="inventory-columns">
        {Object.entries(row).map(([name, value]) => (
          <div key={name}><dt>{name}</dt><dd>{cell(value)}</dd></div>
        ))}
      </dl>
    </details>
  );
}

function DatasetPanel({ dataset }: { dataset: InventoryDatasetName }) {
  const [filters, setFilters] = useState<Filter[]>([]);
  const [page, setPage] = useState<InventoryRows | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  // Each first page asked for supersedes what was asked before it, Show more included:
  // an answer to an older question never lands on the newer one's page.
  const asking = useRef(0);
  const [stopped, setStopped] = useState<string | null>(null);

  const load = useCallback(async (next: Filter[]) => {
    const ask = ++asking.current;
    setLoading(true);
    setError(null);
    setStopped(null);
    try {
      const answer = await portalApi.inventoryRows(dataset, asked(next));
      if (ask === asking.current) setPage(answer);
    } catch (cause) {
      if (ask !== asking.current) return;
      setPage(null);
      setError(failure(cause, `The ${NAMES[dataset].toLowerCase()} didn't load.`));
    } finally {
      if (ask === asking.current) setLoading(false);
    }
  }, [dataset]);

  useEffect(() => {
    // Initial async hydration is the external API synchronization for this panel.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load(filters);
  }, [load, filters]);

  async function more() {
    if (!page?.next || loading) return;
    const ask = asking.current;
    setBusy(true);
    try {
      const next = await portalApi.inventoryRows(dataset, asked(filters, { cursor: page.next }));
      if (ask === asking.current) setPage({ ...next, rows: [...page.rows, ...next.rows] });
    } catch (cause) {
      if (ask !== asking.current) return;
      // These rows can't continue (a pass replaced their read, INV-15, or the sync
      // stopped): the server says which, and the first page starts again.
      if (cause instanceof ApiError && cause.status === 409) setStopped(cause.message);
      else setError(failure(cause, "The next rows didn't load."));
    } finally {
      setBusy(false);
    }
  }

  const name = NAMES[dataset];
  return (
    <div className="panel stack">
      {page ? <Paused paused={page.paused} /> : null}
      {page ? <Held name={name} held={page} /> : null}
      {page ? <Filters filterable={page.filterable} filters={filters} onChange={setFilters} /> : null}
      {error ? <Refusal error={error} /> : null}
      {stopped ? (
        <MessageBar
          variant="info"
          title="These rows can't continue."
          action={<Button variant="outline" onClick={() => void load(filters)}>Start again</Button>}
        >
          {localTimes(stopped)}
        </MessageBar>
      ) : null}
      {loading ? <LoadingState title={`Loading ${name.toLowerCase()}`} /> : null}
      {!loading && page?.rows.length === 0 ? (
        <EmptyState title={filters.length ? "Nothing matches these filters" : `msx kept no ${name.toLowerCase()}`} action={null}>
          {filters.length ? "Remove a filter to see more." : "Microsoft's last read had none."}
        </EmptyState>
      ) : null}
      {!loading && page && page.rows.length > 0 ? (
        <div className="table-wrap inventory-table">
          <table>
            <thead>
              <tr>
                {SHOWN[dataset].map((column) => <th scope="col" key={column}>{column}</th>)}
                <th scope="col"><span className="sr-only">Every column</span></th>
              </tr>
            </thead>
            <tbody>
              {page.rows.map((row, index) => (
                <tr key={index}>
                  {SHOWN[dataset].map((column) => <td key={column}>{cell(row[column])}</td>)}
                  <td><AllColumns row={row} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <div className="object-controls">
        {page?.next ? <Button variant="outline" busy={busy} disabled={busy || loading} onClick={() => void more()}>Show more</Button> : null}
        {page ? (
          <a className={buttonClassName("outline")} href={inventoryPath(dataset, asked(filters), true)} download>
            Download CSV
          </a>
        ) : null}
      </div>
    </div>
  );
}

/** What a change is about, in a few words: its device, and its CVE or software. */
function about(change: InventoryChange): string {
  const row = change.row ?? {};
  const device = cell(row["Device name"] ?? row.deviceName ?? row["Device ID"] ?? row.deviceId);
  const what = row.cveId ? cell(row.cveId) : row.softwareName ? `${cell(row.softwareName)} ${cell(row.softwareVersion)}` : "";
  return [device, what].filter(Boolean).join(" · ");
}

function ChangesPanel() {
  const [dataset, setDataset] = useState<InventoryDatasetName | "">("");
  const [kind, setKind] = useState<InventoryChangeKind | "">("");
  const [since, setSince] = useState("");
  const [filters, setFilters] = useState<Filter[]>([]);
  const [page, setPage] = useState<InventoryChanges | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const query = useCallback(
    (cursor: string | null = null) =>
      asked(filters, {
        dataset: dataset || null,
        change: kind || null,
        since: since ? new Date(since).toISOString() : null,
        cursor,
      }),
    [dataset, kind, since, filters],
  );

  // As for a dataset: an answer to an older question never lands on the newer one's page.
  const asking = useRef(0);

  const load = useCallback(async () => {
    const ask = ++asking.current;
    setLoading(true);
    setError(null);
    try {
      const answer = await portalApi.inventoryChanges(query());
      if (ask === asking.current) setPage(answer);
    } catch (cause) {
      if (ask !== asking.current) return;
      setPage(null);
      setError(failure(cause, "The changes didn't load."));
    } finally {
      if (ask === asking.current) setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    // Initial async hydration is the external API synchronization for this panel.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  async function more() {
    if (!page?.next || loading) return;
    const ask = asking.current;
    setBusy(true);
    try {
      const next = await portalApi.inventoryChanges(query(page.next));
      if (ask === asking.current) setPage({ ...next, changes: [...page.changes, ...next.changes] });
    } catch (cause) {
      if (ask === asking.current) setError(failure(cause, "The next changes didn't load."));
    } finally {
      setBusy(false);
    }
  }

  function pick(next: InventoryDatasetName | "") {
    setDataset(next);
    setKind("");
    setFilters([]);
  }

  const kinds = dataset ? KINDS[dataset] : [...KINDS.devices, ...KINDS.vulnerabilities];
  return (
    <div className="panel stack">
      {page ? <Paused paused={page.paused} /> : null}
      <div className="object-controls">
        <Field label="Dataset">
          <select value={dataset} onChange={(event) => pick(event.target.value as InventoryDatasetName | "")}>
            <option value="">All</option>
            {DATASETS.map((name) => <option key={name} value={name}>{NAMES[name]}</option>)}
          </select>
        </Field>
        <Field label="Change">
          <select value={kind} onChange={(event) => setKind(event.target.value as InventoryChangeKind | "")}>
            <option value="">Any</option>
            {kinds.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </Field>
        <Field label="Since">
          <input type="datetime-local" value={since} onChange={(event) => setSince(event.target.value)} />
        </Field>
      </div>
      {page && dataset ? <Filters filterable={page.filterable} filters={filters} onChange={setFilters} /> : null}
      {page ? (
        <div className="essentials">
          {Object.entries(page.datasets).map(([name, held]) => (
            <dl key={name}>
              <dt>{`${NAMES[name as InventoryDatasetName]} read`}</dt>
              <dd>{held.read_at ? when(held.read_at) : "Not yet"}{held.error ? " · last read failed" : ""}</dd>
            </dl>
          ))}
        </div>
      ) : null}
      {page ? <p className="muted">No change after a dataset's read means msx hasn't read it since, not that nothing changed.</p> : null}
      {error ? <Refusal error={error} /> : null}
      {loading ? <LoadingState title="Loading changes" /> : null}
      {!loading && page?.changes.length === 0 ? (
        <EmptyState title="No changes" action={null}>None that msx kept matches.</EmptyState>
      ) : null}
      {!loading && page && page.changes.length > 0 ? (
        <div className="table-wrap inventory-table">
          <table>
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">Dataset</th>
                <th scope="col">Change</th>
                <th scope="col">About</th>
                <th scope="col">What changed</th>
                <th scope="col"><span className="sr-only">Every column</span></th>
              </tr>
            </thead>
            <tbody>
              {page.changes.map((change) => (
                <tr key={`${change.dataset} ${change.key} ${change.change} ${change.at}`}>
                  <td>{when(change.at)}</td>
                  <td>{NAMES[change.dataset]}</td>
                  <td>{change.change}</td>
                  <td>{about(change)}</td>
                  <td>
                    {change.columns?.map((column) => (
                      <div key={column}>{`${column}: ${cell(change.before?.[column])} → ${cell(change.row?.[column])}`}</div>
                    ))}
                  </td>
                  <td>{change.row ? <AllColumns row={change.row} /> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <div className="object-controls">
        {page?.next ? <Button variant="outline" busy={busy} disabled={busy || loading} onClick={() => void more()}>Show more</Button> : null}
        {page && dataset ? (
          <a className={buttonClassName("outline")} href={inventoryPath("changes", query(), true)} download>
            Download CSV
          </a>
        ) : null}
        {page && !dataset ? <p>Pick a dataset to download its changes: each has its own columns.</p> : null}
      </div>
    </div>
  );
}

/** The fleet's inventory as msx keeps it, for msx's Operator role (INV-12). */
export function InventoryView() {
  const [tab, setTab] = useState<Tab>("devices");
  const tabs: Tab[] = [...DATASETS, "changes"];
  return (
    <section className="view-shell" aria-labelledby="inventory-title">
      <ViewHeader
        eyebrow="Records · Microsoft tenant"
        title="Inventory"
        titleId="inventory-title"
        description="The fleet as msx's inventory sync keeps it: Intune's devices, Defender's vulnerabilities and software, and what changed between reads. Nothing here asks Microsoft; each dataset says when msx asked for it and read it."
      />
      <Card>
        <Tabs idBase="inventory" aria-label="Inventory" tabs={tabs.map((id) => ({ id, label: NAMES[id] }))} selected={tab} onSelect={(id) => setTab(id as Tab)} />
        {tabs.map((id) => (
          <TabPanel key={id} idBase="inventory" id={id} selected={tab}>
            {id === "changes" ? <ChangesPanel /> : <DatasetPanel dataset={id} />}
          </TabPanel>
        ))}
      </Card>
    </section>
  );
}
