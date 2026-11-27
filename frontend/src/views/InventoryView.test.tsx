import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { render } from "../testIdentity";
import type { InventoryChanges, InventoryRows } from "../types";
import { InventoryView } from "./InventoryView";

// INV-12: the Inventory page, over the Inventory API (INV-15, INV-16).
const held = {
  produced_at: "2026-10-28T16:30:00+00:00",
  produced: "requested" as const,
  read_at: "2026-10-28T16:30:22+00:00",
  error: null,
};
const devices: InventoryRows = {
  dataset: "devices",
  ...held,
  paused: null,
  filterable: ["Device ID", "Device name", "Primary user UPN"],
  rows: [{ "Device ID": "d-1", "Device name": "PC-ONE", "Primary user UPN": "ann@contoso.example", Model: "Surface" }],
  next: "cursor-1",
};
const moreDevices: InventoryRows = {
  ...devices,
  rows: [{ "Device ID": "d-2", "Device name": "PC-TWO" }],
  next: null,
};
const changes: InventoryChanges = {
  datasets: { devices: held, vulnerabilities: { ...held, error: "Defender answered 500" }, software: held },
  paused: null,
  filterable: [],
  changes: [
    {
      dataset: "devices",
      key: "d-1",
      change: "changed",
      at: "2026-10-28T16:30:22+00:00",
      row: { "Device ID": "d-1", "Device name": "PC-ONE", Compliance: "Noncompliant" },
      columns: ["Compliance"],
      before: { Compliance: "Compliant" },
    },
  ],
  next: null,
};

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    statusText: String(status),
    headers: { "Content-Type": "application/json" },
  });
}

function installApi(answers: Record<string, Response>) {
  const fetchStub = vi.fn((input: RequestInfo | URL) => {
    const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const answer = answers[path];
    return Promise.resolve(answer ? answer.clone() : response({ detail: `unexpected ${path}` }, 500));
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("InventoryView (INV-12)", () => {
  it("has a tab for each dataset and for changes, and shows rows with both times", async () => {
    installApi({ "/api/inventory/devices": response(devices) });
    render(<InventoryView />);

    const tabs = screen.getAllByRole("tab").map((tab) => tab.textContent);
    expect(tabs).toEqual(["Intune devices", "Defender vulnerabilities", "Defender software", "Changes"]);
    expect(await screen.findByRole("cell", { name: "PC-ONE" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "ann@contoso.example" })).toBeInTheDocument();
    expect(screen.getByText(`Asked ${new Date(held.produced_at).toLocaleString()}`)).toBeInTheDocument();
    expect(screen.getByText(new Date(held.read_at).toLocaleString())).toBeInTheDocument();
    expect(screen.getByText("Surface")).toBeInTheDocument(); // under All columns
  });

  it("filters, shows more by cursor, and downloads what the filters select", async () => {
    const fetchStub = installApi({
      "/api/inventory/devices": response(devices),
      "/api/inventory/devices?Primary+user+UPN=ann%40contoso.example": response(devices),
      "/api/inventory/devices?cursor=cursor-1&Primary+user+UPN=ann%40contoso.example": response(moreDevices),
    });
    render(<InventoryView />);
    await screen.findByRole("cell", { name: "PC-ONE" });

    fireEvent.change(screen.getByLabelText("Column"), { target: { value: "Primary user UPN" } });
    fireEvent.change(screen.getByLabelText(/^Equals/), { target: { value: "ann@contoso.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Add filter" }));

    await waitFor(() => {
      expect(fetchStub).toHaveBeenCalledWith("/api/inventory/devices?Primary+user+UPN=ann%40contoso.example", expect.anything());
    });
    expect(screen.getByRole("link", { name: "Download CSV" })).toHaveAttribute(
      "href",
      "/api/inventory/devices.csv?Primary+user+UPN=ann%40contoso.example",
    );
    fireEvent.click(await screen.findByRole("button", { name: "Show more" }));
    expect(await screen.findByRole("cell", { name: "PC-TWO" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "PC-ONE" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Show more" })).not.toBeInTheDocument();
  });

  it("drops rows asked for before the filters changed", async () => {
    let release: (answer: Response) => void = () => undefined;
    const filtered = { ...devices, rows: [{ "Device ID": "d-9", "Device name": "PC-NINE" }], next: null };
    const answers: Record<string, Response> = {
      "/api/inventory/devices": response(devices),
      "/api/inventory/devices?Primary+user+UPN=ann%40contoso.example": response(filtered),
    };
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (path === "/api/inventory/devices?cursor=cursor-1") {
          return new Promise<Response>((resolve) => {
            release = resolve;
          });
        }
        const answer = answers[path];
        return Promise.resolve(answer ? answer.clone() : response({ detail: `unexpected ${path}` }, 500));
      }),
    );
    render(<InventoryView />);
    await screen.findByRole("cell", { name: "PC-ONE" });

    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    fireEvent.change(screen.getByLabelText("Column"), { target: { value: "Primary user UPN" } });
    fireEvent.change(screen.getByLabelText(/^Equals/), { target: { value: "ann@contoso.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Add filter" }));
    expect(await screen.findByRole("cell", { name: "PC-NINE" })).toBeInTheDocument();
    await act(async () => {
      release(response(moreDevices));
      await Promise.resolve();
    });

    expect(screen.getByRole("cell", { name: "PC-NINE" })).toBeInTheDocument();
    expect(screen.queryByRole("cell", { name: "PC-TWO" })).not.toBeInTheDocument();
    expect(screen.queryByRole("cell", { name: "PC-ONE" })).not.toBeInTheDocument();
  });

  it("tells an Operator whose role Microsoft didn't confirm to reload", async () => {
    const detail = "Microsoft didn't confirm your app role. Reload the app to sign in to Microsoft again.";
    installApi({ "/api/inventory/devices": response({ detail }, 403) });
    render(<InventoryView />);

    expect(await screen.findByText(detail)).toBeInTheDocument();
  });

  it("after a later read, Show more says why and offers to start again", async () => {
    const detail = "msx read the devices again at 2026-10-28T22:30:22+00:00, after this cursor's first page.";
    const fetchStub = installApi({
      "/api/inventory/devices": response(devices),
      "/api/inventory/devices?cursor=cursor-1": response({ detail }, 409),
    });
    render(<InventoryView />);
    await screen.findByRole("cell", { name: "PC-ONE" });

    fireEvent.click(screen.getByRole("button", { name: "Show more" }));

    expect(await screen.findByText("These rows can't continue.")).toBeInTheDocument();
    const at = new Date("2026-10-28T22:30:22+00:00").toLocaleString();
    expect(screen.getByText(`msx read the devices again at ${at}, after this cursor's first page.`)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Open the Fleet page" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Start again" }));
    await waitFor(() => {
      expect(screen.queryByText("These rows can't continue.")).not.toBeInTheDocument();
    });
    expect(fetchStub.mock.calls.filter(([path]) => path === "/api/inventory/devices")).toHaveLength(2);
  });

  it("tells a viewer the inventory is for the Operator role, in the server's words", async () => {
    installApi({ "/api/inventory/devices": response({ detail: "Your role cannot perform this action." }, 403) });
    render(<InventoryView />);

    expect(await screen.findByText("Your role cannot perform this action.")).toBeInTheDocument();
    expect(screen.getByText(/The inventory is for msx's Operator role/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Download CSV" })).not.toBeInTheDocument();
  });

  it("with the sync off, says so and points to the Fleet page", async () => {
    const detail = "msx doesn't keep this tenant's inventory. An Operator turns on Inventory sync on the Fleet page.";
    installApi({ "/api/inventory/devices": response({ detail }, 409) });
    render(<InventoryView />);

    expect(await screen.findByText(detail)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the Fleet page" })).toHaveAttribute("href", "#/scenarios/fleet");
  });

  it("before the first read, says when it's due in the page's own time", async () => {
    const detail = "msx hasn't kept the devices yet. The next read is due at 2026-10-28T15:01:51+00:00.";
    installApi({ "/api/inventory/devices": response({ detail }, 409) });
    render(<InventoryView />);

    const at = new Date("2026-10-28T15:01:51+00:00").toLocaleString();
    expect(await screen.findByText(`msx hasn't kept the devices yet. The next read is due at ${at}.`)).toBeInTheDocument();
    expect(screen.queryByText(/2026-10-28T15:01:51/)).not.toBeInTheDocument();
  });

  it("lists changes with each dataset's read, what changed, and a download per dataset", async () => {
    installApi({
      "/api/inventory/devices": response(devices),
      "/api/inventory/changes": response(changes),
      "/api/inventory/changes?dataset=devices": response({ ...changes, datasets: { devices: held }, filterable: devices.filterable }),
    });
    render(<InventoryView />);
    fireEvent.click(screen.getByRole("tab", { name: "Changes" }));

    expect(await screen.findByText("Compliance: Compliant → Noncompliant")).toBeInTheDocument();
    expect(screen.getByText(/last read failed/)).toBeInTheDocument();
    expect(screen.getByText(/not that nothing changed/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Download CSV" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Dataset"), { target: { value: "devices" } });

    const panel = screen.getByRole("tabpanel");
    expect(await within(panel).findByRole("link", { name: "Download CSV" })).toHaveAttribute(
      "href",
      "/api/inventory/changes.csv?dataset=devices",
    );
    expect(within(panel).getByLabelText("Column")).toBeInTheDocument();
  });
});
