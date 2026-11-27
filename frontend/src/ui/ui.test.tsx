import { fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import type { PlanStatus, PlanTransition } from "../types";
import {
  Badge,
  Button,
  Card,
  DecisionBadge,
  DesiredVsLive,
  Essentials,
  Field,
  MessageBar,
  PayloadDetails,
  PlanStatusBadge,
  RungGroup,
  RungOption,
  StageRail,
  SummaryList,
  TabPanel,
  Tabs,
  planStatusPresentation,
  type BadgeVariant,
  type ButtonVariant,
  type MessageBarVariant,
} from ".";

describe("Button", () => {
  it.each([
    ["primary", "btn primary"],
    ["secondary", "btn"],
    ["outline", "btn outline"],
    ["danger", "btn danger"],
    ["ghost", "btn ghost"],
  ] as [ButtonVariant, string][])("renders the %s variant with the design classes", (variant, classes) => {
    render(<Button variant={variant}>Act</Button>);

    const button = screen.getByRole("button", { name: "Act" });
    expect(button.className).toBe(classes);
    expect(button).toHaveAttribute("type", "button");
  });

  it("renders the large size", () => {
    render(
      <Button variant="primary" size="lg">
        Execute 3 approved writes
      </Button>,
    );

    expect(screen.getByRole("button")).toHaveClass("btn", "primary", "lg");
  });

  it("shows a spinner, disables and marks busy while busy", () => {
    const onClick = vi.fn();
    const { container } = render(
      <Button busy onClick={onClick}>
        Approve
      </Button>,
    );

    const button = screen.getByRole("button", { name: "Approve" });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("aria-busy", "true");
    expect(container.querySelector(".spinner")).toHaveAttribute("aria-hidden", "true");
    fireEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it("pairs a disabled state with its visible reason", () => {
    render(
      <Button disabled reason="Approve the plan before executing it.">
        Execute
      </Button>,
    );

    const button = screen.getByRole("button", { name: "Execute" });
    expect(button).toBeDisabled();
    expect(screen.getByText("Approve the plan before executing it.")).toBeVisible();
    expect(button).toHaveAccessibleDescription("Approve the plan before executing it.");
  });

  it("hides the reason while the button is enabled", () => {
    render(<Button reason="Approve the plan before executing it.">Execute</Button>);

    expect(screen.queryByText("Approve the plan before executing it.")).toBeNull();
    expect(screen.getByRole("button")).not.toHaveAttribute("aria-describedby");
  });

  it("shows the reason while the button is busy", () => {
    render(
      <Button busy reason="Working on it.">
        Execute
      </Button>,
    );

    const button = screen.getByRole("button", { name: "Execute" });
    expect(button).toBeDisabled();
    expect(screen.getByText("Working on it.")).toBeVisible();
    expect(button).toHaveAccessibleDescription("Working on it.");
  });

  it("keeps a caller-supplied aria-describedby alongside the reason", () => {
    render(
      <Button disabled reason="Approve the plan before executing it." aria-describedby="hint">
        Execute
      </Button>,
    );

    const button = screen.getByRole("button", { name: "Execute" });
    const describedBy = button.getAttribute("aria-describedby") ?? "";
    expect(describedBy.split(" ")).toContain("hint");
    expect(describedBy.split(" ")).toHaveLength(2);
  });
});

describe("Badge", () => {
  it.each([
    ["neutral", "idle"],
    ["recommended", "rec"],
    ["info", "info"],
    ["success", "ok"],
    ["warning", "warn"],
    ["error", "crit"],
  ] as [BadgeVariant, string][])("renders the %s variant with its label", (variant, className) => {
    render(<Badge variant={variant}>Label for {variant}</Badge>);

    const badge = screen.getByText(`Label for ${variant}`);
    expect(badge).toHaveClass("tag", className);
    expect(badge).toHaveTextContent(/\S/);
  });

  it.each(Object.keys(planStatusPresentation) as PlanStatus[])(
    "always writes the %s plan status as sentence-case text",
    (status) => {
      const { container } = render(<PlanStatusBadge status={status} />);

      const label = planStatusPresentation[status].label;
      expect(container.textContent).toBe(label);
      expect(label[0]).toBe(label[0]?.toUpperCase());
      expect(label.slice(1)).toBe(label.slice(1).toLowerCase());
    },
  );

  it.each([
    ["expedite", "Recommended: expedite", "rec"],
    ["wait", "Recommended: wait", "idle"],
    ["block", "Blocked by policy", "warn"],
    ["hold", "Decision: hold", "idle"],
  ])("labels the %s decision", (decision, label, className) => {
    render(<DecisionBadge decision={decision} />);

    expect(screen.getByText(label)).toHaveClass("tag", className);
  });
});

describe("Card and Tabs", () => {
  function TabbedCard() {
    const [selected, setSelected] = useState("plan");
    return (
      <Card title="Plan detail" actions={<Button>Export record</Button>}>
        <Tabs
          idBase="t"
          aria-label="Plan sections"
          selected={selected}
          onSelect={setSelected}
          tabs={[
            { id: "plan", label: "Plan", count: "3 steps" },
            { id: "gates", label: "Gates", count: "2 fired" },
            { id: "history", label: "History" },
          ]}
        />
        <TabPanel idBase="t" id="plan" selected={selected}>
          Plan body
        </TabPanel>
        <TabPanel idBase="t" id="gates" selected={selected}>
          Gates body
        </TabPanel>
        <TabPanel idBase="t" id="history" selected={selected}>
          History body
        </TabPanel>
      </Card>
    );
  }

  it("renders a header with title and actions", () => {
    render(<TabbedCard />);

    expect(screen.getByRole("heading", { name: "Plan detail" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export record" })).toBeInTheDocument();
  });

  it("switches panels by click and by arrow keys", () => {
    render(<TabbedCard />);

    const planTab = screen.getByRole("tab", { name: "Plan 3 steps" });
    expect(planTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Plan body");

    fireEvent.click(screen.getByRole("tab", { name: "Gates 2 fired" }));
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Gates body");

    fireEvent.keyDown(screen.getByRole("tab", { name: "Gates 2 fired" }), { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "History" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: "History" })).toHaveFocus();

    fireEvent.keyDown(screen.getByRole("tab", { name: "History" }), { key: "ArrowRight" });
    expect(planTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveAccessibleName("Plan 3 steps");
  });

  it("renders without a header when there is no title or actions", () => {
    const { container } = render(<Card>Body</Card>);

    expect(container.querySelector("header")).toBeNull();
    expect(container.firstChild).toHaveClass("card");
  });
});

describe("Essentials", () => {
  it("renders one definition list per group", () => {
    const { container } = render(
      <Essentials
        groups={[
          [
            { term: "Decision", detail: "Expedite" },
            { term: "Trigger", detail: "CVE-2026-0001" },
          ],
          [{ term: "Policy", detail: "vuln-remediation" }],
        ]}
      />,
    );

    expect(container.querySelectorAll("dl")).toHaveLength(2);
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveClass("essentials");
    expect(screen.getByText("Trigger").tagName).toBe("DT");
    expect(screen.getByText("CVE-2026-0001").tagName).toBe("DD");
  });
});

describe("StageRail", () => {
  const transitions: PlanTransition[] = [
    { from_status: "proposed", to_status: "dry_run", at: "2026-09-24T22:42:05Z", actor: "agent", note: "" },
    { from_status: "dry_run", to_status: "approved", at: "2026-09-24T22:43:10Z", actor: "alex", note: "" },
  ];

  function stage(name: string) {
    const item = screen.getByText(name).closest("li");
    if (!item) throw new Error(`no stage ${name}`);
    return item;
  }

  it("marks reached stages done with actor, and the next stage current", () => {
    render(<StageRail status="approved" transitions={transitions} createdAt="2026-09-24T22:42:05Z" />);

    expect(stage("Proposed")).toHaveClass("done");
    expect(within(stage("Proposed")).getByText(/^agent · /)).toBeInTheDocument();
    expect(stage("Approved")).toHaveClass("done");
    expect(within(stage("Approved")).getByText(/^alex · /)).toBeInTheDocument();
    expect(stage("Executed")).toHaveClass("current");
    expect(stage("Executed")).toHaveAttribute("aria-current", "step");
    expect(within(stage("Executed")).getByText("ready to execute")).toBeInTheDocument();
    expect(within(stage("Verified")).getByText("re-reads tenant after execute")).toBeInTheDocument();
  });

  it("waits on a named human while awaiting approval", () => {
    render(<StageRail status="dry_run" transitions={transitions.slice(0, 1)} />);

    expect(stage("Dry run")).toHaveClass("done");
    expect(stage("Approved")).toHaveAttribute("aria-current", "step");
    expect(within(stage("Approved")).getByText("waiting for a named human")).toBeInTheDocument();
  });

  it("marks every stage done once verified, with no current stage", () => {
    const { container } = render(<StageRail status="verified" />);

    expect(container.querySelectorAll("li.done")).toHaveLength(5);
    expect(container.querySelector('[aria-current="step"]')).toBeNull();
  });

  it("freezes a rejected plan at the stage it left", () => {
    const rejected: PlanTransition[] = [
      ...transitions.slice(0, 1),
      { from_status: "dry_run", to_status: "rejected", at: "2026-09-24T22:44:00Z", actor: "alex", note: "reason: not now" },
    ];
    const { container } = render(<StageRail status="rejected" transitions={rejected} />);

    expect(container.querySelectorAll("li.done")).toHaveLength(2);
    expect(container.querySelector('[aria-current="step"]')).toBeNull();
    expect(within(stage("Approved")).getByText("not reached")).toBeInTheDocument();
  });
});

describe("SummaryList", () => {
  it("renders term and detail rows", () => {
    render(
      <SummaryList
        items={[
          { term: "Target", detail: "Entra ID · groups" },
          { term: "Undo", detail: "Delete the group." },
        ]}
      />,
    );

    expect(screen.getByText("Target").closest("dl")).toHaveClass("slist");
    expect(screen.getByText("Delete the group.").tagName).toBe("DD");
  });
});

describe("DesiredVsLive", () => {
  it("labels both cells so the tint is never the only signal", () => {
    const { container } = render(
      <DesiredVsLive live="No expedite profile" after="Expedite profile for 2026.10 B" />,
    );

    expect(container.querySelector(".live")).toHaveTextContent("Live nowNo expedite profile");
    expect(container.querySelector(".want")).toHaveTextContent(
      "After this stepExpedite profile for 2026.10 B",
    );
  });
});

describe("PayloadDetails", () => {
  it("renders the request line and keeps the payload collapsed", () => {
    const { container } = render(
      <PayloadDetails
        method="POST"
        path="/v1.0/groups"
        hint="rendered by dry run · nothing sent"
        payload={{ displayName: "ring" }}
      />,
    );

    const details = container.querySelector("details.payload");
    expect(details).not.toHaveAttribute("open");
    expect(screen.getByText("POST")).toHaveClass("verb");
    expect(screen.getByText("/v1.0/groups").tagName).toBe("CODE");
    expect(screen.getByText("rendered by dry run · nothing sent")).toHaveClass("hint");
    expect(container.querySelector("pre")?.textContent).toBe('{\n  "displayName": "ring"\n}');
  });
});

describe("MessageBar", () => {
  it.each([
    ["success", "ok", "status", "✓"],
    ["info", "info", "status", "i"],
    ["warning", "warn", "alert", "!"],
    ["error", "crit", "alert", "×"],
  ] as [MessageBarVariant, string, string, string][])(
    "renders the %s variant with an icon and text",
    (variant, className, role, icon) => {
      const { container } = render(
        <MessageBar variant={variant} title="Heads up.">
          Body text
        </MessageBar>,
      );

      const bar = screen.getByRole(role);
      expect(bar).toHaveClass("msgbar", className);
      expect(bar).toHaveTextContent("Heads up. Body text");
      expect(container.querySelector(".ic")).toHaveTextContent(icon);
    },
  );

  it("renders an action", () => {
    render(
      <MessageBar variant="error" title="Execution refused." action={<Button>Retry</Button>}>
        The plan changed since approval.
      </MessageBar>,
    );

    expect(within(screen.getByRole("alert")).getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

describe("Field", () => {
  it("labels its control and shows hints and errors", () => {
    render(
      <Field label="Approver" hint="Named human" error="An approver is required.">
        <input defaultValue="" />
      </Field>,
    );

    const input = screen.getByRole("textbox", { name: /Approver/ });
    expect(input.closest("label")).toHaveClass("field", "invalid");
    expect(screen.getByText("Named human")).toHaveClass("field-hint");
    expect(screen.getByRole("alert")).toHaveTextContent("An approver is required.");
  });

  it("passes the disabled state through to the control", () => {
    render(
      <Field label="Approver">
        <input disabled defaultValue="alex" />
      </Field>,
    );

    expect(screen.getByRole("textbox", { name: "Approver" })).toBeDisabled();
  });
});

describe("RungOption", () => {
  function Rungs() {
    const [rung, setRung] = useState("each");
    return (
      <RungGroup legend="Trust rung for this plan">
        <RungOption
          name="rung"
          value="each"
          title="Approve each"
          reason="You approve this plan only."
          checked={rung === "each"}
          onSelect={setRung}
        />
        <RungOption
          name="rung"
          value="class"
          title="Approve class"
          reason="Approves future plans of this class."
          checked={rung === "class"}
          onSelect={setRung}
        />
        <RungOption
          name="rung"
          value="notify"
          title="Notify window"
          reason="Unavailable: no standing grant for vuln-remediation/expedite."
          checked={false}
          available={false}
          onSelect={setRung}
        />
      </RungGroup>
    );
  }

  it("selects rungs and marks the chosen one on", () => {
    render(<Rungs />);

    const group = screen.getByRole("group", { name: "Trust rung for this plan" });
    const each = within(group).getByRole("radio", { name: /Approve each/ });
    expect(each).toBeChecked();
    expect(each.closest("label")).toHaveClass("rung", "on");

    fireEvent.click(within(group).getByRole("radio", { name: /Approve class/ }));
    expect(within(group).getByRole("radio", { name: /Approve class/ }).closest("label")).toHaveClass("on");
    expect(each.closest("label")).not.toHaveClass("on");
  });

  it("keeps an unavailable rung's reason visible and its radio disabled", () => {
    render(<Rungs />);

    const notify = screen.getByRole("radio", { name: /Notify window/ });
    expect(notify).toBeDisabled();
    expect(notify.closest("label")).toHaveClass("rung", "off");
    expect(screen.getByText(/Unavailable: no standing grant/)).toBeVisible();
  });
});
