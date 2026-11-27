/*
 * Composite trust surfaces shared by the views, built on the ui/ primitives; the
 * LifecycleRail / ErrorNotice / LoadingButton exports stay as thin wrappers so
 * existing views compile unchanged until they move onto ui/ directly.
 */
import type { ButtonHTMLAttributes } from "react";

import type { Finding, PlanStatus, PlanTransition, Receipt } from "./types";
import {
  Badge,
  Button,
  FindingBadge,
  MessageBar,
  PayloadDetails,
  StageRail,
  planStatusPresentation,
  type ButtonVariant,
} from "./ui";

export { lifecycleStages } from "./ui";

export function ReceiptCard({ receipt }: { receipt: Receipt }) {
  const sourceLabel = receipt.source.replace(
    /^https:\/\/learn\.microsoft\.com/,
    "learn.microsoft.com",
  );

  return (
    <div className="receipt">
      <p className="claim">{receipt.claim}</p>
      <span className="call mono">
        {receipt.call.method} {receipt.call.url}
      </span>
      {receipt.kept ? (
        <span className="kept">
          {`From the ${receipt.kept.dataset} msx's inventory sync kept: asked ${new Date(receipt.kept.produced_at).toLocaleString()}, read ${new Date(receipt.kept.read_at).toLocaleString()}.`}
        </span>
      ) : null}
      <span className="source">
        Documented at{" "}
        <a className="mono" href={receipt.source} target="_blank" rel="noreferrer noopener">
          {sourceLabel}
        </a>
      </span>
      <PayloadDetails method="Evidence" hint="what the read returned" payload={receipt.evidence} />
    </div>
  );
}

export function Findings({ findings }: { findings: Finding[] }) {
  return (
    <div className="card">
      {findings.map((finding, index) => (
        <article className="finding" key={`${finding.kind}-${index.toString()}`}>
          <h3>
            <FindingBadge kind={finding.kind} />
            {finding.summary}
          </h3>
          {finding.receipts.map((receipt, receiptIndex) => (
            <ReceiptCard
              key={`${receipt.call.method}-${receipt.call.url}-${receiptIndex.toString()}`}
              receipt={receipt}
            />
          ))}
        </article>
      ))}
    </div>
  );
}

export function LifecycleRail({
  status,
  transitions,
  createdAt,
}: {
  status: PlanStatus;
  transitions?: PlanTransition[];
  createdAt?: string;
}) {
  const terminal = status === "failed" || status === "rejected";
  const presentation = planStatusPresentation[status];
  return (
    <div className="lifecycle stack compact">
      <StageRail status={status} transitions={transitions} createdAt={createdAt} />
      {terminal ? (
        <p className="terminal-status" role="status" aria-label={`Plan terminal status: ${status}`}>
          <Badge variant={presentation.variant}>{presentation.label}</Badge>
        </p>
      ) : null}
    </div>
  );
}

export function ErrorNotice({ message }: { message: string }) {
  return (
    <MessageBar variant="error" title="Request blocked.">
      {message}
    </MessageBar>
  );
}

/**
 * Legacy call sites pass `className="btn"` for the primary action and
 * `className="btn ghost"` for a secondary one; map those onto Button variants.
 */
function legacyVariant(className: string | undefined): {
  variant: ButtonVariant;
  rest: string | undefined;
} {
  const classes = (className ?? "").split(/\s+/).filter(Boolean);
  const variant: ButtonVariant = classes.includes("ghost") ? "secondary" : "primary";
  const rest = classes.filter((name) => name !== "btn" && name !== "ghost").join(" ");
  return { variant, rest: rest || undefined };
}

export function LoadingButton({
  busy,
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { busy: boolean }) {
  const { variant, rest } = legacyVariant(className);
  return <Button {...props} variant={variant} className={rest} busy={busy} />;
}
