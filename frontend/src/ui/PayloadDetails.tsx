import type { ReactNode } from "react";

export interface PayloadDetailsProps {
  /** HTTP method, or any short verb label ("Evidence"). */
  method: string;
  /** Request path or URL; omitted for non-request payloads. */
  path?: string;
  /** One-line hint after the path ("rendered by dry run · nothing sent"). */
  hint?: ReactNode;
  payload: unknown;
  open?: boolean;
}

export function formatPayload(payload: unknown): string {
  if (typeof payload === "string") return payload;
  return JSON.stringify(payload, null, 2);
}

/** Collapsed by default: raw JSON is never the first thing on screen. */
export function PayloadDetails({ method, path, hint, payload, open = false }: PayloadDetailsProps) {
  return (
    <details className="payload" open={open}>
      <summary>
        <span className="verb">{method}</span>
        {path ? <code>{path}</code> : null}
        {hint ? <span className="hint">{hint}</span> : null}
      </summary>
      <pre>{formatPayload(payload)}</pre>
    </details>
  );
}
