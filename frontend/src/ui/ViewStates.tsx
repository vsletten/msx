import type { ReactNode } from "react";

import { Card } from "./Card";

export interface ViewHeaderProps {
  eyebrow: ReactNode;
  title: ReactNode;
  description: ReactNode;
  titleId: string;
  summary?: ReactNode;
}

export function ViewHeader({ eyebrow, title, description, titleId, summary }: ViewHeaderProps) {
  return (
    <header className="view-header">
      <p className="view-eyebrow">{eyebrow}</p>
      <h1 id={titleId}>{title}</h1>
      <p className="view-lede">{description}</p>
      {summary ? <div className="view-summary">{summary}</div> : null}
    </header>
  );
}

export function LoadingState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="view-state" aria-busy="true" role="status">
      <span className="spinner" aria-hidden="true" />
      <strong>{title}</strong>
      {children ? <span>{children}</span> : null}
    </div>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children: ReactNode;
  action: ReactNode;
}) {
  return (
    <Card className="view-state view-empty">
      <h2>{title}</h2>
      <span>{children}</span>
      <div className="view-state-action">{action}</div>
    </Card>
  );
}

export function sentenceCase(value: string): string {
  const words = value
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replaceAll("_", " ")
    .replaceAll("-", " ")
    .replace(/\s+/g, " ");
  if (!words) return "";
  return words.charAt(0).toUpperCase() + words.slice(1).toLowerCase();
}
