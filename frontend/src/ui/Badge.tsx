import type { ReactNode } from "react";

export type BadgeVariant = "neutral" | "recommended" | "info" | "success" | "warning" | "error";

/** Design class for each variant (`.tag.*` in ui.css). */
const variantClass: Record<BadgeVariant, string> = {
  neutral: "idle",
  recommended: "rec",
  info: "info",
  success: "ok",
  warning: "warn",
  error: "crit",
};

export interface BadgeProps {
  variant?: BadgeVariant;
  /** The label is required: state is never carried by colour alone. */
  children: ReactNode;
  title?: string;
  className?: string;
}

export function Badge({ variant = "neutral", children, title, className }: BadgeProps) {
  return (
    <span
      className={["tag", variantClass[variant], className].filter(Boolean).join(" ")}
      title={title}
    >
      {children}
    </span>
  );
}
