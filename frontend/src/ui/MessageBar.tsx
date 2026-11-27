import type { ReactNode } from "react";

export type MessageBarVariant = "success" | "error" | "warning" | "info";

const presentation: Record<MessageBarVariant, { className: string; icon: string; label: string }> = {
  success: { className: "ok", icon: "✓", label: "Success" },
  error: { className: "crit", icon: "×", label: "Error" },
  warning: { className: "warn", icon: "!", label: "Warning" },
  info: { className: "info", icon: "i", label: "Information" },
};

export interface MessageBarProps {
  variant: MessageBarVariant;
  /** Bold lead-in ("Verified.", "Request blocked."). */
  title?: ReactNode;
  children?: ReactNode;
  /** Warning and error bars carry an action (a button) or a reason in the text. */
  action?: ReactNode;
  className?: string;
}

export function MessageBar({ variant, title, children, action, className }: MessageBarProps) {
  const { className: variantClass, icon, label } = presentation[variant];
  const urgent = variant === "error" || variant === "warning";
  return (
    <div
      className={["msgbar", variantClass, className].filter(Boolean).join(" ")}
      role={urgent ? "alert" : "status"}
    >
      <span className="ic" aria-hidden="true">
        {icon}
      </span>
      <span className="sr-only">{label}: </span>
      <div className="body">
        <span>
          {title ? <b>{title}</b> : null}
          {title && children ? " " : null}
          {children}
        </span>
        {action ? <span className="action">{action}</span> : null}
      </div>
    </div>
  );
}
