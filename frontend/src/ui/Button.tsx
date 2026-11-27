import { useId, type ButtonHTMLAttributes } from "react";

export type ButtonVariant = "primary" | "secondary" | "outline" | "danger" | "ghost";
export type ButtonSize = "md" | "lg";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Shows a spinner, sets aria-busy and disables the button while true. */
  busy?: boolean;
  /**
   * Why the button is disabled. Rendered as a visible line next to the button
   * (and linked with aria-describedby) whenever the button is disabled, so a
   * disabled state never explains itself with a faded colour alone.
   */
  reason?: string;
}

export function buttonClassName(
  variant: ButtonVariant = "secondary",
  size: ButtonSize = "md",
  extra?: string,
): string {
  return ["btn", variant === "secondary" ? null : variant, size === "lg" ? "lg" : null, extra]
    .filter(Boolean)
    .join(" ");
}

export function Button({
  variant = "secondary",
  size = "md",
  busy = false,
  reason,
  className,
  disabled,
  children,
  type = "button",
  ...props
}: ButtonProps) {
  const reasonId = useId();
  const isDisabled = busy || Boolean(disabled);
  const showReason = Boolean(reason) && isDisabled;
  const describedBy = showReason
    ? [props["aria-describedby"], reasonId].filter(Boolean).join(" ")
    : props["aria-describedby"];
  const button = (
    <button
      {...props}
      type={type}
      className={buttonClassName(variant, size, className)}
      disabled={isDisabled}
      aria-busy={busy || undefined}
      aria-describedby={describedBy}
    >
      {busy ? <span className="spinner" aria-hidden="true" /> : null}
      {children}
    </button>
  );
  if (!showReason) return button;
  return (
    <>
      {button}
      <span className="btn-reason" id={reasonId}>
        {reason}
      </span>
    </>
  );
}
