import type { ReactNode } from "react";

export interface FieldProps {
  label: ReactNode;
  /** The control: an <input>, <select> or <textarea>. The wrapping label associates it. */
  children: ReactNode;
  hint?: ReactNode;
  /** Validation message; marks the field invalid and is announced. */
  error?: ReactNode;
  className?: string;
}

export function Field({ label, children, hint, error, className }: FieldProps) {
  return (
    <label className={["field", error ? "invalid" : null, className].filter(Boolean).join(" ")}>
      <span className="field-label">{label}</span>
      {children}
      {hint ? <span className="field-hint">{hint}</span> : null}
      {error ? (
        <span className="field-error" role="alert">
          {error}
        </span>
      ) : null}
    </label>
  );
}
