import type { ReactNode } from "react";

export interface RungOptionProps {
  /** Radio group name shared by the rungs of one decision. */
  name: string;
  value: string;
  title: ReactNode;
  /** One line: why this rung applies, or why it is unavailable. */
  reason: ReactNode;
  checked: boolean;
  /** False renders the rung `off`: disabled, with its reason still visible. */
  available?: boolean;
  disabled?: boolean;
  onSelect: (value: string) => void;
}

export function RungOption({
  name,
  value,
  title,
  reason,
  checked,
  available = true,
  disabled = false,
  onSelect,
}: RungOptionProps) {
  const state = !available ? "off" : checked ? "on" : null;
  return (
    <label className={["rung", state].filter(Boolean).join(" ")}>
      <input
        type="radio"
        name={name}
        value={value}
        checked={checked}
        disabled={!available || disabled}
        onChange={() => onSelect(value)}
      />
      <span>
        <b>{title}</b>
        <small>{reason}</small>
      </span>
    </label>
  );
}

export interface RungGroupProps {
  legend: ReactNode;
  children: ReactNode;
}

export function RungGroup({ legend, children }: RungGroupProps) {
  return (
    <fieldset className="rungs">
      <legend>{legend}</legend>
      {children}
    </fieldset>
  );
}
