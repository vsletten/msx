import type { ReactNode } from "react";

export interface EssentialItem {
  term: ReactNode;
  detail: ReactNode;
}

export interface EssentialsProps {
  /** One to three definition lists; each renders as a column on wide screens. */
  groups: EssentialItem[][];
  "aria-label"?: string;
}

export function Essentials({ groups, "aria-label": ariaLabel = "Essentials" }: EssentialsProps) {
  return (
    <div className="essentials" role="group" aria-label={ariaLabel}>
      {groups.map((items, groupIndex) => (
        <dl key={groupIndex}>
          {items.map((item, itemIndex) => (
            <EssentialRow key={itemIndex} item={item} />
          ))}
        </dl>
      ))}
    </div>
  );
}

function EssentialRow({ item }: { item: EssentialItem }) {
  return (
    <>
      <dt>{item.term}</dt>
      <dd>{item.detail}</dd>
    </>
  );
}
