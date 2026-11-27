import type { ReactNode } from "react";

export interface SummaryItem {
  term: ReactNode;
  detail: ReactNode;
}

/** GOV.UK summary-list shape: key/value rows inside a step card. */
export function SummaryList({ items }: { items: SummaryItem[] }) {
  return (
    <dl className="slist">
      {items.map((item, index) => (
        <SummaryRow key={index} item={item} />
      ))}
    </dl>
  );
}

function SummaryRow({ item }: { item: SummaryItem }) {
  return (
    <>
      <dt>{item.term}</dt>
      <dd>{item.detail}</dd>
    </>
  );
}
