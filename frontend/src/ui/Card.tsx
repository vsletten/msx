import { useRef, type KeyboardEvent, type ReactNode } from "react";

export interface CardProps {
  title?: ReactNode;
  /** Right-aligned header content (buttons, badges). */
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  as?: "section" | "article" | "aside" | "div";
  "aria-label"?: string;
}

export function Card({
  title,
  actions,
  children,
  className,
  as: Element = "section",
  "aria-label": ariaLabel,
}: CardProps) {
  return (
    <Element className={["card", className].filter(Boolean).join(" ")} aria-label={ariaLabel}>
      {title !== undefined || actions !== undefined ? (
        <header>
          {title !== undefined ? <h2>{title}</h2> : null}
          <span className="grow" />
          {actions}
        </header>
      ) : null}
      {children}
    </Element>
  );
}

export interface TabItem {
  id: string;
  label: ReactNode;
  /** Short count text shown in a chip after the label ("3 steps", "2 fired"). */
  count?: ReactNode;
}

export interface TabsProps {
  tabs: TabItem[];
  selected: string;
  onSelect: (id: string) => void;
  /** Prefix for tab and panel ids so several tab sets can share a page. */
  idBase: string;
  "aria-label"?: string;
}

export function tabId(idBase: string, id: string): string {
  return `${idBase}-tab-${id}`;
}

export function tabPanelId(idBase: string, id: string): string {
  return `${idBase}-panel-${id}`;
}

/** WAI-ARIA tabs: roving tabindex, Left/Right/Home/End move between tabs. */
export function Tabs({ tabs, selected, onSelect, idBase, "aria-label": ariaLabel }: TabsProps) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);

  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const last = tabs.length - 1;
    const next =
      event.key === "ArrowRight"
        ? index === last ? 0 : index + 1
        : event.key === "ArrowLeft"
          ? index === 0 ? last : index - 1
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? last
              : null;
    if (next === null) return;
    event.preventDefault();
    const tab = tabs[next];
    if (!tab) return;
    onSelect(tab.id);
    refs.current[next]?.focus();
  }

  return (
    <div className="tabs" role="tablist" aria-label={ariaLabel}>
      {tabs.map((tab, index) => {
        const isSelected = tab.id === selected;
        return (
          <button
            type="button"
            role="tab"
            key={tab.id}
            id={tabId(idBase, tab.id)}
            aria-selected={isSelected}
            aria-controls={tabPanelId(idBase, tab.id)}
            tabIndex={isSelected ? 0 : -1}
            ref={(node) => {
              refs.current[index] = node;
            }}
            onClick={() => onSelect(tab.id)}
            onKeyDown={(event) => onKeyDown(event, index)}
          >
            {tab.label}
            {tab.count !== undefined ? (
              <>
                {" "}
                <span className="count">{tab.count}</span>
              </>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export interface TabPanelProps {
  idBase: string;
  id: string;
  selected: string;
  children: ReactNode;
}

export function TabPanel({ idBase, id, selected, children }: TabPanelProps) {
  return (
    <div
      role="tabpanel"
      id={tabPanelId(idBase, id)}
      aria-labelledby={tabId(idBase, id)}
      hidden={id !== selected}
      tabIndex={0}
    >
      {id === selected ? children : null}
    </div>
  );
}
