// The one list: sorted by any column, with the columns a person chooses, rows sized by the density setting, and
// a row that opens its details in the side panel. What someone picks is kept per list in this browser.
import { KeyboardEvent, MouseEvent, ReactNode, useState } from "react";
import { Search, Table, Toolbar, useDropdown } from "./ui";

type Value = string | number | boolean | null | undefined;
export type Column<T> = {
  id: string;
  /** The heading; also its name in the column chooser. */
  label: string;
  cell: (row: T) => ReactNode;
  /** What the column sorts by; a column without it does not sort. */
  sort?: (row: T) => Value;
  /** Always shown, and not offered in the chooser. */
  fixed?: boolean;
  /** Hidden until chosen. */
  off?: boolean;
  num?: boolean;
};
type Saved = { on?: string[]; off?: string[]; sort?: [string, number] | null };

const KEY = "zt-list:";
function read(id: string): Saved {
  try { return JSON.parse(localStorage.getItem(KEY + id) ?? "{}") ?? {}; } catch { return {}; }
}

/** Empty values last in either direction; numbers by size, text the way people order it (2 before 10). */
function compare(a: Value, b: Value, dir: number) {
  const none = (v: Value) => v == null || v === "";
  if (none(a) || none(b)) return Number(none(a)) - Number(none(b));
  if (typeof a === "string" || typeof b === "string") return dir * String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
  return dir * (Number(a) - Number(b));
}

export function DataTable<T>({ id, label, columns, rows, rowKey, actions, open, onOpen, search, toolbar, rowClass, empty }: {
  /** Names the list in this browser's storage. */
  id: string;
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  actions?: (row: T) => ReactNode;
  /** The row whose details are open, and how to open one. */
  open?: string | null;
  onOpen?: (row: T) => void;
  search?: { label: string; text: (row: T) => string; value?: string; onChange?: (v: string) => void };
  toolbar?: ReactNode;
  rowClass?: (row: T) => string | undefined;
  /** Shown in place of the list while there is nothing to list. */
  empty?: ReactNode;
}) {
  const [saved, setSaved] = useState(() => read(id));
  const [typed, type] = useState("");
  const chooser = useDropdown();
  const save = (s: Saved) => { localStorage.setItem(KEY + id, JSON.stringify(s)); setSaved(s); };
  const shows = (c: Column<T>) => c.fixed || (c.off ? !!saved.on?.includes(c.id) : !saved.off?.includes(c.id));
  const shown = columns.filter(shows);
  const optional = columns.filter((c) => !c.fixed);
  const toggle = (c: Column<T>) => {
    const list = c.off ? "on" : "off", now = saved[list] ?? [];
    save({ ...saved, [list]: now.includes(c.id) ? now.filter((x) => x !== c.id) : [...now, c.id] });
  };
  const [by, dir] = saved.sort ?? [null, 1];
  const key = shown.find((c) => c.id === by)?.sort;
  // one way, then the other, then back to the order the page gives
  const turn = (c: Column<T>) => save({ ...saved, sort: by !== c.id ? [c.id, 1] : dir > 0 ? [c.id, -1] : null });

  const q = (search?.value ?? typed).trim().toLowerCase();
  const found = search && q ? rows.filter((r) => search.text(r).toLowerCase().includes(q)) : rows;
  const list = key ? [...found].sort((a, b) => compare(key(a), key(b), dir)) : found;

  const act = (r: T) => (e: MouseEvent<HTMLTableRowElement> | KeyboardEvent<HTMLTableRowElement>) => {
    if ("key" in e) {
      if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
      e.preventDefault();
    } else if ((e.target as Element).closest("a, button, input, select, textarea, label, summary, .row-menu") || getSelection()?.toString()) return;
    onOpen?.(r);
  };
  if (!rows.length && empty) return <>{toolbar && <Toolbar>{toolbar}</Toolbar>}{empty}</>;
  return (
    <div className="list" aria-label={label}>
      <Toolbar>
        {search && <Search label={search.label} value={search.value ?? typed} onChange={search.onChange ?? type} />}
        {toolbar}
        {!!optional.length && <div className="dropdown" ref={chooser.box}>
          <button type="button" className="ghost" aria-expanded={chooser.open} aria-label={"Columns of " + label.toLowerCase()} onClick={() => chooser.set(!chooser.open)}>Columns</button>
          {chooser.open && <fieldset className="dropdown-list">
            <legend>Columns</legend>
            {optional.map((c) => <label key={c.id} className="check"><input type="checkbox" checked={shows(c)} onChange={() => toggle(c)} />{c.label}</label>)}
            {!!(saved.on?.length || saved.off?.length || saved.sort) && <button type="button" className="link" onClick={() => save({})}>Back to the usual</button>}
          </fieldset>}
        </div>}
      </Toolbar>
      {list.length ? (
        <Table>
          <thead><tr>
            {shown.map((c) => (
              <th key={c.id} className={c.num ? "num" : undefined} aria-sort={c.sort && (by !== c.id ? "none" : dir > 0 ? "ascending" : "descending")}>
                {c.sort ? <button type="button" className="sort" onClick={() => turn(c)}>{c.label}<i aria-hidden="true">{by !== c.id ? "" : dir > 0 ? "↑" : "↓"}</i></button> : c.label}
              </th>
            ))}
            {actions && <th aria-label="Actions" />}
          </tr></thead>
          <tbody>{list.map((r) => {
            const k = rowKey(r);
            return (
              <tr key={k} className={[open === k && "on", onOpen && "opens", rowClass?.(r)].filter(Boolean).join(" ") || undefined}
                {...(onOpen ? { tabIndex: 0, onClick: act(r), onKeyDown: act(r) } : {})}>
                {shown.map((c) => <td key={c.id} className={c.num ? "num" : undefined}>{c.cell(r)}</td>)}
                {actions && <td className="row-actions">{actions(r)}</td>}
              </tr>
            );
          })}</tbody>
        </Table>
      ) : <p className="empty">Nothing matches.</p>}
    </div>
  );
}
