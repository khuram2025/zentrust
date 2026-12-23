// The one list: sorted by any column, with the columns a person chooses, rows sized by the density setting, and
// a row that opens its details in the side panel. What someone picks is kept per list in this browser.
import { navigate, useLocation } from "./nav";
import { useTableView } from "./tableView";
import { KeyboardEvent, MouseEvent, ReactNode } from "react";
import { Search, Table, Toolbar } from "./ui";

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
/** Empty values last in either direction; numbers by size, text the way people order it (2 before 10). */
export function compare(a: Value, b: Value, dir: number) {
  const none = (v: Value) => v == null || v === "";
  if (none(a) || none(b)) return Number(none(a)) - Number(none(b));
  if (typeof a === "string" || typeof b === "string") return dir * String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
  return dir * (Number(a) - Number(b));
}

export function DataTable<T>({ id, label, columns, rows, rowKey, actions, open, onOpen, search, toolbar, rowClass, empty, pageSize }: {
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
  pageSize?: number;
}) {
  const { by, dir, shows, turn, tools, typed, type } = useTableView(id, label, columns);
  const shown = columns.filter(c => shows(c));
  const key = shown.find(c => c.id === by)?.sort;
  const searchText = search?.text ?? ((row: T) => columns.map(c => c.sort?.(row)).join(" "));
  const q = (search?.value ?? (id === "devices" ? "" : typed)).trim().toLowerCase();
  const found = q ? rows.filter(r => searchText(r).toLowerCase().includes(q)) : rows;
  const list = key ? [...found].sort((a, b) => compare(key(a), key(b), dir)) : found;

  const { params } = useLocation();
  const field = "list-" + id + "-page";
  const pages = pageSize ? Math.ceil(list.length / pageSize) : 1;
  const page = Math.max(1, Math.min(pages, Math.floor(Number(params.get(field))) || 1));
  const visible = pageSize ? list.slice((page - 1) * pageSize, page * pageSize) : list;
  const go = (n: number) => {
    const next = new URLSearchParams(params);
    if (n === 1) next.delete(field); else next.set(field, String(n));
    navigate(location.pathname + (next.size ? "?" + next : "") + location.hash);
  };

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
        {(search || (id !== "devices" && columns.some(c => c.sort))) && <Search label={search?.label ?? "Search " + label.toLowerCase()} value={search?.value ?? typed} onChange={search?.onChange ?? type} />}
        {toolbar}
        {tools}
        {pages > 1 && <nav aria-label={label + " pages"} className="row">
          <button type="button" className="ghost" disabled={page <= 1} onClick={() => go(page - 1)}>Previous</button>
          <span role="status">Page {page} of {pages} · {list.length} records</span>
          <button type="button" className="ghost" disabled={page >= pages} onClick={() => go(page + 1)}>Next</button>
        </nav>}
      </Toolbar>
      {list.length ? (
        <Table label={label}>
          <thead><tr>
            {shown.map((c) => (
              <th key={c.id} className={c.num ? "num" : undefined} aria-sort={c.sort && by === c.id ? dir > 0 ? "ascending" : "descending" : undefined}>
                {c.sort ? <button type="button" className="sort" onClick={() => turn(c)}>{c.label}<i aria-hidden="true">{by !== c.id ? "" : dir > 0 ? "↑" : "↓"}</i></button> : c.label}
              </th>
            ))}
            {actions && <th aria-label="Actions" />}
          </tr></thead>
          <tbody>{visible.map((r) => {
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
      ) : <p className="empty" role="status">{rows.length ? "Nothing matches. Clear the search or reset the view." : "No records yet."}</p>}
    </div>
  );
}
