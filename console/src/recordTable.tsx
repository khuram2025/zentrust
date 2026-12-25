import { Children, cloneElement, Fragment, isValidElement, ReactElement, ReactNode } from "react";
import { Search, Toolbar } from "./ui";
import { compare } from "./table";
import { useTableView } from "./tableView";

type Cell = ReactElement<{ children?: ReactNode; className?: string; title?: string; colSpan?: number; "data-sort"?: string | number; "aria-label"?: string; "aria-checked"?: boolean }>;
function elements(nodes: ReactNode): Cell[] {
  return Children.toArray(nodes).flatMap(n => !isValidElement<Cell["props"]>(n) ? [] : n.type === Fragment ? elements(n.props.children).map(child => cloneElement(child, { key: n.key + "/" + child.key })) : [n]);
}

// Only displayed labels are searchable. Never serialize row objects, input values or handlers.
function text(node: ReactNode): string {
  if (typeof node === "number" || typeof node === "string") return String(node);
  if (Array.isArray(node)) return node.map(text).filter(Boolean).join(" ");
  if (!isValidElement<Cell["props"]>(node)) return "";
  if (node.props["aria-checked"] != null) return node.props["aria-checked"] ? "Enabled" : "Disabled";
  return text(node.props.children);
}

/** Flat record tables whose cells contain rich JSX, inline editors and row actions.
 * Group detail rows with their parent and preserve original keys and callbacks.
 * Sorting only permutes this rendered copy. A built-in policy stays pinned. */
export function RecordTable({ id, label, children, className, external, filters = [], empty = "No records yet." }: {
  id: string; label: string; children: ReactNode; className?: string;
  external?: boolean; filters?: string[]; empty?: string;
}) {
  const [head, body] = elements(children);
  const headers = elements(elements(head?.props.children)[0]?.props.children);
  const columns = headers.map((h, i) => {
    const title = text(h.props.children).trim();
    const action = !title || /^(manage|actions?)$/i.test(title) && i === headers.length - 1;
    return { label: title || "Actions", id: title.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "actions", fixed: !i || action, action, i, h };
  });
  const { by, dir, shows, turn, tools, typed, type } = useTableView(id, label, columns, filters);
  const shown = columns.filter(c => shows(c));
  const sort = shown.find(c => c.id === by && !c.action);
  const groups: { row: Cell; cells: Cell[]; details: Cell[]; pinned: boolean; key: string; values: (string | number)[] }[] = [];
  for (const row of elements(body?.props.children)) {
    const cells = elements(row.props.children);
    const previous = groups.at(-1);
    if (previous && cells.length === 1 && cells[0].props.colSpan) {
      previous.details.push(row);
      continue;
    }
    const values = cells.map(cell => cell.props["data-sort"] ?? text(cell.props.children));
    groups.push({ row, cells, details: [], pinned: row.props.className === "builtin", key: String(row.key ?? groups.length), values });
  }
  const q = external ? "" : typed.trim().toLowerCase();
  const found = groups.filter(g => g.pinned || !q || columns.some(c =>
    !c.action && (String(g.values[c.i]) + " " + text(g.cells[c.i])).toLowerCase().includes(q)));
  if (sort) found.sort((a, b) => Number(b.pinned) - Number(a.pinned) || compare(a.values[sort.i], b.values[sort.i], dir));
  return <div className="list record-list">
    <Toolbar>
      {!external && <Search label={"Search " + label.toLowerCase()} value={typed} onChange={type} />}
      {tools}
      {q && <span className="small muted" role="status">{found.length} of {groups.length}</span>}
    </Toolbar>
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      <table className={className} aria-label={label}>
        <thead><tr>{shown.map(c => <th key={c.id} scope="col" title={c.h.props.title} className={c.h.props.className}
          aria-sort={sort === c ? dir > 0 ? "ascending" : "descending" : undefined}
          aria-label={c.action ? c.label : undefined}>
          {c.action ? c.h.props.children : <button type="button" className="sort" onClick={() => turn(c)}>
            {c.label}<i aria-hidden="true">{sort !== c ? "" : dir > 0 ? "↑" : "↓"}</i>
          </button>}
        </th>)}</tr></thead>
        <tbody>{found.map(g => <Fragment key={g.key}>
          {cloneElement(g.row, {}, shown.map(c => g.cells[c.i] && cloneElement(g.cells[c.i], { key: c.id })))}
          {g.details.map(d => cloneElement(d, {}, elements(d.props.children).map(td => cloneElement(td, { colSpan: shown.length }))))}
        </Fragment>)}</tbody>
      </table>
    </div>
    {!found.length && (q || empty) && <p className="empty" role="status">{q ? "Nothing matches. Clear the search or reset the view." : empty}</p>}
  </div>;
}
