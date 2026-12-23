import { useState } from "react";
import { navigate, useLocation } from "./nav";
import { useDropdown } from "./ui";

type Saved = { on?: string[]; off?: string[]; sort?: [string, number] | null };
export type Choice = { id: string; label: string; fixed?: boolean; off?: boolean };
const key = "zt-list:";

function read(id: string): Saved {
  try {
    const value = JSON.parse(localStorage.getItem(key + id) ?? "{}");
    const strings = (v: unknown) => Array.isArray(v) ? v.filter(x => typeof x === "string") : [];
    const sort = value.sort;
    return { on: strings(value.on), off: strings(value.off),
      sort: Array.isArray(sort) && typeof sort[0] === "string" && [1, -1].includes(sort[1]) ? [sort[0],sort[1]] : null };
  } catch { return {}; }
}

/** Search stays in the URL. Local preferences are only written by an explicit choice.
 * A shared URL wins over local ordering and visibility without overwriting either. */
export function useTableView(id: string, label: string, columns: Choice[], extraFilters: string[] = []) {
  const { params } = useLocation();
  const [stored, setStored] = useState(() => ({ id, value: read(id) }));
  const local = stored.id === id ? stored.value : read(id);
  const field = "list-" + id;
  const search = field + "-q";
  const typed = params.get(search) ?? "";
  const raw = params.get(field);
  const [order, ...hidden] = raw?.split(",") ?? [];
  const saved: Saved = raw == null ? local : {
    sort: order && order !== "_" ? [order.replace(/^-/, ""), order.startsWith("-") ? -1 : 1] : null,
    off: hidden, on: columns.filter(c => c.off && !hidden.includes(c.id)).map(c => c.id)
  };
  const write = (fields: Record<string, string>) => {
    const next = new URLSearchParams(location.search);
    for (const [k, v] of Object.entries(fields)) v ? next.set(k, v) : next.delete(k);
    navigate(location.pathname + (next.size ? "?" + next : "") + location.hash, true);
  };
  const fixed = (c: Choice) => c.fixed || (columns[0] === c && !columns.some(x => x.fixed));
  const shows = (c: Choice, state = saved) => fixed(c) || (c.off ? !!state.on?.includes(c.id) : !state.off?.includes(c.id));
  const shown = columns.filter(c => shows(c));
  const optional = columns.filter(c => !fixed(c));
  const encode = (state: Saved) => {
    const sort = state.sort ? (state.sort[1] < 0 ? "-" : "") + state.sort[0] : "_";
    return [sort, ...columns.filter(c => !shows(c, state)).map(c => c.id)].join(",");
  };
  const save = (s: Saved, reset = false) => {
    setStored({ id, value: s });
    try {
      if (reset) localStorage.removeItem(key + id);
      else localStorage.setItem(key + id, JSON.stringify(s));
    } catch { /* The URL also works in browsers with storage disabled. */ }
    const view = encode(s);
    write(reset ? Object.fromEntries([search, field, field + "-page", ...extraFilters].map(k => [k, ""])) : { [field]: view, [field + "-page"]: "" });
  };
  const [by, dir] = saved.sort ?? [null, 1];
  const turn = (c: Choice) => save({ ...saved, sort: by !== c.id ? [c.id, 1] : dir > 0 ? [c.id, -1] : null });
  const toggle = (c: Choice) => {
    const list = c.off ? "on" : "off", now = saved[list] ?? [];
    save({ ...saved, sort: by === c.id ? null : saved.sort, [list]: now.includes(c.id) ? now.filter(x => x !== c.id) : [...now, c.id] });
  };
  const chooser = useDropdown();
  const active = !!(raw || typed || params.has(field + "-page") || saved.on?.length || saved.off?.length || saved.sort || extraFilters.some(k => params.has(k)));
  const tools = <>
    {!!optional.length && <div className="dropdown" ref={chooser.box}>
      <button type="button" className="ghost" aria-expanded={chooser.open} aria-label={"Columns of " + label.toLowerCase()} onClick={() => chooser.set(!chooser.open)}>Columns</button>
      {chooser.open && <fieldset className="dropdown-list">
        <legend>Columns</legend>
        {optional.map(c => <label key={c.id} className="check"><input type="checkbox" checked={shows(c)} disabled={shown.length === 1 && shows(c)} onChange={() => toggle(c)} />{c.label}</label>)}
      </fieldset>}
    </div>}
    {active && <button type="button" className="ghost" aria-label={"Reset " + label.toLowerCase() + " view"} onClick={() => save({}, true)}>Reset view</button>}
  </>;
  return { by, dir, shows, turn, tools, typed, type: (v: string) => write({ [search]: v, [field]: raw ?? (v ? encode(saved) : ""), [field + "-page"]: "" }) };
}
