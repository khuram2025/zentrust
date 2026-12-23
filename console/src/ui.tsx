import { createContext, KeyboardEvent as KeyEvent, ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { Icon } from "./icons";
import { useLocation } from "./nav";

export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    load()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e: Error) => setError(e.message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(reload, [reload]);
  return { data, error, reload };
}

export function Err({ msg }: { msg: string | null }) {
  return msg ? <div className="error" role="alert">{msg}</div> : null;
}

/**
 * Where a page is shown. A section with tabs gives its title, description and tab bar, and the page
 * inside it adds its actions and content. Inside another page's tab (`embedded`), a page is only content.
 */
type Frame = { title?: string; description?: ReactNode; tabs?: ReactNode; tab?: string; embedded?: boolean };
const FrameContext = createContext<Frame | null>(null);
export function InFrame({ frame, children }: { frame: Frame; children: ReactNode }) {
  return <FrameContext.Provider value={frame}>{children}</FrameContext.Provider>;
}

/**
 * The one page layout: a header with the title, a one-line description and the primary actions on the right,
 * then the section's tabs, then the content. `filters` go in a column on the left, `panel` slides in on the right.
 */
export function Page({ title, description, actions, filters, panel, children }: {
  title: string; description?: ReactNode; actions?: ReactNode; filters?: ReactNode; panel?: ReactNode; children: ReactNode;
}) {
  const frame = useContext(FrameContext);
  // a sub-view of a tab (such as "Edit rule") names itself under the tab bar
  const sub = frame?.tab !== undefined && title !== frame.tab;
  if (frame?.embedded)
    return (
      <div className="embedded">
        {(sub || actions) && <header className="line">{sub ? <h2>{title}</h2> : <span />}<div className="actions">{actions}</div></header>}
        {filters && <div className="embedded-filters">{filters}</div>}
        {children}
        {panel}
      </div>
    );
  const heading = frame?.title ?? title;
  const line = description ?? frame?.description;
  return (
    <div className="view">
      {filters && <aside className="filters" aria-label="Filters">{filters}</aside>}
      <section className="page">
        <header className="page-head">
          <div className="page-title"><h1>{heading}</h1>{line && <p>{line}</p>}</div>
          <div className="actions">{actions}</div>
        </header>
        {frame?.tabs}
        {frame && sub && <h2 className="sub-title">{title}</h2>}
        {children}
      </section>
      {panel}
    </div>
  );
}

/**
 * The one tab bar. Tabs are buttons on the same page; the caller keeps the selected tab in the address.
 * Arrow keys move between tabs.
 */
export function Tabs({ label, tabs, current, select }: {
  label: string; tabs: [string, ReactNode][]; current: string; select: (id: string) => void;
}) {
  const key = (e: KeyEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const items = [...e.currentTarget.querySelectorAll<HTMLButtonElement>("button[role=tab]")];
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    if (at < 0) return;
    e.preventDefault();
    items[(at + (e.key === "ArrowRight" ? 1 : items.length - 1)) % items.length].focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={key}>
      {tabs.map(([id, text]) => (
        <button key={id} type="button" role="tab" aria-selected={current === id} onClick={() => current !== id && select(id)}>{text}</button>
      ))}
    </div>
  );
}

/** What an empty page is for, and the first thing to do on it. */
export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty-state" role="status">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
      {action && <div className="row">{action}</div>}
    </div>
  );
}

/** The row of search and filters above a list. */
export function Toolbar({ children }: { children: ReactNode }) {
  return <div className="toolbar">{children}</div>;
}

/** The one table: rows sized by the density setting; a wide table scrolls inside its own box, never the page. */
export function Table({ children, className, label }: { children: ReactNode; className?: string; label?: string }) {
  return <div className="table-wrap" tabIndex={label ? 0 : undefined} role={label ? "region" : undefined} aria-label={label}><table className={className} aria-label={label}>{children}</table></div>;
}

/** A small menu under its button: open until something outside it is clicked or focused, or Escape. */
export function useDropdown() {
  const [open, set] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) set(false); };
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      set(false);
      box.current?.querySelector<HTMLElement>("button[aria-expanded]")?.focus();
    };
    document.addEventListener("mousedown", away);
    document.addEventListener("focusin", away);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("focusin", away);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  return { open, set, box };
}

/** Rarely needed, consequential row actions, kept apart from everyday ones until asked for. */
export function RowMenu({ label, children }: { label: string; children: ReactNode }) {
  const { open, set, box } = useDropdown();
  return (
    <div className="row-menu" ref={box}>
      <button type="button" className="ghost" aria-label={label} title={label} aria-expanded={open} onClick={() => set(!open)}>⋯</button>
      {open && <div className="row-menu-list" onClick={() => set(false)}>{children}</div>}
    </div>
  );
}

/**
 * Scrolls to the part of a page that the address names (`?section=`), by its id, once `ready` says it is there.
 * What loads above moves the part down: it is followed for a few seconds, or until the person takes over.
 */
export function useSection(ready: unknown = true) {
  const part = useLocation().params.get("section");
  useEffect(() => {
    const el = part ? document.getElementById(part) : null;
    if (!el?.closest("main")) return;
    const over = new AbortController();
    const seen = new ResizeObserver(() => el.scrollIntoView({ block: "start" }));
    [...(el.parentElement?.children ?? [])].forEach((x) => seen.observe(x));
    const stop = () => { seen.disconnect(); over.abort(); };
    for (const kind of ["wheel", "pointerdown", "keydown"]) window.addEventListener(kind, stop, { signal: over.signal, passive: true });
    const timer = window.setTimeout(stop, 4000);
    return () => { window.clearTimeout(timer); stop(); };
  }, [part, !!ready]);
}

/** Row density, kept per browser: compact unless the person chose comfortable. */
const DENSITY = "zt-density";
export type Density = "compact" | "comfortable";
export function useDensity(): [Density, (d: Density) => void] {
  const [d, set] = useState<Density>(() => (localStorage.getItem(DENSITY) === "comfortable" ? "comfortable" : "compact"));
  useEffect(() => { document.documentElement.dataset.density = d; }, [d]);
  return [d, (next) => { localStorage.setItem(DENSITY, next); set(next); }];
}

/** Details of the selected row, over the right edge of the page. Escape closes it. */
export function Panel({ title, sub, onClose, children }: { title: string; sub?: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    // Escape answers an open question or menu first; seen on the way down, before that has closed
    const key = (e: KeyboardEvent) => e.key === "Escape" && !document.querySelector('dialog[open], .panel [aria-expanded="true"]') && onClose();
    window.addEventListener("keydown", key, true);
    return () => window.removeEventListener("keydown", key, true);
  }, [onClose]);
  return (
    <aside className="panel" aria-label={title}>
      <header>
        <b>{title}</b>
        {sub}
        <button className="x" aria-label="Close" title="Close" onClick={onClose}><Icon name="close" size={16} /></button>
      </header>
      {children}
    </aside>
  );
}

export function Search({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <div className="search">
      <Icon name="search" size={16} />
      <input type="search" aria-label={label} placeholder={label} value={value} onChange={(e) => onChange(e.target.value)} />
    </div>
  );
}

/** One group of filters. Nothing ticked means no filter. */
export function FilterGroup({ title, options, picked, onChange }: {
  title: string; options: { id: string; label: string; count: number }[]; picked: string[]; onChange: (p: string[]) => void;
}) {
  return (
    <fieldset className="filter">
      <legend>{title}</legend>
      {options.map((o) => (
        <label key={o.id} className="check">
          <input type="checkbox" checked={picked.includes(o.id)} onChange={(e) => onChange(e.target.checked ? [...picked, o.id] : picked.filter((x) => x !== o.id))} />
          {o.label} ({o.count})
        </label>
      ))}
    </fieldset>
  );
}

export function Secret({ label, value, onDone }: { label: string; value: string; onDone: () => void }) {
  return (
    <div className="secret">
      <p>{label} It is shown only once.</p>
      <code className="copy">{value}</code>
      <div className="row">
        <button onClick={() => navigator.clipboard?.writeText(value)}>Copy</button>
        <button className="ghost" onClick={onDone}>Done</button>
      </div>
    </div>
  );
}

export function Badge({ kind, children }: { kind: string; children: ReactNode }) {
  return <span className={`badge ${kind}`}>{children}</span>;
}

/** Runs an action, reporting failure to `setError` and calling `then` on success. */
export function act(setError: (e: string | null) => void, then?: (result: unknown) => void) {
  return async (f: () => Promise<unknown>) => {
    try {
      setError(null);
      const r = await f();
      then?.(r);
    } catch (e) {
      setError((e as Error).message);
    }
  };
}

export function splitList(s: string): string[] {
  return s
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** Whether an answer says the change waits for a second administrator. */
export function isPending(r: unknown): r is { pending: string; message: string } {
  return typeof r === "object" && r !== null && "pending" in r;
}

/** What a confirmation asks: `body` says what the action affects, `action` labels the button that goes ahead. */
export type Question = { title: string; body: ReactNode; action: string; danger?: boolean };
type Asking = Question & { done: (ok: boolean) => void };
let ask: ((q: Asking) => void) | null = null;

/**
 * Asks before a consequential action, in place of window.confirm. Resolves true only
 * when the person chooses the action; Cancel, Escape or a second question resolve false.
 */
export function confirmAction(q: Question): Promise<boolean> {
  return new Promise((done) => (ask ? ask({ ...q, done }) : done(false)));
}

/** The one confirmation dialog; mounted once next to the app. Focus stays inside and starts on Cancel. */
export function ConfirmHost() {
  const [q, setQ] = useState<Asking | null>(null);
  const current = useRef<Asking | null>(null);
  const box = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const finish = (ok: boolean) => {
    const c = current.current;
    current.current = null;
    setQ(null);
    c?.done(ok);
  };
  useEffect(() => {
    ask = (next) => {
      current.current?.done(false);
      current.current = next;
      setQ(next);
    };
    return () => { ask = null; };
  }, []);
  useEffect(() => {
    const d = box.current;
    if (!q || !d) return;
    const back = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!d.open) d.showModal();
    cancel.current?.focus();
    return () => {
      if (d.open) d.close();
      back?.focus();
    };
  }, [q]);
  const key = (e: KeyEvent<HTMLDialogElement>) => {
    if (e.key === "Escape") {
      // handled here so an open side panel underneath does not also close
      e.preventDefault();
      e.stopPropagation();
      finish(false);
    } else if (e.key === "Tab") {
      const items = [...e.currentTarget.querySelectorAll<HTMLElement>("button:not(:disabled), [href], input, select, textarea")];
      const first = items[0], last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
    }
  };
  if (!q) return null;
  return (
    <dialog ref={box} className="modal" aria-labelledby="confirm-title" aria-describedby="confirm-body"
      onKeyDown={key} onCancel={(e) => { e.preventDefault(); finish(false); }}>
      <h2 id="confirm-title">{q.title}</h2>
      <div id="confirm-body">{q.body}</div>
      <div className="row">
        <button ref={cancel} type="button" className="ghost" onClick={() => finish(false)}>Cancel</button>
        <button type="button" className={q.danger ? "danger" : undefined} onClick={() => finish(true)}>{q.action}</button>
      </div>
    </dialog>
  );
}

export function PendingNote({ show }: { show: boolean }) {
  return show ? (
    <div className="ok">Sent to a second administrator for approval. It applies once approved under Pending changes.</div>
  ) : null;
}
