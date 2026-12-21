import { KeyboardEvent as KeyEvent, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "./icons";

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

/** A page; `filters` go in a column on the left, `panel` slides in on the right. */
export function Page({ title, actions, filters, panel, children }: {
  title: string; actions?: ReactNode; filters?: ReactNode; panel?: ReactNode; children: ReactNode;
}) {
  return (
    <div className="view">
      {filters && <aside className="filters" aria-label="Filters">{filters}</aside>}
      <section className="page">
        <header className="page-head">
          <h1>{title}</h1>
          <div className="actions">{actions}</div>
        </header>
        {children}
      </section>
      {panel}
    </div>
  );
}

/** Details of the selected row, over the right edge of the page. Escape closes it. */
export function Panel({ title, sub, onClose, children }: { title: string; sub?: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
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
    <dialog ref={box} className="confirm" aria-labelledby="confirm-title" aria-describedby="confirm-body"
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
