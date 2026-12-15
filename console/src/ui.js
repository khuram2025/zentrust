import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useCallback, useEffect, useState } from "react";
export function useLoad(load, deps = []) {
    const [data, setData] = useState(null);
    const [error, setError] = useState(null);
    const reload = useCallback(() => {
        load()
            .then((d) => {
            setData(d);
            setError(null);
        })
            .catch((e) => setError(e.message));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, deps);
    useEffect(reload, [reload]);
    return { data, error, reload };
}
export function Err({ msg }) {
    return msg ? _jsx("div", { className: "error", role: "alert", children: msg }) : null;
}
export function Page({ title, actions, children }) {
    return (_jsxs("section", { className: "page", children: [_jsxs("header", { className: "page-head", children: [_jsx("h1", { children: title }), _jsx("div", { className: "actions", children: actions })] }), children] }));
}
export function Secret({ label, value, onDone }) {
    return (_jsxs("div", { className: "secret", children: [_jsxs("p", { children: [label, " It is shown only once."] }), _jsx("code", { className: "copy", children: value }), _jsxs("div", { className: "row", children: [_jsx("button", { onClick: () => navigator.clipboard?.writeText(value), children: "Copy" }), _jsx("button", { className: "ghost", onClick: onDone, children: "Done" })] })] }));
}
export function Badge({ kind, children }) {
    return _jsx("span", { className: `badge ${kind}`, children: children });
}
/** Runs an action, reporting failure to `setError` and calling `then` on success. */
export function act(setError, then) {
    return async (f) => {
        try {
            setError(null);
            await f();
            then?.();
        }
        catch (e) {
            setError(e.message);
        }
    };
}
export function splitList(s) {
    return s
        .split(/[,\s]+/)
        .map((x) => x.trim())
        .filter(Boolean);
}
