import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, requestState, when } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";
export default function MyAccess() {
    const options = useLoad(() => api.get("/me/requestable"));
    const mine = useLoad(() => api.get("/me/requests"));
    const [err, setErr] = useState(null);
    const [rule, setRule] = useState(null);
    const [minutes, setMinutes] = useState(60);
    const [reason, setReason] = useState("");
    const [sent, setSent] = useState(false);
    const run = act(setErr, () => {
        mine.reload();
    });
    const ask = (r) => {
        setRule(r);
        setMinutes(Math.min(60, r.max_minutes));
        setReason("");
        setSent(false);
    };
    return (_jsxs(Page, { title: "Request access", children: [_jsx("p", { className: "muted", children: "Some access opens only when you ask for it. Pick what you need, say why and for how long, and an administrator approves it. It closes by itself when the time is up." }), _jsx(Err, { msg: options.error ?? mine.error ?? err }), sent && _jsx("div", { className: "ok", children: "Request sent. You will see it below once it is decided." }), rule && (_jsxs("form", { className: "card rule-editor", onSubmit: (e) => {
                    e.preventDefault();
                    run(async () => {
                        await api.post("/me/requests", { rule_id: rule.id, minutes, reason });
                        setRule(null);
                        setSent(true);
                    });
                }, children: [_jsx("h3", { children: rule.name }), _jsxs("p", { className: "muted small", children: [rule.dst.join(", "), " on ", rule.ports.join(", ")] }), _jsxs("label", { children: ["For how long (minutes, at most ", rule.max_minutes, ")", _jsx("input", { type: "number", min: 5, max: rule.max_minutes, value: minutes, onChange: (e) => setMinutes(Number(e.target.value)) })] }), _jsxs("label", { children: ["Why you need it", _jsx("textarea", { value: reason, maxLength: 500, placeholder: "Ticket INC-1234: restore the reporting database", onChange: (e) => setReason(e.target.value) })] }), _jsxs("div", { className: "row", children: [_jsx("button", { disabled: !reason.trim() || minutes < 5 || minutes > rule.max_minutes, children: "Send request" }), _jsx("button", { type: "button", className: "ghost", onClick: () => setRule(null), children: "Cancel" })] })] })), _jsx("h2", { children: "Available on request" }), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Access" }), _jsx("th", { children: "To" }), _jsx("th", { children: "Longest" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (options.data ?? []).map((r) => (_jsxs("tr", { children: [_jsxs("td", { children: [r.name, r.status === "off_schedule" && _jsx("div", { className: "muted small", children: "outside its hours right now" })] }), _jsxs("td", { children: [r.dst.join(", "), " ", _jsx("span", { className: "muted small", children: r.ports.join(", ") })] }), _jsxs("td", { children: [r.max_minutes, " min"] }), _jsx("td", { className: "row-actions", children: _jsx("button", { onClick: () => ask(r), children: "Request" }) })] }, r.id))) })] }), options.data && options.data.length === 0 && _jsx("p", { className: "muted", children: "Nothing you can request." }), _jsx("h2", { children: "Your requests" }), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Access" }), _jsx("th", { children: "Asked" }), _jsx("th", { children: "State" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (mine.data ?? []).map((r) => {
                            const s = requestState(r);
                            return (_jsxs("tr", { children: [_jsxs("td", { children: [r.rule_name, _jsx("div", { className: "muted small", children: r.reason })] }), _jsxs("td", { children: [when(r.created_at), " for ", r.minutes, " min"] }), _jsxs("td", { children: [_jsx(Badge, { kind: s === "approved" ? "approved" : s === "pending" ? "pending" : "revoked", children: s }), s === "approved" && r.expires_at && _jsxs("div", { className: "muted small", children: ["until ", when(r.expires_at)] })] }), _jsx("td", { className: "row-actions", children: (s === "pending" || s === "approved") && (_jsx("button", { className: "ghost", onClick: () => run(() => api.post(`/me/requests/${r.id}/cancel`)), children: s === "pending" ? "Withdraw" : "Done, close it" })) })] }, r.id));
                        }) })] })] }));
}
