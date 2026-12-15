import { Fragment as _Fragment, jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, requestState, when } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";
const KIND = {
    pending: "pending",
    approved: "approved",
    ended: "revoked",
    denied: "revoked",
    cancelled: "revoked",
    revoked: "revoked",
};
export default function Requests({ me, canDecide }) {
    const [state, setState] = useState("");
    const { data, error, reload } = useLoad(() => api.get(`/requests${state ? `?state=${state}` : ""}`), [state]);
    const [err, setErr] = useState(null);
    const run = act(setErr, reload);
    return (_jsxs(Page, { title: "Access requests", actions: _jsxs("select", { value: state, onChange: (e) => setState(e.target.value), "aria-label": "show", children: [_jsx("option", { value: "", children: "All" }), _jsx("option", { value: "pending", children: "Waiting" }), _jsx("option", { value: "approved", children: "Approved" }), _jsx("option", { value: "denied", children: "Denied" })] }), children: [_jsx("p", { className: "muted", children: "Users ask for access that a rule marks as just in time. Approved access opens at once and closes by itself when its time runs out, even on devices that lose the controller. Nobody approves their own request." }), _jsx(Err, { msg: error ?? err }), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Who" }), _jsx("th", { children: "Rule" }), _jsx("th", { children: "Reason" }), _jsx("th", { children: "For" }), _jsx("th", { children: "State" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (data ?? []).map((r) => {
                            const s = requestState(r);
                            return (_jsxs("tr", { children: [_jsxs("td", { children: [r.username, _jsx("div", { className: "muted small", children: when(r.created_at) })] }), _jsx("td", { children: r.rule_name }), _jsx("td", { className: "reason", children: r.reason }), _jsxs("td", { children: [r.minutes, " min"] }), _jsxs("td", { children: [_jsx(Badge, { kind: KIND[s] ?? "sel", children: s }), r.decided_by && _jsxs("div", { className: "muted small", children: ["by ", r.decided_by] }), s === "approved" && r.expires_at && _jsxs("div", { className: "muted small", children: ["until ", when(r.expires_at)] })] }), _jsxs("td", { className: "row-actions", children: [canDecide && s === "pending" && r.user_id !== me.id && (_jsxs(_Fragment, { children: [_jsx("button", { onClick: () => run(() => api.post(`/requests/${r.id}/approve`)), children: "Approve" }), _jsx("button", { className: "danger", onClick: () => run(() => api.post(`/requests/${r.id}/deny`)), children: "Deny" })] })), canDecide && s === "approved" && (_jsx("button", { className: "danger", onClick: () => confirm("End this access now?") && run(() => api.post(`/requests/${r.id}/revoke`)), children: "End now" }))] })] }, r.id));
                        }) })] }), data && data.length === 0 && _jsx("p", { className: "muted", children: "No requests." })] }));
}
