import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, when } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";
export default function MyDevices() {
    const { data, error, reload } = useLoad(() => api.get("/me/devices"));
    const [code, setCode] = useState("");
    const [pending, setPending] = useState(null);
    const [done, setDone] = useState(null);
    const [err, setErr] = useState(null);
    const run = act(setErr);
    const look = () => run(async () => {
        setDone(null);
        setPending(await api.get(`/me/enrol/${encodeURIComponent(code.trim())}`));
    });
    const approve = (p) => run(async () => {
        const r = await api.post(`/me/enrol/${p.code}/approve`);
        setPending(null);
        setCode("");
        setDone(r.pending_approval
            ? `${p.name} is added and waits for an administrator to approve it.`
            : `${p.name} is added with address ${r.ip}. It connects within a few seconds.`);
        reload();
    });
    const deny = (p) => run(async () => {
        await api.post(`/me/enrol/${p.code}/deny`);
        setPending(null);
        setCode("");
        setDone("Refused. That device was not added.");
    });
    return (_jsxs(Page, { title: "My devices", children: [_jsxs("div", { className: "card", children: [_jsx("h3", { children: "Add a device" }), _jsxs("p", { className: "muted", children: ["Install the ZenTrust client and run ", _jsx("code", { children: "zt-node enrol" }), " with the controller address and pin your administrator gave you. It shows a code like ", _jsx("code", { children: "ABCD-EFGH" }), ". Enter it here."] }), _jsxs("form", { className: "row", onSubmit: (e) => { e.preventDefault(); look(); }, children: [_jsx("input", { "aria-label": "code from the device", placeholder: "ABCD-EFGH", value: code, onChange: (e) => setCode(e.target.value.toUpperCase()) }), _jsx("button", { disabled: code.replace(/[^A-Za-z0-9]/g, "").length !== 8, children: "Look up" })] }), pending && (_jsxs("div", { className: "confirm", children: [_jsxs("p", { children: ["Add ", _jsx("strong", { children: pending.name }), " (", pending.os, ") to your devices? It asked from ", _jsx("code", { children: pending.from }), " at", " ", when(pending.created_at), ". Only say yes if this is the device in front of you."] }), _jsxs("div", { className: "row", children: [_jsx("button", { onClick: () => approve(pending), children: "Yes, add it" }), _jsx("button", { className: "danger", onClick: () => deny(pending), children: "No, refuse" })] })] })), done && _jsx("div", { className: "ok", children: done }), _jsx(Err, { msg: err })] }), _jsx(Err, { msg: error }), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Name" }), _jsx("th", { children: "Address" }), _jsx("th", { children: "State" }), _jsx("th", { children: "Last seen" })] }) }), _jsx("tbody", { children: (data ?? []).map((d) => (_jsxs("tr", { children: [_jsxs("td", { children: [_jsx("span", { className: d.online ? "dot on" : "dot" }), " ", d.name, d.dns_name && _jsx("div", { className: "muted small", children: d.dns_name })] }), _jsx("td", { children: _jsx("code", { children: d.ip }) }), _jsxs("td", { children: [_jsx(Badge, { kind: d.state, children: d.state }), " ", d.quarantine && _jsxs(Badge, { kind: "revoked", children: ["quarantined: ", d.quarantine] })] }), _jsx("td", { children: d.online ? "now" : when(d.last_seen) })] }, d.id))) })] })] }));
}
