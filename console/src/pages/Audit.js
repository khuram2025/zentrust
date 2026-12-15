import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, when } from "../api";
import { Err, Page, useLoad } from "../ui";
export default function Audit() {
    const { data, error } = useLoad(() => api.get("/audit?limit=200"));
    const [check, setCheck] = useState(null);
    const verify = async () => {
        const r = await api.get("/audit/verify");
        setCheck(r.broken_at === null ? `Intact: all ${r.entries} entries chain correctly.` : `Broken at entry ${r.broken_at}: the trail was altered.`);
    };
    return (_jsxs(Page, { title: "Audit trail", actions: _jsx("button", { onClick: verify, children: "Verify chain" }), children: [_jsx("p", { className: "muted", children: "Every change and sign-in, in a hash chain: altering or deleting any entry breaks every hash after it." }), check && _jsx("div", { className: check.startsWith("Intact") ? "ok" : "error", children: check }), _jsx(Err, { msg: error }), _jsxs("table", { className: "compact", children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "#" }), _jsx("th", { children: "When" }), _jsx("th", { children: "Who" }), _jsx("th", { children: "What" }), _jsx("th", { children: "Target" }), _jsx("th", { children: "Detail" })] }) }), _jsx("tbody", { children: (data ?? []).map((e) => (_jsxs("tr", { children: [_jsx("td", { children: e.seq }), _jsx("td", { children: when(e.at) }), _jsx("td", { children: e.actor }), _jsx("td", { children: _jsx("code", { children: e.action }) }), _jsx("td", { className: "small", children: e.target }), _jsx("td", { className: "small mono", children: JSON.stringify(e.detail) })] }, e.seq))) })] })] }));
}
