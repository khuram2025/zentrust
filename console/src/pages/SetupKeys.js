import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, when } from "../api";
import { act, Badge, Err, Page, Secret, splitList, useLoad } from "../ui";
export default function SetupKeys({ canEdit }) {
    const { data, error, reload } = useLoad(() => api.get("/setup-keys"));
    const [err, setErr] = useState(null);
    const [made, setMade] = useState(null);
    const [nk, setNk] = useState({ name: "", tags: "", reusable: false, hours: 24 });
    const run = act(setErr, reload);
    const now = Date.now() / 1000;
    return (_jsxs(Page, { title: "Setup keys", children: [_jsx("p", { className: "muted", children: "Servers and other unattended devices enrol with a setup key. They carry the key's tags, which rules use to grant access." }), _jsx(Err, { msg: error ?? err }), made && _jsx(Secret, { label: "The new setup key.", value: made, onDone: () => setMade(null) }), canEdit && (_jsxs("form", { className: "inline-form", onSubmit: (e) => {
                    e.preventDefault();
                    run(async () => {
                        const r = await api.post("/setup-keys", {
                            name: nk.name,
                            tags: splitList(nk.tags),
                            reusable: nk.reusable,
                            expires_in_hours: nk.hours,
                        });
                        setMade(r.key);
                        setNk({ name: "", tags: "", reusable: false, hours: 24 });
                    });
                }, children: [_jsx("input", { placeholder: "name", value: nk.name, onChange: (e) => setNk({ ...nk, name: e.target.value }) }), _jsx("input", { placeholder: "tags, e.g. db, prod", value: nk.tags, onChange: (e) => setNk({ ...nk, tags: e.target.value }) }), _jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: nk.reusable, onChange: (e) => setNk({ ...nk, reusable: e.target.checked }) }), " reusable"] }), _jsxs("label", { children: ["valid for ", _jsx("input", { type: "number", min: 1, max: 2160, value: nk.hours, onChange: (e) => setNk({ ...nk, hours: Number(e.target.value) }) }), " hours"] }), _jsx("button", { disabled: !nk.name, children: "Create key" })] })), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Name" }), _jsx("th", { children: "Tags" }), _jsx("th", { children: "Uses" }), _jsx("th", { children: "Expires" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (data ?? []).map((k) => {
                            const dead = k.revoked || k.expires_at < now || (!k.reusable && k.uses > 0);
                            return (_jsxs("tr", { className: dead ? "disabled" : "", children: [_jsxs("td", { children: [k.name, " ", k.reusable && _jsx(Badge, { kind: "tag", children: "reusable" }), " ", k.revoked && _jsx(Badge, { kind: "revoked", children: "revoked" })] }), _jsx("td", { children: k.tags.map((t) => _jsxs(Badge, { kind: "tag", children: ["tag:", t] }, t)) }), _jsx("td", { children: k.uses }), _jsx("td", { children: when(k.expires_at) }), _jsx("td", { className: "row-actions", children: canEdit && !dead && _jsx("button", { className: "danger", onClick: () => run(() => api.del(`/setup-keys/${k.id}`)), children: "Revoke" }) })] }, k.id));
                        }) })] })] }));
}
