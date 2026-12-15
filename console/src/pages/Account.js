import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, passkeyRegister, when } from "../api";
import { act, Err, Page, useLoad } from "../ui";
export default function Account({ me }) {
    const { data, error, reload } = useLoad(() => api.get("/me/passkeys"));
    const [name, setName] = useState("");
    const [err, setErr] = useState(null);
    const run = act(setErr, () => {
        setName("");
        reload();
    });
    const supported = !!window.PublicKeyCredential;
    return (_jsxs(Page, { title: "Sign-in and passkeys", children: [_jsxs("p", { className: "muted", children: ["Signed in as ", _jsx("strong", { children: me.username }), ". A passkey signs you in with your fingerprint, face or device PIN, and counts as both factors. It cannot be phished because it only works on this console's address."] }), _jsx(Err, { msg: error ?? err }), supported ? (_jsxs("form", { className: "row", onSubmit: (e) => { e.preventDefault(); run(() => passkeyRegister(name.trim())); }, children: [_jsx("input", { "aria-label": "passkey name", placeholder: "name, e.g. Work laptop", value: name, onChange: (e) => setName(e.target.value) }), _jsx("button", { disabled: !name.trim(), children: "Add a passkey" })] })) : (_jsx("p", { className: "muted", children: "This browser does not support passkeys." })), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Passkey" }), _jsx("th", { children: "Added" }), _jsx("th", { children: "Last used" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (data ?? []).map((p) => (_jsxs("tr", { children: [_jsx("td", { children: p.name }), _jsx("td", { children: when(p.created_at) }), _jsx("td", { children: when(p.last_used) }), _jsx("td", { className: "row-actions", children: _jsx("button", { className: "danger", onClick: () => confirm(`Remove passkey ${p.name}?`) && run(() => api.del(`/me/passkeys/${p.id}`)), children: "Remove" }) })] }, p.id))) })] }), data && data.length === 0 && _jsx("p", { className: "muted", children: "No passkeys yet." })] }));
}
