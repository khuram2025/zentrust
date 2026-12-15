import { Fragment as _Fragment, jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, can } from "../api";
import { act, Badge, Err, Page, Secret, splitList, useLoad } from "../ui";
const ROLES = ["", "owner", "network_admin", "policy_admin", "helpdesk", "auditor"];
export default function Users({ me }) {
    const users = useLoad(() => api.get("/users"));
    const groups = useLoad(() => api.get("/groups"));
    const [err, setErr] = useState(null);
    const [secret, setSecret] = useState(null);
    const [nu, setNu] = useState({ username: "", display_name: "", role: "", groups: "" });
    const [ng, setNg] = useState("");
    const reload = () => {
        users.reload();
        groups.reload();
    };
    const run = act(setErr, reload);
    const admins = can(me, "admins");
    return (_jsxs(Page, { title: "Users and groups", children: [_jsx(Err, { msg: users.error ?? groups.error ?? err }), secret && _jsx(Secret, { label: `Temporary password for ${secret.who}. They choose their own at first sign-in.`, value: secret.pw, onDone: () => setSecret(null) }), can(me, "users") && (_jsxs("form", { className: "inline-form", onSubmit: (e) => {
                    e.preventDefault();
                    run(async () => {
                        const r = await api.post("/users", {
                            username: nu.username,
                            display_name: nu.display_name,
                            role: nu.role || null,
                            groups: splitList(nu.groups),
                        });
                        setSecret({ who: nu.username, pw: r.temporary_password });
                        setNu({ username: "", display_name: "", role: "", groups: "" });
                    });
                }, children: [_jsx("input", { placeholder: "username", value: nu.username, onChange: (e) => setNu({ ...nu, username: e.target.value }) }), _jsx("input", { placeholder: "display name", value: nu.display_name, onChange: (e) => setNu({ ...nu, display_name: e.target.value }) }), _jsx("input", { placeholder: "groups (comma separated)", value: nu.groups, onChange: (e) => setNu({ ...nu, groups: e.target.value }) }), admins && (_jsx("select", { value: nu.role, onChange: (e) => setNu({ ...nu, role: e.target.value }), children: ROLES.map((r) => _jsx("option", { value: r, children: r ? r.replace("_", " ") : "no admin role" }, r)) })), _jsx("button", { disabled: !nu.username, children: "Add user" })] })), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "User" }), _jsx("th", { children: "Role" }), _jsx("th", { children: "Groups" }), _jsx("th", { children: "Sign-in" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (users.data ?? []).map((u) => (_jsx(UserRow, { u: u, me: me, onChange: reload, setErr: setErr, setSecret: setSecret }, u.id))) })] }), _jsx("h2", { children: "Groups" }), _jsx("p", { className: "muted", children: "Rules grant access to groups. A user's devices carry the user's groups." }), can(me, "groups") && (_jsxs("form", { className: "inline-form", onSubmit: (e) => { e.preventDefault(); run(async () => { await api.post("/groups", { name: ng }); setNg(""); }); }, children: [_jsx("input", { placeholder: "group name", value: ng, onChange: (e) => setNg(e.target.value) }), _jsx("button", { disabled: !ng, children: "Add group" })] })), _jsx("ul", { className: "chips", children: (groups.data ?? []).map((g) => (_jsxs("li", { children: [_jsxs(Badge, { kind: "group", children: ["group:", g.name] }), can(me, "groups") && _jsx("button", { className: "x", title: "Delete group", onClick: () => confirm(`Delete group ${g.name}?`) && run(() => api.del(`/groups/${encodeURIComponent(g.name)}`)), children: "\u00D7" })] }, g.name))) })] }));
}
function UserRow({ u, me, onChange, setErr, setSecret }) {
    const [groups, setGroups] = useState(u.groups.join(", "));
    const run = act(setErr, onChange);
    const manage = can(me, "users") && (!u.role || can(me, "admins"));
    return (_jsxs("tr", { children: [_jsxs("td", { children: [_jsx("b", { children: u.username }), " ", _jsx("span", { className: "muted", children: u.display_name }), u.disabled && _jsx(Badge, { kind: "revoked", children: "disabled" }), u.locked && _jsx(Badge, { kind: "pending", children: "locked" })] }), _jsx("td", { children: can(me, "admins") ? (_jsx("select", { value: u.role ?? "", onChange: (e) => run(() => api.patch(`/users/${u.id}`, { role: e.target.value })), children: ROLES.map((r) => _jsx("option", { value: r, children: r ? r.replace("_", " ") : "—" }, r)) })) : (u.role?.replace("_", " ") ?? "—") }), _jsx("td", { children: can(me, "groups") ? (_jsx("input", { value: groups, onChange: (e) => setGroups(e.target.value), onBlur: () => groups !== u.groups.join(", ") && run(() => api.patch(`/users/${u.id}`, { groups: splitList(groups) })) })) : u.groups.join(", ") }), _jsx("td", { children: u.totp_enabled ? "password + authenticator" : "authenticator not set up" }), _jsx("td", { className: "row-actions", children: manage && u.id !== me.id && (_jsxs(_Fragment, { children: [_jsx("button", { className: "ghost", onClick: () => run(async () => { const r = await api.post(`/users/${u.id}/reset-password`); setSecret({ who: u.username, pw: r.temporary_password }); }), children: "Reset password" }), u.totp_enabled && _jsx("button", { className: "ghost", onClick: () => confirm(`Reset ${u.username}'s authenticator?`) && run(() => api.post(`/users/${u.id}/reset-mfa`)), children: "Reset MFA" }), _jsx("button", { className: "ghost", onClick: () => run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled })), children: u.disabled ? "Enable" : "Disable" }), _jsx("button", { className: "danger", onClick: () => confirm(`Delete ${u.username} and all their devices?`) && run(() => api.del(`/users/${u.id}`)), children: "Delete" })] })) })] }));
}
