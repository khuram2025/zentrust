import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useEffect, useState } from "react";
import { api, ApiError, can } from "./api";
import Login from "./pages/Login";
import Onboarding from "./pages/Onboarding";
import Overview from "./pages/Overview";
import Devices from "./pages/Devices";
import Users from "./pages/Users";
import Rules from "./pages/Rules";
import SetupKeys from "./pages/SetupKeys";
import Audit from "./pages/Audit";
import Settings from "./pages/Settings";
import MyDevices from "./pages/MyDevices";
import Posture from "./pages/Posture";
import Requests from "./pages/Requests";
import MyAccess from "./pages/MyAccess";
import Account from "./pages/Account";
import Updates from "./pages/Updates";
const PAGES = [
    { id: "overview", label: "Overview", admin: true },
    { id: "devices", label: "Devices", admin: true },
    { id: "users", label: "Users and groups", admin: true },
    { id: "rules", label: "Access rules", admin: true },
    { id: "posture", label: "Device health", admin: true },
    { id: "requests", label: "Access requests", admin: true },
    { id: "keys", label: "Setup keys", admin: true },
    { id: "updates", label: "Client updates", admin: true },
    { id: "audit", label: "Audit trail", admin: true },
    { id: "settings", label: "Settings", admin: true },
    { id: "mine", label: "My devices", admin: false },
    { id: "access", label: "Request access", admin: false },
    { id: "account", label: "Sign-in and passkeys", admin: false },
];
export default function App() {
    const [me, setMe] = useState(undefined);
    const [page, setPage] = useState("overview");
    const refresh = () => api
        .get("/me")
        .then(setMe)
        .catch((e) => (e instanceof ApiError && e.status === 401 ? setMe(null) : setMe(null)));
    useEffect(() => {
        refresh();
    }, []);
    useEffect(() => {
        if (me && !me.role)
            setPage("mine");
    }, [me]);
    if (me === undefined)
        return _jsx("div", { className: "center", children: "Loading\u2026" });
    if (me === null)
        return _jsx(Login, { onSignedIn: setMe });
    if (!me.mfa_ok || me.password_reset)
        return _jsx(Onboarding, { me: me, onDone: setMe });
    const logout = async () => {
        await api.post("/logout").catch(() => { });
        setMe(null);
    };
    const visible = PAGES.filter((p) => (p.admin ? !!me.role : true));
    return (_jsxs("div", { className: "shell", children: [_jsxs("nav", { className: "side", children: [_jsx("div", { className: "brand", children: "ZenTrust" }), visible.map((p) => (_jsx("button", { className: page === p.id ? "nav on" : "nav", onClick: () => setPage(p.id), children: p.label }, p.id))), _jsxs("div", { className: "who", children: [_jsx("div", { children: me.display_name || me.username }), _jsx("small", { children: me.role?.replace("_", " ") ?? "user" }), _jsx("button", { className: "ghost", onClick: logout, children: "Sign out" })] })] }), _jsxs("main", { children: [page === "overview" && _jsx(Overview, {}), page === "devices" && _jsx(Devices, { canEdit: can(me, "devices"), canTag: can(me, "keys") }), page === "users" && _jsx(Users, { me: me }), page === "rules" && _jsx(Rules, { canEdit: can(me, "rules") }), page === "keys" && _jsx(SetupKeys, { canEdit: can(me, "keys") }), page === "updates" && _jsx(Updates, { canEdit: can(me, "admins") }), page === "audit" && _jsx(Audit, {}), page === "settings" && _jsx(Settings, { canEdit: can(me, "admins") }), page === "posture" && _jsx(Posture, { canEdit: can(me, "rules") }), page === "requests" && _jsx(Requests, { me: me, canDecide: can(me, "rules") }), page === "mine" && _jsx(MyDevices, {}), page === "access" && _jsx(MyAccess, {}), page === "account" && _jsx(Account, { me: me })] })] }));
}
