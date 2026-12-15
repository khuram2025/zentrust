import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useEffect, useState } from "react";
import { api, passkeySignIn } from "../api";
import { Err } from "../ui";
export default function Login({ onSignedIn }) {
    const [username, setUsername] = useState("");
    const [password, setPassword] = useState("");
    const [totp, setTotp] = useState("");
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);
    const [sso, setSso] = useState(null);
    useEffect(() => {
        api.get("/oidc/info").then(setSso).catch(() => setSso(null));
        // the identity provider sends people back here with ?sso_error=... when sign-in fails
        const q = new URLSearchParams(location.search);
        const e = q.get("sso_error");
        if (e) {
            setError(`Single sign-on failed: ${e}`);
            history.replaceState(null, "", location.pathname);
        }
    }, []);
    const withPasskey = async () => {
        setBusy(true);
        setError(null);
        try {
            await passkeySignIn();
            onSignedIn(await api.get("/me"));
        }
        catch (err) {
            setError(err.message);
        }
        finally {
            setBusy(false);
        }
    };
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
            onSignedIn(await api.post("/login", { username, password, totp: totp || null }));
        }
        catch (err) {
            setError(err.message);
        }
        finally {
            setBusy(false);
        }
    };
    return (_jsx("div", { className: "center", children: _jsxs("form", { className: "card login", onSubmit: submit, children: [_jsx("h1", { children: "ZenTrust" }), _jsx("p", { className: "muted", children: "Sign in to the controller." }), _jsxs("label", { children: ["Username", _jsx("input", { autoFocus: true, autoComplete: "username", value: username, onChange: (e) => setUsername(e.target.value) })] }), _jsxs("label", { children: ["Password", _jsx("input", { type: "password", autoComplete: "current-password", value: password, onChange: (e) => setPassword(e.target.value) })] }), _jsxs("label", { children: ["Authenticator code", _jsx("input", { inputMode: "numeric", autoComplete: "one-time-code", placeholder: "leave blank on first sign-in", value: totp, onChange: (e) => setTotp(e.target.value) })] }), _jsx(Err, { msg: error }), _jsx("button", { disabled: busy || !username || !password, children: "Sign in" }), _jsx("div", { className: "or", children: _jsx("span", { children: "or" }) }), sso?.enabled && (_jsx("a", { className: "button secondary", href: "/api/oidc/login", children: sso.label || "Sign in with SSO" })), "credentials" in navigator && window.PublicKeyCredential && (_jsx("button", { type: "button", className: "secondary", disabled: busy, onClick: withPasskey, children: "Sign in with a passkey" }))] }) }));
}
