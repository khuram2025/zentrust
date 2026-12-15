import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api } from "../api";
import { Err } from "../ui";
export default function Onboarding({ me, onDone }) {
    const [error, setError] = useState(null);
    const [current, setCurrent] = useState("");
    const [next, setNext] = useState("");
    const [start, setStart] = useState(null);
    const [code, setCode] = useState("");
    const changePassword = async (e) => {
        e.preventDefault();
        try {
            await api.post("/me/password", { current, new: next });
            onDone(await api.get("/me"));
        }
        catch (err) {
            setError(err.message);
        }
    };
    const begin = async () => {
        try {
            setStart(await api.post("/me/totp/begin"));
        }
        catch (err) {
            setError(err.message);
        }
    };
    const confirm = async (e) => {
        e.preventDefault();
        try {
            onDone(await api.post("/me/totp/confirm", { code }));
        }
        catch (err) {
            setError(err.message);
        }
    };
    if (me.password_reset && (me.mfa_ok || !me.totp_enabled)) {
        return (_jsx("div", { className: "center", children: _jsxs("form", { className: "card login", onSubmit: changePassword, children: [_jsx("h1", { children: "Choose a password" }), _jsx("p", { className: "muted", children: "Your administrator gave you a temporary password. Pick your own: at least 12 characters, not containing your username." }), _jsxs("label", { children: ["Temporary password", _jsx("input", { type: "password", autoComplete: "current-password", value: current, onChange: (e) => setCurrent(e.target.value) })] }), _jsxs("label", { children: ["New password", _jsx("input", { type: "password", autoComplete: "new-password", value: next, onChange: (e) => setNext(e.target.value) })] }), _jsx(Err, { msg: error }), _jsx("button", { disabled: !current || next.length < 12, children: "Save password" })] }) }));
    }
    const verify = async (e) => {
        e.preventDefault();
        try {
            onDone(await api.post("/me/totp/verify", { code }));
        }
        catch (err) {
            setError(err.message);
        }
    };
    if (me.totp_enabled && !me.mfa_ok) {
        return (_jsx("div", { className: "center", children: _jsxs("form", { className: "card login", onSubmit: verify, children: [_jsx("h1", { children: "Authenticator code" }), _jsx("p", { className: "muted", children: "Enter the six digits from your authenticator app to finish signing in." }), _jsxs("label", { children: ["Code", _jsx("input", { autoFocus: true, inputMode: "numeric", autoComplete: "one-time-code", value: code, onChange: (e) => setCode(e.target.value) })] }), _jsx(Err, { msg: error }), _jsx("button", { disabled: code.length !== 6, children: "Continue" })] }) }));
    }
    const qr = start ? `data:image/svg+xml;base64,${btoa(start.qr_svg)}` : null;
    return (_jsx("div", { className: "center", children: _jsxs("div", { className: "card login", children: [_jsx("h1", { children: "Set up your authenticator" }), _jsx("p", { className: "muted", children: "ZenTrust needs a second factor. Scan the code with an authenticator app, then enter the six digits it shows." }), !start && _jsx("button", { onClick: begin, children: "Show code" }), start && (_jsxs("form", { onSubmit: confirm, children: [qr && _jsx("img", { className: "qr", src: qr, alt: "QR code for your authenticator app" }), _jsx("p", { className: "muted", children: "Or enter this key by hand:" }), _jsx("code", { className: "copy", children: start.secret }), _jsxs("label", { children: ["Code from the app", _jsx("input", { autoFocus: true, inputMode: "numeric", autoComplete: "one-time-code", value: code, onChange: (e) => setCode(e.target.value) })] }), _jsx("button", { disabled: code.length !== 6, children: "Confirm" })] })), _jsx(Err, { msg: error })] }) }));
}
