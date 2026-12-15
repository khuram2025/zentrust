// Thin client for the controller's admin API. Every state change carries the
// X-ZenTrust header the server requires against cross-site requests.
export class ApiError extends Error {
    status;
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}
async function call(method, path, body) {
    const res = await fetch(`/api${path}`, {
        method,
        credentials: "same-origin",
        headers: {
            "content-type": "application/json",
            ...(method === "GET" ? {} : { "x-zentrust": "1" }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (res.status === 204 || res.status === 201)
        return undefined;
    const data = await res.json().catch(() => ({}));
    if (!res.ok)
        throw new ApiError(res.status, data.error ?? res.statusText);
    return data;
}
export const api = {
    get: (p) => call("GET", p),
    post: (p, b = {}) => call("POST", p, b),
    put: (p, b) => call("PUT", p, b),
    patch: (p, b) => call("PATCH", p, b),
    del: (p) => call("DELETE", p),
};
export const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
export function when(t) {
    if (!t)
        return "never";
    return new Date(t * 1000).toLocaleString();
}
export function can(me, what) {
    const r = me.role;
    if (!r)
        return false;
    if (r === "owner")
        return true;
    const table = {
        owner: [],
        network_admin: ["devices", "keys", "users", "groups"],
        policy_admin: ["rules", "groups"],
        helpdesk: ["devices"],
        auditor: [],
    };
    return table[r].includes(what);
}
/** Request state as the user sees it: approved grants that ran out read as ended. */
export function requestState(r) {
    if (r.state === "approved" && r.expires_at && r.expires_at * 1000 <= Date.now())
        return "ended";
    return r.state;
}
// ---- base64url, for WebAuthn ------------------------------------------------
export function b64u(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (const b of bytes)
        s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(s) {
    const t = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    const out = new Uint8Array(t.length);
    for (let i = 0; i < t.length; i++)
        out[i] = t.charCodeAt(i);
    return out;
}
/** Signs in with a passkey; the server sets the session cookie. */
export async function passkeySignIn() {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const o = await api.post("/passkeys/login/begin");
    const cred = (await navigator.credentials.get({
        publicKey: {
            challenge: unb64u(o.challenge),
            rpId: o.rpId,
            timeout: o.timeout,
            userVerification: o.userVerification,
            allowCredentials: [],
        },
    }));
    if (!cred)
        throw new Error("no passkey was chosen");
    const r = cred.response;
    await api.post("/passkeys/login/finish", {
        id: b64u(cred.rawId),
        client_data_json: b64u(r.clientDataJSON),
        authenticator_data: b64u(r.authenticatorData),
        signature: b64u(r.signature),
        user_handle: r.userHandle ? b64u(r.userHandle) : null,
    });
}
/** Registers a new passkey for the signed-in user. */
export async function passkeyRegister(name) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const o = await api.post("/me/passkeys/begin");
    const cred = (await navigator.credentials.create({
        publicKey: {
            challenge: unb64u(o.challenge),
            rp: o.rp,
            user: { id: unb64u(o.user.id), name: o.user.name, displayName: o.user.displayName },
            pubKeyCredParams: o.pubKeyCredParams,
            timeout: o.timeout,
            attestation: "none",
            authenticatorSelection: o.authenticatorSelection,
            excludeCredentials: o.excludeCredentials.map((c) => ({ type: "public-key", id: unb64u(c.id) })),
        },
    }));
    if (!cred)
        throw new Error("no passkey was created");
    const r = cred.response;
    await api.post("/me/passkeys/finish", {
        name,
        client_data_json: b64u(r.clientDataJSON),
        attestation_object: b64u(r.attestationObject),
    });
}
