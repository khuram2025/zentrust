import { Fragment as _Fragment, jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api } from "../api";
import { act, Badge, Err, Page, splitList, useLoad } from "../ui";
const KINDS = [
    { kind: "client_version", label: "ZenTrust client version" },
    { kind: "os_version", label: "Operating system version" },
    { kind: "firewall", label: "Host firewall on" },
    { kind: "disk_encryption", label: "Disk encrypted" },
    { kind: "process", label: "A process is running (EDR, antivirus)" },
    { kind: "file", label: "A file exists" },
];
const empty = {
    name: "",
    description: "",
    platforms: [],
    required: false,
    kind: "firewall",
    min: "",
    winBuild: "",
    kernel: "",
    macos: "",
    names: "",
    path: "",
    sha256: "",
};
function spec(d) {
    switch (d.kind) {
        case "client_version":
            return { kind: d.kind, min: d.min };
        case "os_version":
            return { kind: d.kind, min_windows_build: d.winBuild ? Number(d.winBuild) : null, min_linux_kernel: d.kernel || null, min_macos: d.macos || null };
        case "process":
            return { kind: d.kind, names: splitList(d.names) };
        case "file":
            return { kind: d.kind, path: d.path, sha256: d.sha256 || null };
        default:
            return { kind: d.kind };
    }
}
function toDraft(c) {
    const s = c.spec;
    return {
        ...empty,
        name: c.name,
        description: c.description,
        platforms: c.platforms,
        required: c.required,
        kind: s.kind,
        min: s.kind === "client_version" ? s.min : "",
        winBuild: s.kind === "os_version" && s.min_windows_build ? String(s.min_windows_build) : "",
        kernel: s.kind === "os_version" ? s.min_linux_kernel ?? "" : "",
        macos: s.kind === "os_version" ? s.min_macos ?? "" : "",
        names: s.kind === "process" ? s.names.join(", ") : "",
        path: s.kind === "file" ? s.path : "",
        sha256: s.kind === "file" ? s.sha256 ?? "" : "",
    };
}
function describe(s) {
    switch (s.kind) {
        case "client_version":
            return `client ${s.min} or newer`;
        case "os_version":
            return [s.min_windows_build && `Windows build ${s.min_windows_build}+`, s.min_linux_kernel && `Linux kernel ${s.min_linux_kernel}+`, s.min_macos && `macOS ${s.min_macos}+`]
                .filter(Boolean)
                .join(", ");
        case "process":
            return `one of ${s.names.join(", ")} running`;
        case "file":
            return `${s.path}${s.sha256 ? " with the expected SHA-256" : ""}`;
        case "firewall":
            return "host firewall on";
        case "disk_encryption":
            return "system disk encrypted";
    }
}
export default function Posture({ canEdit }) {
    const { data, error, reload } = useLoad(() => api.get("/posture-checks"));
    const [err, setErr] = useState(null);
    const [draft, setDraft] = useState(null);
    const [editing, setEditing] = useState(null);
    const run = act(setErr, () => {
        setDraft(null);
        setEditing(null);
        reload();
    });
    const body = (d) => ({ name: d.name, description: d.description, platforms: d.platforms, required: d.required, spec: spec(d) });
    return (_jsxs(Page, { title: "Device health", actions: canEdit && !draft && _jsx("button", { onClick: () => { setEditing(null); setDraft(empty); }, children: "New check" }), children: [_jsxs("p", { className: "muted", children: ["Devices run these checks and report back every few minutes. A rule can ask for checks before it lets a device in. A device that fails a ", _jsx("strong", { children: "required" }), " check is quarantined: it can only reach rules marked for quarantined devices until it passes again. Checks apply to the platforms you pick, or to all of them."] }), _jsx(Err, { msg: error ?? err }), draft && (_jsxs("form", { className: "card rule-editor", onSubmit: (e) => { e.preventDefault(); run(() => (editing ? api.put(`/posture-checks/${editing}`, body(draft)) : api.post("/posture-checks", body(draft)))); }, children: [_jsxs("div", { className: "grid2", children: [_jsxs("label", { children: ["Name ", _jsx("input", { value: draft.name, disabled: !!editing, placeholder: "edr-running", onChange: (e) => setDraft({ ...draft, name: e.target.value }) })] }), _jsxs("label", { children: ["Description ", _jsx("input", { value: draft.description, onChange: (e) => setDraft({ ...draft, description: e.target.value }) })] }), _jsxs("label", { children: ["What to check", _jsx("select", { value: draft.kind, onChange: (e) => setDraft({ ...draft, kind: e.target.value }), children: KINDS.map((k) => _jsx("option", { value: k.kind, children: k.label }, k.kind)) })] }), draft.kind === "client_version" && _jsxs("label", { children: ["Lowest version ", _jsx("input", { value: draft.min, placeholder: "0.2.0", onChange: (e) => setDraft({ ...draft, min: e.target.value }) })] }), draft.kind === "os_version" && (_jsxs(_Fragment, { children: [_jsxs("label", { children: ["Lowest Windows build ", _jsx("input", { inputMode: "numeric", value: draft.winBuild, placeholder: "19045", onChange: (e) => setDraft({ ...draft, winBuild: e.target.value }) })] }), _jsxs("label", { children: ["Lowest Linux kernel ", _jsx("input", { value: draft.kernel, placeholder: "6.8", onChange: (e) => setDraft({ ...draft, kernel: e.target.value }) })] }), _jsxs("label", { children: ["Lowest macOS version ", _jsx("input", { value: draft.macos, placeholder: "14.5", onChange: (e) => setDraft({ ...draft, macos: e.target.value }) })] })] })), draft.kind === "process" && _jsxs("label", { children: ["Process names ", _jsx("input", { value: draft.names, placeholder: "falcon-sensor, MsMpEng.exe", onChange: (e) => setDraft({ ...draft, names: e.target.value }) })] }), draft.kind === "file" && (_jsxs(_Fragment, { children: [_jsxs("label", { children: ["Path ", _jsx("input", { value: draft.path, placeholder: "/etc/corp/managed", onChange: (e) => setDraft({ ...draft, path: e.target.value }) })] }), _jsxs("label", { children: ["SHA-256 (optional) ", _jsx("input", { value: draft.sha256, onChange: (e) => setDraft({ ...draft, sha256: e.target.value }) })] })] }))] }), _jsxs("div", { className: "row wrap", children: [_jsx("span", { className: "muted", children: "Platforms:" }), ["windows", "linux", "macos"].map((p) => (_jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: draft.platforms.includes(p), onChange: (e) => setDraft({ ...draft, platforms: e.target.checked ? [...draft.platforms, p] : draft.platforms.filter((x) => x !== p) }) }), " ", p] }, p))), _jsx("span", { className: "muted small", children: "(none ticked: all)" })] }), _jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: draft.required, onChange: (e) => setDraft({ ...draft, required: e.target.checked }) }), " Required: quarantine devices that fail it"] }), _jsxs("div", { className: "row", children: [_jsx("button", { disabled: !draft.name, children: editing ? "Save check" : "Add check" }), _jsx("button", { type: "button", className: "ghost", onClick: () => { setDraft(null); setEditing(null); }, children: "Cancel" })] })] })), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Check" }), _jsx("th", { children: "Looks for" }), _jsx("th", { children: "Platforms" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (data ?? []).map((c) => (_jsxs("tr", { children: [_jsxs("td", { children: [c.name, " ", c.required && _jsx(Badge, { kind: "revoked", children: "required" }), c.description && _jsx("div", { className: "muted small", children: c.description })] }), _jsx("td", { children: describe(c.spec) }), _jsx("td", { children: c.platforms.length ? c.platforms.join(", ") : "all" }), _jsx("td", { className: "row-actions", children: canEdit && (_jsxs(_Fragment, { children: [_jsx("button", { className: "ghost", onClick: () => { setEditing(c.name); setDraft(toDraft(c)); }, children: "Edit" }), _jsx("button", { className: "danger", onClick: () => confirm(`Delete check ${c.name}?`) && run(() => api.del(`/posture-checks/${c.name}`)), children: "Delete" })] })) })] }, c.name))) })] }), data && data.length === 0 && _jsx("p", { className: "muted", children: "No checks yet." })] }));
}
