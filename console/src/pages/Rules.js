import { Fragment as _Fragment, jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useState } from "react";
import { api, DAYS, when } from "../api";
import { act, Badge, Err, Page, splitList, useLoad } from "../ui";
const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
const empty = {
    name: "",
    src: "",
    dst: "",
    ports: "",
    enabled: true,
    position: 0,
    action: "allow",
    scheduled: false,
    tz: localTz,
    windows: [{ days: ["sun", "mon", "tue", "wed", "thu"], start: "08:00", end: "17:00" }],
    from: "",
    until: "",
    posture: [],
    remediation: false,
    requestable: false,
    maxMinutes: 60,
};
// <input type="datetime-local"> works in the browser's own time zone
function toLocalInput(t) {
    if (!t)
        return "";
    const d = new Date(t * 1000);
    const p = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function fromLocalInput(s) {
    if (!s)
        return null;
    const t = new Date(s).getTime();
    return Number.isNaN(t) ? null : Math.floor(t / 1000);
}
function toBody(d) {
    return {
        name: d.name,
        enabled: d.enabled,
        position: d.position,
        src: splitList(d.src),
        dst: splitList(d.dst),
        ports: d.action === "isolate" ? ["any"] : splitList(d.ports),
        action: d.action,
        schedule: d.scheduled ? { tz: d.tz, windows: d.windows } : null,
        valid_from: fromLocalInput(d.from),
        valid_until: fromLocalInput(d.until),
        require_posture: d.action === "isolate" ? [] : d.posture,
        remediation: d.action === "isolate" ? false : d.remediation,
        requestable: d.action === "isolate" ? false : d.requestable,
        max_request_minutes: d.maxMinutes,
    };
}
function toDraft(r) {
    return {
        name: r.name,
        src: r.src.join(", "),
        dst: r.dst.join(", "),
        ports: r.ports.join(", "),
        enabled: r.enabled,
        position: r.position,
        action: r.action,
        scheduled: !!r.schedule,
        tz: r.schedule?.tz ?? localTz,
        windows: r.schedule?.windows ?? empty.windows,
        from: toLocalInput(r.valid_from),
        until: toLocalInput(r.valid_until),
        posture: r.require_posture,
        remediation: r.remediation,
        requestable: r.requestable,
        maxMinutes: r.max_request_minutes,
    };
}
const STATUS = {
    active: ["approved", "active"],
    requestable: ["sel", "on request"],
    off_schedule: ["pending", "outside its hours"],
    not_started: ["pending", "not started"],
    ended: ["revoked", "ended"],
    disabled: ["revoked", "off"],
};
function describeSchedule(r) {
    if (!r.schedule)
        return "";
    return r.schedule.windows.map((w) => `${w.days.join(" ")} ${w.start}–${w.end}`).join("; ") + ` (${r.schedule.tz})`;
}
export default function Rules({ canEdit }) {
    const { data, error, reload } = useLoad(() => api.get("/rules"));
    const checks = useLoad(() => api.get("/posture-checks"));
    const [err, setErr] = useState(null);
    const [draft, setDraft] = useState(null);
    const [editing, setEditing] = useState(null);
    const run = act(setErr, () => {
        setDraft(null);
        setEditing(null);
        reload();
    });
    return (_jsxs(Page, { title: "Access rules", actions: canEdit && !draft && _jsx("button", { onClick: () => { setEditing(null); setDraft(empty); }, children: "New rule" }), children: [_jsxs("p", { className: "muted", children: ["Everything is denied unless a rule allows it. A rule lets its sources open connections to its destinations on the listed ports; replies flow back automatically. Sources and destinations are ", _jsx("code", { children: "*" }), ", ", _jsx("code", { children: "group:NAME" }), ",", " ", _jsx("code", { children: "tag:NAME" }), ", ", _jsx("code", { children: "user:ID" }), " or ", _jsx("code", { children: "device:ID" }), "; destinations may also be networks behind a gateway, such as", " ", _jsx("code", { children: "10.20.0.0/16" }), ". Ports are ", _jsx("code", { children: "any" }), ", ", _jsx("code", { children: "icmp" }), ", ", _jsx("code", { children: "tcp:22" }), ", ", _jsx("code", { children: "tcp:8000-8100" }), " or", " ", _jsx("code", { children: "udp:53" }), ". Isolation rules win over every allow rule. Changes reach devices within seconds."] }), _jsx(Err, { msg: error ?? err }), canEdit && draft && (_jsx(RuleForm, { draft: draft, setDraft: setDraft, checks: checks.data ?? [], editing: !!editing, onCancel: () => { setDraft(null); setEditing(null); }, onSave: () => run(() => (editing ? api.put(`/rules/${editing}`, toBody(draft)) : api.post("/rules", toBody(draft)))) })), _jsxs("table", { children: [_jsx("thead", { children: _jsxs("tr", { children: [_jsx("th", { children: "Rule" }), _jsx("th", { children: "From" }), _jsx("th", { children: "To" }), _jsx("th", { children: "Ports" }), _jsx("th", { children: "Conditions" }), _jsx("th", {})] }) }), _jsx("tbody", { children: (data ?? []).map((r) => (_jsxs("tr", { className: r.status === "disabled" || r.status === "ended" ? "disabled" : "", children: [_jsxs("td", { children: [r.name, " ", r.action === "isolate" && _jsx(Badge, { kind: "revoked", children: "isolate" }), " ", _jsx(Badge, { kind: STATUS[r.status][0], children: STATUS[r.status][1] })] }), _jsx("td", { children: r.src.map((s) => _jsx(Badge, { kind: "sel", children: s }, s)) }), _jsx("td", { children: r.dst.map((s) => _jsx(Badge, { kind: "sel", children: s }, s)) }), _jsx("td", { children: r.action === "isolate" ? "all traffic blocked" : r.ports.join(", ") }), _jsxs("td", { className: "small", children: [r.schedule && _jsx("div", { children: describeSchedule(r) }), r.valid_from && _jsxs("div", { children: ["from ", when(r.valid_from)] }), r.valid_until && _jsxs("div", { children: ["until ", when(r.valid_until)] }), r.require_posture.length > 0 && _jsxs("div", { children: ["needs ", r.require_posture.join(", ")] }), r.remediation && _jsx("div", { children: "reachable while quarantined" }), r.requestable && _jsxs("div", { children: ["on request, up to ", r.max_request_minutes, " min"] })] }), _jsx("td", { className: "row-actions", children: canEdit && (_jsxs(_Fragment, { children: [_jsx("button", { className: "ghost", onClick: () => { setEditing(r.id); setDraft(toDraft(r)); }, children: "Edit" }), _jsx("button", { className: "danger", onClick: () => confirm(`Delete rule ${r.name}?`) && run(() => api.del(`/rules/${r.id}`)), children: "Delete" })] })) })] }, r.id))) })] }), data && data.length === 0 && _jsx("p", { className: "muted", children: "No rules: no device can reach any other." })] }));
}
function RuleForm(props) {
    const { draft: d, setDraft, checks } = props;
    const set = (p) => setDraft({ ...d, ...p });
    const isolate = d.action === "isolate";
    const setWindow = (i, w) => set({ windows: d.windows.map((x, j) => (j === i ? { ...x, ...w } : x)) });
    const toggleDay = (i, day) => {
        const w = d.windows[i];
        setWindow(i, { days: w.days.includes(day) ? w.days.filter((x) => x !== day) : [...w.days, day] });
    };
    const ok = d.name && d.src && d.dst && (isolate || d.ports);
    return (_jsxs("form", { className: "card rule-editor", onSubmit: (e) => { e.preventDefault(); props.onSave(); }, children: [_jsxs("div", { className: "grid2", children: [_jsxs("label", { children: ["Name ", _jsx("input", { value: d.name, placeholder: "Engineers to databases", onChange: (e) => set({ name: e.target.value }) })] }), _jsxs("label", { children: ["Kind", _jsxs("select", { value: d.action, onChange: (e) => set({ action: e.target.value }), children: [_jsx("option", { value: "allow", children: "Allow traffic" }), _jsx("option", { value: "isolate", children: "Isolate: block all traffic between these" })] })] }), _jsxs("label", { children: ["From ", _jsx("input", { value: d.src, placeholder: "group:eng", onChange: (e) => set({ src: e.target.value }) })] }), _jsxs("label", { children: ["To ", _jsx("input", { value: d.dst, placeholder: "tag:db, 10.20.0.0/16", onChange: (e) => set({ dst: e.target.value }) })] }), !isolate && _jsxs("label", { children: ["Ports ", _jsx("input", { value: d.ports, placeholder: "tcp:5432, icmp", onChange: (e) => set({ ports: e.target.value }) })] }), _jsxs("label", { children: ["Order ", _jsx("input", { type: "number", value: d.position, onChange: (e) => set({ position: Number(e.target.value) }) })] })] }), _jsxs("fieldset", { children: [_jsx("legend", { children: "When" }), _jsxs("div", { className: "grid2", children: [_jsxs("label", { children: ["Starts ", _jsx("input", { type: "datetime-local", value: d.from, onChange: (e) => set({ from: e.target.value }) })] }), _jsxs("label", { children: ["Ends ", _jsx("input", { type: "datetime-local", value: d.until, onChange: (e) => set({ until: e.target.value }) })] })] }), _jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: d.scheduled, onChange: (e) => set({ scheduled: e.target.checked }) }), " Only during set hours"] }), d.scheduled && (_jsxs("div", { className: "schedule", children: [_jsxs("label", { children: ["Time zone ", _jsx("input", { value: d.tz, placeholder: "Asia/Riyadh", onChange: (e) => set({ tz: e.target.value }) })] }), d.windows.map((w, i) => (_jsxs("div", { className: "window", children: [DAYS.map((day) => (_jsxs("label", { className: "check day", children: [_jsx("input", { type: "checkbox", checked: w.days.includes(day), onChange: () => toggleDay(i, day) }), " ", day] }, day))), _jsx("input", { type: "time", "aria-label": "opens", value: w.start, onChange: (e) => setWindow(i, { start: e.target.value }) }), _jsx("span", { children: "to" }), _jsx("input", { "aria-label": "closes", value: w.end, placeholder: "17:00 or 24:00", onChange: (e) => setWindow(i, { end: e.target.value }) }), d.windows.length > 1 && (_jsx("button", { type: "button", className: "ghost", onClick: () => set({ windows: d.windows.filter((_, j) => j !== i) }), children: "Remove" }))] }, i))), _jsx("button", { type: "button", className: "ghost", onClick: () => set({ windows: [...d.windows, { days: ["sat"], start: "09:00", end: "13:00" }] }), children: "Add hours" })] }))] }), !isolate && (_jsxs("fieldset", { children: [_jsx("legend", { children: "Conditions" }), checks.length > 0 && (_jsxs("div", { className: "row wrap", children: [_jsx("span", { className: "muted", children: "Source device must pass:" }), checks.map((c) => (_jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: d.posture.includes(c.name), onChange: (e) => set({ posture: e.target.checked ? [...d.posture, c.name] : d.posture.filter((x) => x !== c.name) }) }), " ", c.name] }, c.name)))] })), _jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: d.remediation, onChange: (e) => set({ remediation: e.target.checked }) }), " Keep this open for quarantined devices (for patch and antivirus servers)"] }), _jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: d.requestable, onChange: (e) => set({ requestable: e.target.checked }) }), " Just in time: users in \"From\" ask for it, an administrator approves it, and it closes by itself"] }), d.requestable && (_jsxs("label", { children: ["Longest request (minutes)", _jsx("input", { type: "number", min: 5, value: d.maxMinutes, onChange: (e) => set({ maxMinutes: Number(e.target.value) }) })] }))] })), _jsxs("div", { className: "row", children: [_jsxs("label", { className: "check", children: [_jsx("input", { type: "checkbox", checked: d.enabled, onChange: (e) => set({ enabled: e.target.checked }) }), " enabled"] }), _jsx("button", { disabled: !ok, children: props.editing ? "Save rule" : "Add rule" }), _jsx("button", { type: "button", className: "ghost", onClick: props.onCancel, children: "Cancel" })] })] }));
}
