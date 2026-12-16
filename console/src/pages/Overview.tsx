import { api } from "../api";
import { Err, Page, useLoad } from "../ui";

interface Ov {
  version: string;
  devices: Record<string, number>;
  online: number;
  users: number;
  rules: number;
  pin: string;
  map_key: string;
  device_url: string;
  edges: string[];
  overlay_net: string;
}

export default function Overview() {
  const { data, error } = useLoad(() => api.get<Ov>("/overview"));
  return (
    <Page title="Overview">
      <Err msg={error} />
      {data && (
        <>
          <div className="tiles">
            <div className="tile"><b>{data.devices.approved ?? 0}</b><span>devices</span></div>
            <div className="tile">
              <b>{data.online}</b><span>online now</span>
              <meter aria-label="devices online" min={0} max={Math.max(data.devices.approved ?? 0, 1)} value={data.online} />
            </div>
            <div className="tile"><b>{data.devices.pending ?? 0}</b><span>awaiting approval</span></div>
            <div className="tile"><b>{data.users}</b><span>users</span></div>
            <div className="tile"><b>{data.rules}</b><span>active rules</span></div>
          </div>
          <h2>Enrolling devices</h2>
          <p className="muted">Devices need the controller address and its key pin. Give both to whoever installs the client.</p>
          <dl className="facts">
            <dt>Controller</dt><dd><code>{data.device_url}</code></dd>
            <dt>Pin</dt><dd><code className="copy">{data.pin}</code></dd>
            <dt>Server</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --setup-key KEY</code></dd>
            <dt>Laptop</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --user USERNAME</code></dd>
          </dl>
          <h2>Controller</h2>
          <dl className="facts">
            <dt>Version</dt><dd>{data.version}</dd>
            <dt>Overlay network</dt><dd>{data.overlay_net}</dd>
            <dt>Relays</dt><dd>{data.edges.join(", ")}</dd>
            <dt>Map signing key</dt><dd><code>{data.map_key}</code></dd>
          </dl>
        </>
      )}
    </Page>
  );
}
