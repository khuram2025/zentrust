import { api, Device, when } from "../api";
import { Badge, Err, Page, useLoad } from "../ui";

export default function MyDevices() {
  const { data, error } = useLoad(() => api.get<Device[]>("/me/devices"));
  return (
    <Page title="My devices">
      <p className="muted">
        To add a device, install the ZenTrust client and run <code>zt-node enrol --user YOUR_USERNAME</code> with the controller
        address and pin your administrator gave you.
      </p>
      <Err msg={error} />
      <table>
        <thead><tr><th>Name</th><th>Address</th><th>State</th><th>Last seen</th></tr></thead>
        <tbody>
          {(data ?? []).map((d) => (
            <tr key={d.id}>
              <td><span className={d.online ? "dot on" : "dot"} /> {d.name}</td>
              <td><code>{d.ip}</code></td>
              <td><Badge kind={d.state}>{d.state}</Badge></td>
              <td>{d.online ? "now" : when(d.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Page>
  );
}
