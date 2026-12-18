import { ReactNode } from "react";

// Line icons on a 20px grid, drawn for this console.
const P: Record<string, ReactNode> = {
  appliance: <><rect x="2" y="3" width="16" height="6" rx="1"/><rect x="2" y="11" width="16" height="6" rx="1"/><path d="M5 6h2m-2 8h2m6-8h2m-2 8h2"/></>,
  topology:<><rect x="7" y="2" width="6" height="5" rx="1"/><path d="M10 7v3H4v3m6-3h6v3"/><rect x="1.5" y="13" width="5" height="5" rx="1"/><rect x="13.5" y="13" width="5" height="5" rx="1"/></>,
  assistant:<><path d="M9 2c1 5 2 6 7 7-5 1-6 2-7 7-1-5-2-6-7-7 5-1 6-2 7-7Z"/><path d="M16 12v6m-3-3h6M16 2v3m-1.5-1.5h3"/></>,
  simulator:<><path d="M6 2h8m-6 0v6l-5 8q-1 2 2 2h10q3 0 2-2l-5-8V2M6 12h8"/></>,
  recovery:<><path d="M3 9a7 7 0 1 1 1 5M3 4v5h5M7 11l2.5 2.5L14 8"/></>,
  matrix: <><rect x="2" y="3" width="16" height="14" rx="2"/><path d="M2 8h16M2 12h16M7 3v14m5-14v14"/></>,
  overview: <><rect x="2.5" y="2.5" width="6" height="6" rx="1" /><rect x="11.5" y="2.5" width="6" height="6" rx="1" /><rect x="2.5" y="11.5" width="6" height="6" rx="1" /><rect x="11.5" y="11.5" width="6" height="6" rx="1" /></>,
  networks: <><circle cx="10" cy="4" r="2.5" /><circle cx="4" cy="15" r="2.5" /><circle cx="16" cy="15" r="2.5" /><path d="M9 6l-4 7m6-7 4 7M7 15h6" /></>,
  devices: <><rect x="2" y="3.5" width="12" height="8.5" rx="1" /><path d="M5 15.5h5" /><rect x="12" y="8" width="6" height="9" rx="1" /></>,
  users: <><circle cx="8" cy="6.5" r="3" /><path d="M2.5 16.5c0-3.4 2.3-5.3 5.5-5.3s5.500 1.900 5.500 5.300z" /><path d="M12.800 3.800a3 3 0 010 5.400M15 11.700c1.700.8 2.600 2.400 2.600 4.800" /></>,
  rules: <><path d="M3 5.500h8.500M15.500 5.500H17M3 10h1.500M8.500 10H17M3 14.500h7M14 14.500h3" /><circle cx="13.500" cy="5.500" r="1.900" /><circle cx="6.500" cy="10" r="1.900" /><circle cx="12" cy="14.500" r="1.900" /></>,
  posture: <><path d="M10 2.300l6.500 2.300v4.700c0 4-2.600 6.900-6.500 8.400-3.900-1.500-6.500-4.400-6.500-8.400V4.600z" /><path d="M6 10h2l1.300-2.500 1.800 5 1.200-2.500H14" /></>,
  requests: <><circle cx="8.500" cy="8.500" r="6" /><path d="M8.500 5v3.700l2.400 1.500M14 11.500v6M11 14.500h6" /></>,
  changes: <><path d="M4 2.500h8l4 4v11H4z" /><path d="M12 2.500v4h4M7 12l2 2 4-4.200" /></>,
  keys: <><circle cx="6.500" cy="10" r="3.700" /><path d="M10.200 10H18v3M14.500 10v2.500" /></>,
  updates: <><path d="M10 2.500v9M6.500 8.200L10 11.700l3.500-3.500" /><path d="M3 12.500v4h14v-4" /></>,
  lock: <><rect x="4" y="8.500" width="12" height="9" rx="1.500" /><path d="M6.700 8.500V6a3.300 3.300 0 016.600 0v2.500M10 12v2.500" /></>,
  tokens: <path d="M7 4L2.500 10 7 16M13 4l4.500 6-4.500 6" />,
  audit: <><rect x="3.500" y="3.500" width="13" height="14" rx="1" /><path d="M7.500 2.200h5v2.600h-5zM6.500 8.500h7M6.500 11.500h7M6.500 14.500h4" /></>,
  settings: <><circle cx="10" cy="10" r="2.600" /><path d="M10 2.200v2.300M10 15.500v2.300M2.200 10h2.300M15.500 10h2.300M4.500 4.500l1.600 1.600M13.900 13.900l1.600 1.600M15.500 4.500l-1.600 1.600M6.100 13.900l-1.600 1.600" /></>,
  mine: <><rect x="3.500" y="3.500" width="13" height="9" rx="1" /><path d="M1.500 16h17" /></>,
  access: <><path d="M4.500 17.500v-15h8v15M2.500 17.500h15" /><path d="M10 10v.6M15 6.500v6M12.500 9.500h5" /></>,
  account: <><circle cx="10" cy="6.500" r="3.500" /><path d="M3.500 17.500c0-3.600 2.800-5.600 6.500-5.600s6.500 2 6.500 5.600z" /></>,
  search: <><circle cx="8.800" cy="8.800" r="5.800" /><path d="M13.200 13.200L17.500 17.500" /></>,
  collapse: <path d="M12.500 4.500L7 10l5.500 5.500" />,
  close: <path d="M4.500 4.500l11 11M15.500 4.500l-11 11" />,
};

export function Icon({ name, size = 20 }: { name: string; size?: number }) {
  return (
    <svg className="ic" width={size} height={size} viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {P[name]}
    </svg>
  );
}

/** The ZenTrust mark: a shield around a mesh of three devices. */
export function Mark({ size = 22 }: { size?: number }) {
  return (
    <svg className="ic" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2.200l8 2.900v6c0 4.900-3.200 8.600-8 10.700-4.800-2.100-8-5.800-8-10.700v-6z" />
      <path d="M12 8.300l-3.600 6h7.200z" strokeWidth="1.300" />
      <g fill="currentColor" stroke="none"><circle cx="12" cy="8.300" r="1.700" /><circle cx="8.400" cy="14.300" r="1.700" /><circle cx="15.600" cy="14.300" r="1.700" /></g>
    </svg>
  );
}
