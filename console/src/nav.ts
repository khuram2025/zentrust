import { useMemo, useSyncExternalStore } from "react";

// fired after the console changes the address itself; the browser fires popstate for Back and Forward
const CHANGED = "zt-navigate";

function subscribe(notify: () => void) {
  window.addEventListener("popstate", notify);
  window.addEventListener(CHANGED, notify);
  return () => {
    window.removeEventListener("popstate", notify);
    window.removeEventListener(CHANGED, notify);
  };
}

const current = () => location.pathname + location.search;

/** Moves to `url` inside the console without reloading the page. */
export function navigate(url: string, replace = false) {
  if (replace) history.replaceState(null, "", url);
  else history.pushState(null, "", url);
  window.dispatchEvent(new Event(CHANGED));
}

/** The address bar's path and query. Every reader re-renders on in-app navigation and on Back or Forward. */
export function useLocation() {
  const href = useSyncExternalStore(subscribe, current);
  return useMemo(() => {
    const at = href.indexOf("?");
    const search = at < 0 ? "" : href.slice(at);
    return { pathname: at < 0 ? href : href.slice(0, at), search, params: new URLSearchParams(search) };
  }, [href]);
}

/**
 * Follows plain clicks on links to console pages with pushState instead of a page load.
 * Modified clicks, new-tab and download links, other origins and non-console paths are left to the browser.
 */
export function followLinks(isPage: (path: string) => boolean) {
  const click = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target instanceof Element ? e.target.closest("a") : null;
    if (!(a instanceof HTMLAnchorElement) || !a.hasAttribute("href") || a.hasAttribute("download")) return;
    if (a.target && a.target !== "_self") return;
    const url = new URL(a.href, location.href);
    if (url.origin !== location.origin || !isPage(url.pathname.replace(/\/+$/, "") || "/")) return;
    const same = url.pathname + url.search === current();
    if (same && url.hash) return;
    e.preventDefault();
    if (same) return;
    navigate(url.pathname + url.search + url.hash);
    document.querySelectorAll(".page").forEach((p) => p.scrollTo(0, 0));
  };
  document.addEventListener("click", click);
  return () => document.removeEventListener("click", click);
}
