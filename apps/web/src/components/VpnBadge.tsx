// Top bar badge: does traffic leave through Mullvad, and may lookups run (ADR 0024)?
import { useEffect, useState } from "react";
import { api, VpnStatus } from "../api";
import { Icon } from "../icons";

const POLL_MS = 60_000;
const VPN_CHANGED = "osint:vpn-changed"; // the settings page tells the badge about a newer status
export const announceVpn = (s: VpnStatus) => window.dispatchEvent(new CustomEvent<VpnStatus>(VPN_CHANGED, { detail: s }));

/** Short text and colour for a status (null = could not be read). */
export function describeVpn(s: VpnStatus | null): { text: string; tone: string } {
  const green = "border-emerald-800 bg-emerald-950/50 text-emerald-300", amber = "border-amber-800 bg-amber-950/40 text-amber-300";
  if (!s) return { text: "VPN unknown", tone: amber };
  const dns = s.checks.some((c) => c.state === "fail") ? "DNS leak" : "DNS not verified";
  if (s.blocked) return { text: `${s.state === "mullvad" ? dns : "No VPN"}: lookups blocked`, tone: "border-red-800 bg-red-950/50 text-red-300" };
  if (s.state === "mullvad") return s.checks.every((c) => c.state === "ok") ? { text: "Mullvad on", tone: green } : { text: `Mullvad on, ${dns}`, tone: amber };
  return { text: s.state === "unknown" ? "VPN unknown" : "No VPN", tone: amber };
}

export default function VpnBadge({ onOpen }: { onOpen: () => void }) {
  const [s, setS] = useState<VpnStatus | null>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    const show = (v: VpnStatus | null) => { setS(v); setReady(true); };
    const load = () => { if (!document.hidden) api.vpn().then(show).catch(() => show(null)); };
    const changed = (e: Event) => show((e as CustomEvent<VpnStatus>).detail);
    load();
    const t = setInterval(load, POLL_MS);
    document.addEventListener("visibilitychange", load);
    window.addEventListener(VPN_CHANGED, changed);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", load); window.removeEventListener(VPN_CHANGED, changed); };
  }, []);
  if (!ready) return null;
  const d = describeVpn(s);
  return (
    <button onClick={onOpen} title={s?.blocked || [s?.server, s?.location].filter(Boolean).join(" · ") || "VPN & proxy settings"}
      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs ${d.tone}`}>
      <Icon name="lock" size={12} />{d.text}
    </button>
  );
}
