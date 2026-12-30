// Profile → VPN & proxy (ADR 0024): refuse to run anything without Mullvad, and the proxy for the app's own requests.
import { useEffect, useState } from "react";
import { api, VpnStatus } from "../api";
import { Icon } from "../icons";
import { btn, card, input, page, primary } from "../ui";
import { announceVpn, describeVpn } from "./VpnBadge";

const MULLVAD_PROXY = "socks5://10.64.0.1:1080";

export default function VpnPage({ say }: { say: (m: string) => void }) {
  const [s, setS] = useState<VpnStatus | null>(null);
  const [proxy, setProxy] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (call: Promise<VpnStatus>, done?: string) => {
    setBusy(true);
    try { const r = await call; setS(r); announceVpn(r); if (done) { setProxy(r.proxy); say(done); } }
    catch (e) { say(e instanceof Error ? e.message : String(e)); }
    setBusy(false);
  };
  useEffect(() => {
    api.vpn(true).then((r) => { setS(r); setProxy(r.proxy); announceVpn(r); }).catch((e: unknown) => say(e instanceof Error ? e.message : String(e)));
  }, []);
  if (!s) return <div className="p-6 text-sm text-zinc-500">Checking…</div>;
  const toggle = (on: boolean) => {
    if (!on && !confirm("Allow lookups and scans without Mullvad? Targets and public sources can then see your real IP address.")) return;
    void act(api.setVpn(on, s.proxy), on ? "Mullvad is required" : "Mullvad is no longer required");
  };
  const d = describeVpn(s);
  return (
    <div className={`${page} max-w-3xl`}>
      <div><h1 className="text-xl font-semibold">VPN & proxy</h1>
        <p className="text-sm text-zinc-400">Keep your real IP address out of lookups, scans, web captures and automations.</p></div>

      <section className={`${card} space-y-3`}>
        <div className="flex items-center gap-3">
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs ${d.tone}`}><Icon name="lock" size={12} />{d.text}</span>
          <span className="min-w-0 flex-1 text-sm text-zinc-300">{s.state === "mullvad" ? [s.server, s.location, s.ip].filter(Boolean).join(" · ") : s.blocked}</span>
          <button className={btn} disabled={busy} onClick={() => void act(api.vpn(true))}>{busy ? "Checking…" : "Check now"}</button>
        </div>
        <label className="flex items-start gap-2 text-sm text-zinc-200">
          <input type="checkbox" className="mt-1" checked={s.require_vpn} disabled={busy} onChange={(e) => toggle(e.target.checked)} />
          <span><b>Only run through Mullvad</b><br /><span className="text-zinc-400">Without a confirmed Mullvad connection nothing starts, and running jobs are stopped if it drops.
            The app asks am.i.mullvad.net which address it sees.</span></span>
        </label>
        <p className="text-sm text-zinc-400">Also turn on <b>Lockdown mode</b> in the Mullvad app: stopping a job takes about a second, and only Mullvad's own firewall can
          block traffic in that moment. Not covered here: links you open in your browser, tool installs, and targets on your own local network.</p>
      </section>

      <section className={`${card} space-y-3`}>
        <h2 className="font-medium">Proxy (optional)</h2>
        <p className="text-sm text-zinc-400">Used for the app's own web requests and web captures. Scanner programs (nmap, nuclei, sherlock…) don't use it: they go through the VPN itself.
          Mullvad's proxy only answers while you are connected.</p>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void act(api.setVpn(s.require_vpn, proxy), proxy.trim() ? "Proxy saved" : "Proxy removed"); }}>
          <input className={`${input} min-w-0 flex-1 font-mono`} aria-label="Proxy address" placeholder="No proxy" value={proxy} onChange={(e) => setProxy(e.target.value)} />
          <button type="button" className={btn} onClick={() => setProxy(MULLVAD_PROXY)}>Use Mullvad's</button>
          <button className={primary} disabled={busy || proxy.trim() === s.proxy}>Save</button>
        </form>
      </section>
    </div>
  );
}
