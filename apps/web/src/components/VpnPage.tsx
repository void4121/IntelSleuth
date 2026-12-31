// Profile → VPN & proxy (ADR 0024): refuse to run anything without Mullvad, and the proxy for the app's own requests.
import { useEffect, useState } from "react";
import { api, VpnStatus } from "../api";
import { Icon } from "../icons";
import { btn, card, input, page, primary } from "../ui";
import TunnelCard from "./TunnelCard";
import { announceVpn, describeVpn } from "./VpnBadge";

const MULLVAD_PROXY = "socks5://10.64.0.1:1080";

const MARK = {
  ok: { icon: "check", tone: "text-emerald-400" }, fail: { icon: "x", tone: "text-red-400" },
  unknown: { icon: "minus", tone: "text-amber-400" }, skipped: { icon: "minus", tone: "text-zinc-600" },
} as const;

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
    void act(api.setVpn({ ...s, require_vpn: on }), on ? "Mullvad is required" : "Mullvad is no longer required");
  };
  const d = describeVpn(s);
  return (
    <div className={`${page} max-w-3xl`}>
      <div><h1 className="text-xl font-semibold">VPN & proxy</h1>
        <p className="text-sm text-zinc-400">Keep your real IP address out of lookups, scans, web captures and automations.</p></div>

      <section className={`${card} space-y-3`}>
        <div className="flex items-center gap-3">
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs ${d.tone}`}><Icon name="lock" size={12} />{d.text}</span>
          <span className="min-w-0 flex-1 text-sm text-zinc-300">{s.blocked}</span>
          <button className={btn} disabled={busy} onClick={() => void act(api.vpn(true))}>{busy ? "Checking…" : "Check now"}</button>
        </div>
        <ul className="space-y-1.5 text-sm">
          {s.checks.map((c) => (
            <li key={c.name} className="flex items-start gap-2">
              <Icon name={MARK[c.state].icon} size={15} className={`mt-0.5 shrink-0 ${MARK[c.state].tone}`} />
              <span className="text-zinc-200">{c.name}{c.detail && <span className="text-zinc-500"> — {c.detail}</span>}</span>
            </li>))}
        </ul>
        <label className="flex items-start gap-2 text-sm text-zinc-200">
          <input type="checkbox" className="mt-1" checked={s.require_vpn} disabled={busy} onChange={(e) => toggle(e.target.checked)} />
          <span><b>Only run through Mullvad</b><br /><span className="text-zinc-400">Without a confirmed Mullvad connection nothing starts, and running jobs are stopped if it drops.
            The app asks am.i.mullvad.net which address it sees.</span></span>
        </label>
        <label className="flex items-start gap-2 text-sm text-zinc-200">
          <input type="checkbox" className="mt-1" checked={s.dns_strict} disabled={busy || !s.require_vpn} onChange={(e) => void act(api.setVpn({ ...s, dns_strict: e.target.checked }), "Saved")} />
          <span><b>Also block when DNS leaks or can't be checked</b><br /><span className="text-zinc-400">Turn this off only if you use your own DNS server on purpose.</span></span>
        </label>
      </section>

      <TunnelCard say={say} onChanged={() => void act(api.vpn(true))} />

      <section className={`${card} space-y-2`}>
        <h2 className="font-medium">What these checks can't tell you</h2>
        <p className="text-sm text-zinc-400">They show that your address is hidden, not that you are anonymous.</p>
        <ul className="list-disc space-y-1 pl-5 text-sm text-zinc-400">
          <li><b className="text-zinc-300">The PC you are browsing from</b> has its own connection. Links and searches you open use that one:
            {" "}<a className="text-sky-400 hover:underline" href="https://mullvad.net/check" target="_blank" rel="noreferrer">check this PC</a>.</li>
          <li><b className="text-zinc-300">API keys and logins</b> identify you to that service, whatever your address is.</li>
          <li><b className="text-zinc-300">If the VPN drops,</b> stopping a job takes about a second. If you use the Mullvad app, turn on its Lockdown mode to close that gap.</li>
          <li>Tool installs and targets on your own network don't go through this block.</li>
        </ul>
      </section>

      <section className={`${card} space-y-3`}>
        <h2 className="font-medium">Proxy (optional)</h2>
        <p className="text-sm text-zinc-400">Used for the app's own web requests and web captures. Scanner programs (nmap, nuclei, sherlock…) don't use it: they go through the VPN itself.
          Mullvad's proxy only answers while you are connected.</p>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void act(api.setVpn({ ...s, proxy }), proxy.trim() ? "Proxy saved" : "Proxy removed"); }}>
          <input className={`${input} min-w-0 flex-1 font-mono`} aria-label="Proxy address" placeholder="No proxy" value={proxy} onChange={(e) => setProxy(e.target.value)} />
          <button type="button" className={btn} onClick={() => setProxy(MULLVAD_PROXY)}>Use Mullvad's</button>
          <button className={primary} disabled={busy || proxy.trim() === s.proxy}>Save</button>
        </form>
      </section>
    </div>
  );
}
