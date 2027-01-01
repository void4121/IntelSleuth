// VPN page: import a Mullvad WireGuard config and switch that tunnel on or off (ADR 0026).
import { useEffect, useState } from "react";
import { api, Tunnel } from "../api";
import { Icon } from "../icons";
import { btn, card, danger, input, primary } from "../ui";

const GENERATOR = "https://mullvad.net/en/account/wireguard-config";

export default function TunnelCard({ say, onChanged }: { say: (m: string) => void; onChanged: () => void }) {
  const [t, setT] = useState<Tunnel | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState("");
  const load = () => api.tunnel().then(setT).catch((e: unknown) => say(e instanceof Error ? e.message : String(e)));
  useEffect(() => { void load(); }, []);
  const act = async (label: string, call: () => Promise<Tunnel>, done: string) => {
    setBusy(label);
    try { setT(await call()); setText(""); say(done); } catch (e) { say(e instanceof Error ? e.message : String(e)); void load(); }
    setBusy("");
    onChanged();
  };
  const send = (config: string, name: string) => void act("Connecting…", () => api.importTunnel(config, name), "Connected through Mullvad");
  if (!t) return null;
  return (
    <section className={`${card} space-y-3`}>
      <h2 className="font-medium">Mullvad config</h2>
      <p className="text-sm text-zinc-400">Connects the machine the app runs on, for everything it does. Not needed if the Mullvad app is already connected there.</p>
      {t.problem && <p className="rounded-md border border-amber-800 bg-amber-950/40 px-3 py-2 text-sm text-amber-200">{t.problem}</p>}
      {t.imported && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="min-w-0 flex-1 text-sm text-zinc-200">{t.label || "Imported config"} <span className="text-zinc-500">{t.endpoint} · {t.active ? "connected" : "not connected"}</span></span>
          {t.active
            ? <button className={btn} disabled={!!busy} onClick={() => void act("Disconnecting…", () => api.switchTunnel("down"), "Disconnected")}>Disconnect</button>
            : <button className={primary} disabled={!!busy} onClick={() => void act("Connecting…", () => api.switchTunnel("up"), "Connected through Mullvad")}>Connect</button>}
          <button className={danger} disabled={!!busy} onClick={() => { if (confirm("Disconnect and delete this config, including its key?")) void act("Removing…", api.removeTunnel, "Config removed"); }}>Remove</button>
        </div>
      )}
      {t.imported && (
        <label className="flex items-center gap-2 text-sm text-zinc-300">
          <input type="checkbox" checked={t.reconnect} disabled={!!busy} onChange={(e) => { const on = e.target.checked;
            void act("Saving…", () => api.tunnelReconnect(on), on ? "It will reconnect after a restart" : "It will stay off after a restart"); }} />
          Connect again by itself after a restart
        </label>
      )}
      {!t.problem && (
        <details open={!t.imported} className="space-y-3">
          <summary className="cursor-pointer text-sm text-zinc-300">{t.imported ? "Replace it, for example to change location" : "Import a config"}</summary>
          <ol className="mt-3 list-decimal space-y-1 pl-5 text-sm text-zinc-400">
            <li>Open <a className="text-sky-400 hover:underline" href={GENERATOR} target="_blank" rel="noreferrer">Mullvad's WireGuard config generator</a> and log in with your account number.</li>
            <li>Choose Linux, generate a key, and pick one country, city and server.</li>
            <li>Download the file and choose it below. Keep it private: it holds the key to your VPN.</li>
          </ol>
          <div className="flex flex-wrap items-center gap-3">
            <label className={`${btn} cursor-pointer`}><Icon name="upload" size={14} />Choose .conf file…
              <input type="file" accept=".conf,text/plain" className="hidden" disabled={!!busy}
                onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void f.text().then((c) => send(c, f.name)); }} /></label>
            <span className="text-sm text-zinc-500">It connects right away.</span>
          </div>
          <textarea className={`${input} h-24 w-full font-mono`} aria-label="Config text" placeholder="…or paste the file's text here" spellCheck={false} autoComplete="off" value={text} onChange={(e) => setText(e.target.value)} />
          {text.trim() && <button className={primary} disabled={!!busy} onClick={() => send(text, "")}>Import and connect</button>}
        </details>
      )}
      {busy && <p className="text-sm text-zinc-400">{busy}{busy.startsWith("Connect") && " This can take half a minute."}</p>}
    </section>
  );
}
