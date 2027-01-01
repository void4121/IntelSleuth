// Nmap tab: scan builder (catalog-driven, plain-English help, live command preview, presets) + history/diff.
import { callAction, definePlugin, host, Job, JobLog, TabProps, ui, useEffect, useMemo, useState } from "@osint/plugin-ui";
import History from "./History";
import type { Catalog, Option, Preview, Selection } from "./types";

const TARGETS = ["ip", "domain", "host", "netblock"];

function NmapTab({ pluginId, caseId, selected, refreshGraph, showShell }: TabProps) {
  const [cat, setCat] = useState<Catalog | null>(null);
  const [sel, setSel] = useState<Selection>({});
  const [preview, setPreview] = useState<Preview | null>(null);
  const [shellOff, setShellOff] = useState("");
  const [error, setError] = useState("");
  const [jobId, setJobId] = useState<number | null>(null);
  const [historyKey, setHistoryKey] = useState(0);
  const targets = selected.filter((n) => TARGETS.includes(n.type));

  useEffect(() => { callAction<Catalog>(pluginId, "catalog").then(setCat).catch((e: unknown) => setError(String(e))); }, [pluginId]);
  useEffect(() => {
    const t = setTimeout(() => {
      callAction<Preview>(pluginId, "preview", { selection: sel, targets: targets.map((n) => n.value) })
        .then((p) => { setPreview(p); setError(""); }).catch((e: unknown) => { setPreview(null); setError(e instanceof Error ? e.message : String(e)); });
    }, 250);
    return () => clearTimeout(t);
  }, [pluginId, sel, targets.map((n) => n.value).join(" ")]); // re-preview when selection or targets change

  const needsShell = preview?.needs_shell ?? false;
  useEffect(() => { if (needsShell) host.shellRefusal().then(setShellOff).catch(() => undefined); }, [needsShell]);

  const groups = useMemo(() => {
    const g: Record<string, Option[]> = {};
    for (const o of cat?.options ?? []) (g[o.group] ??= []).push(o);
    return g;
  }, [cat]);
  const value = (o: Option) => (o.id in sel ? sel[o.id] : o.default ?? (o.kind === "flag" ? false : ""));
  const set = (id: string, v: Selection[string]) => setSel((s) => ({ ...s, [id]: v }));

  const savePreset = async () => {
    const name = prompt("Preset name?");
    if (!name || !cat) return;
    try { const r = await callAction<{ user_presets: Catalog["user_presets"] }>(pluginId, "save_preset", { name, selection: sel }); setCat({ ...cat, user_presets: r.user_presets }); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  const deletePreset = async (name: string) => {
    if (!cat || !confirm(`Delete preset "${name}"?`)) return;
    const r = await callAction<{ user_presets: Catalog["user_presets"] }>(pluginId, "delete_preset", { name });
    setCat({ ...cat, user_presets: r.user_presets });
  };
  const run = async () => {
    if (caseId === null || !preview) return;
    const warn = preview.intrusive ? `\n\nWARNING:\n${preview.warnings.join("\n")}` : "";
    if (!confirm(`Run this ACTIVE scan against ${targets.length} target(s)?\n\n${preview.command}${warn}\n\nOnly scan systems you are authorised to test.`)) return;
    setError("");
    try {
      if (preview.needs_shell) {
        const refusal = await host.shellRefusal(); // it may have been turned on or off since
        setShellOff(refusal);
        if (refusal) return;
      }
      const shell = preview.needs_shell ? await showShell() : null;
      const j = await host.startJob(caseId, "nmap.custom_scan", targets.map((n) => n.id), { selection: sel, label: "builder" }, shell);
      setJobId(j.id);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  const finished = (_job: Job, live: boolean) => { if (live) { refreshGraph(); setHistoryKey((k) => k + 1); } };

  if (!cat) return <p className="p-6 text-sm text-zinc-500">{error || "Loading…"}</p>;
  const presetNames = [...Object.keys(cat.presets), ...Object.keys(cat.user_presets)];
  const portsOpt = cat.options.find((o) => o.id === "ports");
  const portsChoice = portsOpt ? value(portsOpt) : "";

  return (
    <div className="grid gap-4 p-6 xl:grid-cols-2">
      <section className={`${ui.card} space-y-4`}>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-xl font-semibold">Scan builder</h1>
          <select className={ui.input} value="" onChange={(e) => { const n = e.target.value; setSel({ ...(cat.presets[n] ?? cat.user_presets[n] ?? {}) }); }}>
            <option value="">Load preset…</option>{presetNames.map((n) => <option key={n}>{n}</option>)}
          </select>
          <button className={ui.btn} onClick={savePreset}>Save as preset</button>
          <button className={ui.btn} onClick={() => setSel({})}>Reset</button>
          {!cat.is_root && <span className="text-xs text-zinc-500">Options marked root run with sudo in the Shell tab, where you type your password.</span>}
        </div>
        {Object.keys(cat.user_presets).length > 0 && <div className="flex flex-wrap gap-1 text-xs">{Object.keys(cat.user_presets).map((n) => (
          <button key={n} className="rounded bg-zinc-800 px-2 py-0.5 hover:bg-red-900" title="Delete preset" onClick={() => deletePreset(n)}>{n} ✕</button>))}</div>}
        {Object.entries(groups).map(([group, opts]) => (
          <fieldset key={group} className="space-y-2">
            <legend className="text-xs font-semibold uppercase tracking-wide text-zinc-500">{group}</legend>
            {opts.map((o) => <OptionField key={o.id} o={o} v={value(o)} set={set} hidden={o.id === "custom_ports" && portsChoice !== "custom"} />)}
          </fieldset>
        ))}
      </section>
      <div className="space-y-4">
        <section className={`${ui.card} space-y-3`}>
          <h2 className="text-lg font-semibold">Run</h2>
          <p className="text-sm">{targets.length === 0 ? <span className="text-zinc-500">Select ip / domain / host / netblock entities on the Cases page.</span>
            : <>Targets: {targets.map((n) => <span key={n.id} className="mr-2 font-mono text-sky-300">{n.value}</span>)}</>}</p>
          <pre className="whitespace-pre-wrap break-all rounded-md bg-zinc-950 p-2 font-mono text-xs text-zinc-300">{preview?.command ?? "…"}</pre>
          {preview?.warnings.map((w) => <p key={w} className="text-sm text-red-300">⚠ {w}</p>)}
          {needsShell && (shellOff
            ? <p className="text-sm text-amber-300">This scan needs root, so it runs in the Shell tab. {shellOff} The command for that is <code className="text-sky-300">./intelsleuth shell on</code>.</p>
            : <p className="text-sm text-zinc-400">This scan needs root. It runs in the Shell tab below: if it asks for your password, type it there. The scope and VPN checks apply as usual.</p>)}
          {error && <p className="text-sm text-red-400">{error}</p>}
          <button className={preview?.intrusive ? ui.danger : ui.primary} onClick={run} disabled={!preview || targets.length === 0}>Run scan</button>
          {jobId !== null && <JobLog key={jobId} jobId={jobId} onDone={finished} className="h-64 rounded-md bg-zinc-950" />}
        </section>
        {caseId !== null && <History pluginId={pluginId} caseId={caseId} reloadKey={historyKey} />}
      </div>
    </div>
  );
}

function OptionField({ o, v, set, hidden }: { o: Option; v: Selection[string]; set: (id: string, v: Selection[string]) => void; hidden: boolean }) {
  if (hidden) return null;
  if (o.kind === "flag") return (
    <label className="flex gap-2 text-sm">
      <input type="checkbox" checked={v === true} onChange={(e) => set(o.id, e.target.checked)} />
      <span><span className="font-medium">{o.label}</span>{o.needs_root && <span className="ml-1 text-xs text-amber-400">root</span>}
        <span className="block text-xs text-zinc-500">{o.help}</span></span>
    </label>
  );
  if (o.kind === "choice" && o.choices) {
    const cur = o.choices[String(v)];
    return (
      <label className="block text-sm"><span className="font-medium">{o.label}</span>
        <select className={`${ui.input} ml-2`} value={String(v)} onChange={(e) => set(o.id, e.target.value)}>
          {Object.entries(o.choices).map(([k, c]) => <option key={k} value={k}>{k}{c.needs_root ? " (root)" : ""}{c.intrusive ? " ⚠" : ""}</option>)}
        </select>
        {cur && <span className={`block text-xs ${cur.intrusive ? "text-red-300" : "text-zinc-500"}`}>{cur.help}</span>}
      </label>
    );
  }
  return (
    <label className="block text-sm"><span className="font-medium">{o.label}</span>
      <input className={`${ui.input} ml-2 w-48`} type={o.kind === "int" ? "number" : "text"} value={v === null ? "" : String(v)}
        onChange={(e) => set(o.id, o.kind === "int" ? (e.target.value === "" ? null : Number(e.target.value)) : e.target.value)} />
      <span className="block text-xs text-zinc-500">{o.help}</span>
    </label>
  );
}

export default definePlugin({ tabs: { NmapTab } });
