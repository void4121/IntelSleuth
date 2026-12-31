// The command line dock (Ctrl+`): runs IntelSleuth's own tools by typing. It parses lines in the browser (src/cli) and
// calls the same API as the buttons, so scope, Mullvad and login checks are the server's. Not a system shell (ADR 0028).
import { KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, isFinal, Job, Node, PluginInfo, streamJob } from "../api";
import { BUILTINS, Command, complete, findTool, HELP, NMAP_TOOL, parseCommand, plain, Target, Tool, toTarget } from "../cli/command.ts";
import { Catalog, knownFlags, parseNmap } from "../cli/nmap.ts";
import { CommandError } from "../cli/tokenize.ts";
import { Icon } from "../icons";
import { iconBtn } from "../ui";
import Splitter, { useStored } from "./Splitter";

type Tone = "cmd" | "out" | "dim" | "err" | "ok" | "warn";
interface Line { id: number; tone: Tone; text: string }
const TONE: Record<Tone, string> = { cmd: "text-sky-300", out: "text-zinc-200", dim: "text-zinc-500", err: "text-red-300", ok: "text-emerald-300", warn: "text-amber-300" };
const STREAM_TONE = { info: "dim", stdout: "out", stderr: "err", result: "ok" } as const;
const MAX_LINES = 5000;
const LIST_MAX = 200;

interface Props {
  caseId: number;
  caseName: string;
  scope: string;
  nodes: Node[];
  plugins: PluginInfo[];
  graphId: number | null;
  open: boolean;
  onClose: () => void;
  reload: () => void;
  /** Hand a running job to the app, which reports it when it finishes. */
  onDetach: (jobId: number) => void;
  onJobFinished: (j: Job) => void;
  onJobStarted: () => void;
}

const pad = (s: string, n: number) => s.padEnd(n) + (s.length >= n ? " " : "");

export default function Terminal(p: Props) {
  const [lines, setLines] = useState<Line[]>([]);
  const [text, setText] = useState("");
  const [height, setHeight] = useStored("cliH", 280);
  const [busy, setBusy] = useState(false);
  const [following, setFollowing] = useState<number | null>(null);
  const [question, setQuestion] = useState<string | null>(null);
  const history = useRef<string[]>([]); // memory only: it holds case data
  const cursor = useRef(0);
  const input = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const answer = useRef<((yes: boolean) => void) | null>(null);
  const detach = useRef<(() => void) | null>(null);
  const props = useRef(p);
  props.current = p;

  const tools = useMemo<Tool[]>(() => p.plugins.filter((x) => !x.error).flatMap((x) => x.transforms.map((t) => ({ ...t, plugin: x.name }))), [p.plugins]);

  // Tools can print thousands of lines a second: collect them and draw a few times per second.
  const buffer = useRef<Line[]>([]);
  const nextId = useRef(0);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const print = useCallback((t: string, tone: Tone = "out") => {
    buffer.current.push({ id: nextId.current++, tone, text: plain(t) });
    timer.current ??= setTimeout(() => {
      const more = buffer.current;
      buffer.current = []; timer.current = null;
      setLines((prev) => [...prev, ...more].slice(-MAX_LINES));
    }, 40);
  }, []);
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); timer.current = null; detach.current?.(); answer.current?.(false); }, []);
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight }); }, [lines, busy, p.open]);
  useEffect(() => { if (p.open) input.current?.focus(); }, [p.open, busy]);

  const ask = (q: string) => new Promise<boolean>((resolve) => {
    setQuestion(q);
    answer.current = (yes) => { answer.current = null; setQuestion(null); resolve(yes); };
  });

  /** Print a job's output until it ends, or until the user sends it to the background. */
  const follow = (jobId: number) => new Promise<void>((resolve) => {
    let last = 0; // the browser may reconnect and get lines again
    const over = () => { stop(); detach.current = null; setFollowing(null); resolve(); };
    const stop = streamJob(jobId, (l) => { if (l.seq > last) { last = l.seq; print(l.text, STREAM_TONE[l.stream]); } }, (job) => {
      const r = job.result;
      if (r.entities_emitted !== undefined) print(`#${job.id}: ${r.entities_emitted} entities, ${r.edges_emitted ?? 0} links added or updated`, "ok");
      props.current.onJobFinished(job);
      over();
    });
    setFollowing(jobId);
    detach.current = () => { over(); props.current.onDetach(jobId); };
  });

  /** Entity ids for the targets; new ones are added to the case (and so to the graph on screen). */
  const entityIds = async (targets: Target[]) => {
    const ids: number[] = [];
    for (const t of targets) {
      if (t.id !== undefined) { ids.push(t.id); continue; }
      const n = await api.addEntity(p.caseId, t.type, t.value, p.graphId);
      print(`added ${n.type} ${n.value} to the case`, "dim");
      ids.push(n.id);
    }
    if (targets.some((t) => t.id === undefined)) props.current.reload();
    return ids;
  };

  const start = async (tool: Tool, targets: Target[], options: Record<string, unknown>, background: boolean, warnings: string[] = []) => {
    if (!tool.passive) {
      warnings.forEach((w) => print(w, "warn"));
      print(`${tool.name} is ACTIVE: it sends traffic to ${targets.map((t) => t.value).join(", ")}. Only scan systems you are authorised to test.`, "warn");
      if (!(await ask("Run it? [y/N]"))) { print("not started", "dim"); return; }
    }
    const job = await api.startJob(p.caseId, tool.id, await entityIds(targets), options, p.graphId);
    print(`job #${job.id}: ${tool.name}`, "dim");
    props.current.onJobStarted();
    if (background) { props.current.onDetach(job.id); print(`running in the background. "log ${job.id}" shows its output.`, "dim"); }
    else await follow(job.id);
  };

  const help = async (topic?: string) => {
    if (!topic) {
      HELP.forEach(([c, what]) => print(pad(c, 28) + what));
      print("Tab completes, ↑↓ recalls, Ctrl+C stops the run. Add --bg to run in the background, --type to say what a value is.", "dim");
      print("This runs IntelSleuth's tools only. It is not a system shell.", "dim");
      return;
    }
    if (topic.toLowerCase() === "nmap") {
      const c = await api.pluginAction<Catalog>("nmap", "catalog", p.caseId, {});
      print("nmap [flags] <ip, domain, host or CIDR block...>");
      print(`flags: ${knownFlags(c).join("  ")}`);
      print("Files, custom scripts and other flags are not available. Results go to the graph and the Nmap tab's history.", "dim");
      return;
    }
    const line = HELP.find(([c]) => BUILTINS.includes(topic) && c.split(/[ ,]+/).includes(topic));
    if (line) { print(pad(line[0], 28) + line[1]); return; }
    const t = findTool(topic, tools);
    if (!t) throw new CommandError(`no tool called ${topic}`);
    print(`${t.id}: ${t.name} (${t.plugin})`);
    print(t.description);
    print(`takes: ${t.input_types.join(", ")} · ${t.passive ? "passive" : "ACTIVE, needs the target in scope"}`, "dim");
    if (t.needs_options) print("needs options: add --opt key=value, or start it from its own page", "dim");
  };

  const table = (rows: string[], what: string) => {
    if (!rows.length) print(`no ${what}`, "dim");
    rows.slice(0, LIST_MAX).forEach((r) => print(r));
    if (rows.length > LIST_MAX) print(`… ${rows.length - LIST_MAX} more: add words to filter`, "dim");
  };

  const execute = async (c: Command) => {
    const has = (hay: string, words: string[]) => words.every((w) => hay.toLowerCase().includes(w.toLowerCase()));
    switch (c.kind) {
      case "empty": return;
      case "clear": buffer.current = []; setLines([]); return;
      case "help": return help(c.topic);
      case "history": return table(history.current.map((h, i) => `${pad(String(i + 1), 5)}${h}`), "history");
      case "tools": return table(tools.filter((t) => has(`${t.id} ${t.name} ${t.description}`, c.words))
        .map((t) => `${pad(t.id, 38)}${pad(t.passive ? "passive" : "ACTIVE", 9)}${t.name}  [${t.input_types.join(", ")}]`), "matching tools");
      case "ls": return table(p.nodes.filter((n) => (!c.type || n.type === c.type) && has(`${n.type} ${n.value} ${n.label}`, c.words))
        .map((n) => pad(n.type, 16) + n.value), "matching entities");
      case "add": {
        for (const t of c.targets) if (t.id !== undefined) print(`${t.type} ${t.value} is already in the case`, "dim");
        await entityIds(c.targets);
        return;
      }
      case "scope": {
        const entries = p.scope.split("\n").map((s) => s.trim()).filter(Boolean);
        if (!entries.length) print("no scope set: active tools are not restricted in this case", "warn");
        else entries.forEach((s) => print(s));
        return;
      }
      case "vpn": {
        const v = await api.vpn();
        if (v.blocked) print(`blocked: ${v.blocked}`, "err");
        else print(v.state === "mullvad" ? `Mullvad connected: ${[v.server, v.location, v.ip].filter(Boolean).join(", ")}` : "not on Mullvad, and it is not required", v.state === "mullvad" ? "ok" : "warn");
        v.checks.forEach((k) => print(`${pad(k.state, 9)}${k.name}: ${k.detail}`, k.state === "fail" ? "err" : "dim"));
        return;
      }
      case "jobs": return table((await api.jobs(p.caseId)).slice(0, 20).map((j) => `${pad(`#${j.id}`, 7)}${pad(j.status, 11)}${j.target}${j.error ? `  ${j.error}` : ""}`), "runs yet");
      case "log": case "cancel": {
        const job = (await api.jobs(p.caseId)).find((j) => j.id === c.job); // job numbers are app-wide: stay in this case
        if (!job) throw new CommandError(`no recent run #${c.job} in this case`);
        if (c.kind === "log") return follow(job.id);
        if (isFinal(job.status)) throw new CommandError(`#${job.id} is not running`);
        print(`#${job.id} ${(await api.cancelJob(job.id)).status}`, "dim");
        return;
      }
      case "run": return start(c.tool, c.targets, c.options, c.background);
      case "nmap": {
        const tool = tools.find((t) => t.id === NMAP_TOOL) as Tool;
        const { selection, targets: values } = parseNmap(c.words, await api.pluginAction<Catalog>("nmap", "catalog", p.caseId, {}));
        if (!values.length) throw new CommandError('usage: nmap [flags] <target...>. "help nmap" lists the flags.');
        const targets = values.map((v) => toTarget(v, tool.input_types, p.nodes, c.type));
        const pre = await api.pluginAction<{ command: string; warnings: string[] }>("nmap", "preview", p.caseId, { selection, targets: targets.map((t) => t.value) });
        print(pre.command, "dim");
        return start(tool, targets, { selection, label: "command line" }, c.background, pre.warnings);
      }
    }
  };

  const submit = async () => {
    const line = text;
    setText("");
    if (answer.current) { print(`${question} ${line}`, "warn"); answer.current(/^\s*y(es)?\s*$/i.test(line)); return; }
    print(`> ${line}`, "cmd");
    if (line.trim() && history.current.at(-1) !== line) history.current.push(line);
    cursor.current = history.current.length;
    setBusy(true);
    try { await execute(parseCommand(line, tools, p.nodes)); }
    catch (e) { print(e instanceof Error ? e.message : String(e), "err"); }
    setBusy(false);
  };

  const stop = () => {
    if (answer.current) { setText(""); answer.current(false); }
    else if (following !== null) { print("^C stopping…", "dim"); api.cancelJob(following).catch((e: unknown) => print(e instanceof Error ? e.message : String(e), "err")); }
    else { print(`> ${text}^C`, "dim"); setText(""); }
  };

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return;
    const el = e.currentTarget;
    if (e.key === "Enter") { e.preventDefault(); if (!busy || answer.current) void submit(); }
    else if (e.ctrlKey && e.key.toLowerCase() === "c" && el.selectionStart === el.selectionEnd && !window.getSelection()?.toString()) { e.preventDefault(); stop(); }
    else if (e.ctrlKey && e.key.toLowerCase() === "l") { e.preventDefault(); setLines([]); }
    else if (e.key === "Tab" && !e.shiftKey && text && !answer.current) {
      e.preventDefault();
      const found = complete(text, tools, p.nodes);
      if (found.length === 1) setText(`${found[0]} `);
      else if (found.length) {
        let common = found[0];
        while (!found.every((f) => f.toLowerCase().startsWith(common.toLowerCase()))) common = common.slice(0, -1);
        if (common.length > text.length) setText(common);
        else print(found.map((f) => f.slice(text.length - (/\S*$/.exec(text)?.[0].length ?? 0))).join("   "), "dim");
      }
    } else if ((e.key === "ArrowUp" || e.key === "ArrowDown") && !answer.current) {
      e.preventDefault();
      cursor.current = Math.max(0, Math.min(history.current.length, cursor.current + (e.key === "ArrowUp" ? -1 : 1)));
      setText(history.current[cursor.current] ?? "");
    }
  };

  if (!p.open) return null;
  const focusInput = () => { if (!window.getSelection()?.toString()) input.current?.focus(); };
  return (
    <>
      <Splitter axis="y" size={height} setSize={setHeight} min={120} max={700} invert />
      <section aria-label="Command line" style={{ height }} className="flex max-h-[70vh] shrink-0 flex-col border-t border-zinc-800 bg-zinc-950">
        <div className="flex h-8 shrink-0 items-center gap-2 border-b border-zinc-800/70 px-3 text-xs text-zinc-400">
          <Icon name="terminal" size={14} /><span className="font-semibold uppercase tracking-wider">Command line</span>
          <span className="truncate text-zinc-600">{p.caseName}</span>
          <span className="ml-auto flex items-center gap-1">
            {following !== null && <>
              <button className="rounded-md bg-zinc-800 px-2 py-0.5 hover:bg-zinc-700" onClick={() => detach.current?.()}>Send to background</button>
              <button className="rounded-md bg-zinc-800 px-2 py-0.5 text-red-300 hover:bg-zinc-700" onClick={stop}>Stop #{following}</button></>}
            <button className={iconBtn} onClick={p.onClose} title="Hide (Ctrl+`). Running tools continue." aria-label="Hide command line"><Icon name="x" size={14} /></button>
          </span>
        </div>
        <div ref={box} onClick={focusInput} className="min-h-0 flex-1 overflow-auto px-3 py-2 font-mono text-xs leading-5">
          {lines.length === 0 && !busy && <div className="text-zinc-500">Type help, or try: tools subdomain</div>}
          {lines.map((l) => <div key={l.id} className={`whitespace-pre-wrap break-words ${TONE[l.tone]}`}>{l.text || " "}</div>)}
          <div className="flex gap-2">
            <span className={question ? "text-amber-300" : "text-sky-400"}>{question ?? (busy ? "…" : ">")}</span>
            <input ref={input} value={text} onChange={(e) => setText(e.target.value)} onKeyDown={onKey} aria-label="Command" maxLength={4000}
              spellCheck={false} autoComplete="off" autoCapitalize="off" className="min-w-0 flex-1 bg-transparent text-zinc-100 outline-none" />
          </div>
        </div>
      </section>
    </>
  );
}
