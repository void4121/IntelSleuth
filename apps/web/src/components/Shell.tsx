// The dock's Shell tab: a terminal connected to a real shell on the server (ADR 0029). It is off until someone turns it
// on in a terminal on that machine; then the login is enough (ADR 0032). Output comes over SSE, keys go out as POSTs.
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ShellStatus } from "../api";
import { cssVar, THEME_EVENT } from "../theme";
import { btn, primary } from "../ui";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const bytes = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const colours = () => ({ background: cssVar("--n-950"), foreground: cssVar("--n-200"), cursor: cssVar("--a-400"), selectionBackground: cssVar("--n-700") });

interface Props {
  caseId: number | null;
  open: boolean;
  shellId: string | null;
  setShellId: (id: string | null) => void;
  /** Changes when the user should type here now. */
  focus: number;
}

export default function Shell({ caseId, open, shellId, setShellId, focus }: Props) {
  const [status, setStatus] = useState<ShellStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const check = useCallback(() => { api.shellStatus().then(setStatus).catch((e) => setError(message(e))); }, []);
  useEffect(() => { if (open) check(); }, [open, shellId, check]);
  const ended = useCallback((why: string) => { setShellId(null); setError(why); }, [setShellId]);

  const start = async () => {
    setBusy(true); setError("");
    try { setShellId((await api.openShell(caseId)).id); } catch (x) { setError(message(x)); }
    setBusy(false);
  };

  if (shellId) return <Screen key={shellId} id={shellId} open={open} focus={focus} who={status} onEnd={ended} />;
  if (!open) return null;
  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-auto p-4 text-sm text-zinc-300">
      {error && <p role="alert" className="text-amber-300">{error}</p>}
      {status?.refusal && <>
        <p>{status.refusal}</p>
        <p className="text-zinc-400">In the IntelSleuth folder on that machine, run <code className="text-sky-300">./intelsleuth shell on</code>.</p>
        <button className={btn} onClick={() => { setError(""); check(); }}>Check again</button></>}
      {status?.working && <div className="space-y-2 rounded-md border border-zinc-700 p-3">
        <p>IntelSleuth is still running something in a shell you opened before. It may be waiting for your password.</p>
        <button className={primary} onClick={() => { setError(""); setShellId(status.working); }}>Show that shell</button></div>}
      {status && !status.refusal && <>
        <p>This is a real shell on the machine that runs IntelSleuth, as <b className={status.is_root ? "text-red-300" : ""}>{status.account}</b>{status.is_root && ", which can change anything on it"}.</p>
        <p className="text-amber-300">What you type here skips IntelSleuth's Mullvad and scope checks. If the VPN drops, it keeps running on your normal connection.</p>
        <button className={primary} autoFocus disabled={busy} onClick={() => void start()}>Open shell</button></>}
    </div>
  );
}

interface ScreenProps { id: string; open: boolean; focus: number; who: ShellStatus | null; onEnd: (why: string) => void }

function Screen({ id, open, focus, who, onEnd }: ScreenProps) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<XTerm | null>(null);
  const fit = useRef<() => void>(() => undefined);
  const closing = useRef<ReturnType<typeof setTimeout>>();
  const end = useRef(onEnd);
  end.current = onEnd;

  useEffect(() => {
    clearTimeout(closing.current);
    if (!box.current) return;
    const t = new XTerm({ fontSize: 13, fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", cursorBlink: true, scrollback: 5000, theme: colours() });
    const addon = new FitAddon();
    t.loadAddon(addon); t.open(box.current);
    term.current = t;
    let over = false, elsewhere = false;
    const finish = (why: string) => { if (!over) { over = true; end.current(why); } };

    // One request at a time, so keys arrive in the order they were typed; what is typed meanwhile goes with the next.
    let waiting = "", sending = false;
    const send = async () => {
      if (sending) return;
      sending = true;
      while (waiting && !over) {
        const data = waiting.slice(0, 50_000);
        waiting = waiting.slice(data.length);
        try { await api.shellInput(id, data); }
        catch (e) { waiting = ""; if (!over) t.write(`\r\n\x1b[33m[not sent: ${message(e)}]\x1b[0m\r\n`); }
      }
      sending = false;
    };
    const keys = t.onData((d) => { waiting += d; void send(); });
    t.attachCustomKeyEventHandler((e) => {
      if (e.ctrlKey && !e.altKey && e.code === "Backquote") return false; // the app's key for this dock
      if (e.ctrlKey && e.shiftKey && e.code === "KeyV") return false;      // the browser pastes
      if (e.ctrlKey && e.shiftKey && e.code === "KeyC") {
        if (e.type === "keydown") { e.preventDefault(); if (t.hasSelection()) void navigator.clipboard.writeText(t.getSelection()).catch(() => undefined); }
        return false;
      }
      return true;
    });

    let timer: ReturnType<typeof setTimeout> | undefined;
    const resized = t.onResize(({ cols, rows }) => { clearTimeout(timer); timer = setTimeout(() => { api.shellSize(id, cols, rows).catch(() => undefined); }, 100); });
    fit.current = () => { if (box.current?.offsetParent) addon.fit(); }; // a hidden box has no size
    const watcher = new ResizeObserver(() => fit.current());
    watcher.observe(box.current);
    const recolour = () => { t.options.theme = colours(); };
    window.addEventListener(THEME_EVENT, recolour);

    let position = 0; // after a reconnect the server may repeat output
    const es = new EventSource(api.shellStreamUrl(id));
    es.addEventListener("output", (ev) => {
      const m = ev as MessageEvent<string>, at = Number(m.lastEventId);
      if (at <= position) return;
      position = at;
      t.write(bytes(JSON.parse(m.data) as string));
    });
    es.addEventListener("end", (ev) => {
      es.close();
      elsewhere = !(JSON.parse((ev as MessageEvent<string>).data) as { closed: boolean }).closed;
      finish(elsewhere ? "The shell was opened somewhere else." : "The shell has ended.");
    });
    es.onerror = () => { if (es.readyState === EventSource.CLOSED) finish("The shell has ended."); }; // otherwise the browser retries
    const leave = () => { api.closeShell(id, true).catch(() => undefined); }; // a reload would leave it running unseen
    window.addEventListener("pagehide", leave);
    return () => {
      window.removeEventListener("pagehide", leave);
      over = true; es.close(); clearTimeout(timer); watcher.disconnect(); keys.dispose(); resized.dispose();
      window.removeEventListener(THEME_EVENT, recolour); t.dispose(); term.current = null;
      if (!elsewhere) closing.current = setTimeout(() => { api.closeShell(id).catch(() => undefined); }, 300); // not at once: React's strict mode mounts everything twice in development
    };
  }, [id]);
  useEffect(() => { if (open) { fit.current(); term.current?.focus(); } }, [open, focus]);

  return (
    <div className={`min-h-0 flex-1 flex-col ${open ? "flex" : "hidden"}`}>
      <div className="flex shrink-0 items-center gap-2 border-b border-zinc-800/70 px-3 py-1 text-xs text-amber-300">
        <span>Real shell{who && <> as <b className={who.is_root ? "text-red-300" : ""}>{who.account}</b></>}. What you type here is not covered by the Mullvad and scope checks.</span>
        <button className="ml-auto rounded-md bg-zinc-800 px-2 py-0.5 text-red-300 hover:bg-zinc-700" onClick={() => onEnd("The shell was closed.")}>Close shell</button>
      </div>
      <div className="min-h-0 flex-1 overflow-hidden py-1 pl-3"><div ref={box} className="h-full" /></div>
    </div>
  );
}
