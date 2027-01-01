// The dock below every page (Ctrl+`): IntelSleuth's own command line (needs a case), and a real shell on the machine (ADR 0028/0029).
import { lazy, Suspense } from "react";
import { Case, Job, Node, PluginInfo } from "../api";
import { Icon } from "../icons";
import { iconBtn } from "../ui";
import Splitter, { useStored } from "./Splitter";
import Terminal from "./Terminal";

const Shell = lazy(() => import("./Shell")); // the terminal emulator is only loaded when it is used

export type DockTab = "tools" | "shell";

interface Props {
  current: Case | null;
  nodes: Node[];
  plugins: PluginInfo[];
  graphId: number | null;
  open: boolean;
  tab: DockTab;
  setTab: (t: DockTab) => void;
  shellId: string | null;
  setShellId: (id: string | null) => void;
  shellFocus: number;
  onClose: () => void;
  reload: () => void;
  onDetach: (jobId: number) => void;
  onJobFinished: (j: Job) => void;
  onJobStarted: () => void;
}

export default function CommandDock({ current, open, tab, setTab, shellId, setShellId, shellFocus, onClose, ...rest }: Props) {
  const [height, setHeight] = useStored("cliH", 280);
  const name = (id: DockTab, label: string, title: string) => (
    <button role="tab" aria-selected={tab === id} title={title} onClick={() => setTab(id)}
      className={`h-8 border-b-2 px-2 font-semibold uppercase tracking-wider ${tab === id ? "border-sky-400 text-sky-200" : "border-transparent text-zinc-500 hover:text-zinc-300"}`}>{label}</button>
  );
  return (
    <>
      {open && <Splitter axis="y" size={height} setSize={setHeight} min={120} max={700} invert />}
      {/* hidden, not removed: output and an open shell stay while the dock is closed or the other tab is shown */}
      <section aria-label="Command line" style={{ height }} className={`max-h-[70vh] shrink-0 flex-col border-t border-zinc-800 bg-zinc-950 ${open ? "flex" : "hidden"}`}>
        <div className="flex h-8 shrink-0 items-center gap-1 border-b border-zinc-800/70 px-3 text-xs">
          <Icon name="terminal" size={14} className="mr-1 text-zinc-500" />
          {name("tools", "Tools", "IntelSleuth's own tools, with its scope and VPN checks")}
          {name("shell", "Shell", "A real shell on the machine that runs IntelSleuth")}
          <button className={`${iconBtn} ml-auto`} onClick={onClose} title="Hide (Ctrl+`). What runs continues." aria-label="Hide command line"><Icon name="x" size={14} /></button>
        </div>
        {current ? <Terminal key={current.id} caseId={current.id} scope={current.scope} open={open && tab === "tools"} {...rest} />
          : tab === "tools" && <p className="p-4 text-sm text-zinc-400">The tools here work on a case: create or open one first.</p>}
        <Suspense fallback={null}><Shell caseId={current?.id ?? null} open={open && tab === "shell"} shellId={shellId} setShellId={setShellId} focus={shellFocus} /></Suspense>
      </section>
    </>
  );
}
