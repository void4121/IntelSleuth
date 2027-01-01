// Permanently delete a case, after typing its name (ADR 0037).
import { FormEvent, useState } from "react";
import { api, Case } from "../api";
import { btn, danger, input } from "../ui";
import Modal from "./Modal";

interface Props { c: Case; onClose: () => void; onDeleted: (c: Case, problems: string[]) => void }

export default function DeleteCaseDialog({ c, onClose, onDeleted }: Props) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const close = () => { if (!busy) onClose(); };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    try { onDeleted(c, (await api.deleteCase(c.id, typed)).problems); }
    catch (err) { setError(err instanceof Error ? err.message : String(err)); setBusy(false); }
  };

  return (
    <Modal title="Delete case" onClose={close}>
      <form onSubmit={submit} className="flex flex-col gap-3 text-sm">
        <p>This permanently deletes <strong className="break-words">{c.name}</strong> and everything in it: entities, links, graphs, notes, evidence files, scan output, job history and the activity log. Running jobs are stopped.</p>
        <p className="text-amber-300">This cannot be undone.</p>
        <p className="text-xs text-zinc-400">Not deleted: backups and reports you already saved, and scans stored in OpenVAS itself.</p>
        <label className="flex flex-col gap-1"><span className="text-zinc-400">Type the name of the case to confirm</span>
          <input autoFocus className={input} value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={c.name} autoComplete="off" spellCheck={false} /></label>
        {error && <p className="break-words text-red-400">{error}</p>}
        <div className="mt-2 flex justify-end gap-2">
          <button type="button" className={btn} onClick={close} disabled={busy}>Cancel</button>
          <button type="submit" className={`${danger} disabled:pointer-events-none`} disabled={busy || typed.trim() !== c.name.trim()}>{busy ? "Deleting…" : "Delete case"}</button>
        </div>
      </form>
    </Modal>
  );
}
