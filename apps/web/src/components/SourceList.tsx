// Every tool (or person) that reported an entity or link, with the dates it did (ADR 0023).
import { Source } from "../api";

const day = (iso: string) => new Date(iso).toLocaleDateString();

export default function SourceList({ sources }: { sources: Source[] }) {
  return (
    <>
      {sources.map((s) => {
        const first = day(s.first_seen), last = day(s.last_seen);
        return (
          <div key={s.source} title={`${s.source}\nfirst: ${new Date(s.first_seen).toLocaleString()}\nlast: ${new Date(s.last_seen).toLocaleString()}`}>
            {s.name} <span className="text-zinc-500">{first === last ? first : `${first} – ${last}`}</span>
          </div>
        );
      })}
    </>
  );
}
