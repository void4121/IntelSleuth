// Turns nmap flags typed by the user into a selection for the nmap plugin's scan builder. Flags are looked up in the
// plugin's own catalog, so anything the builder does not offer (-iL, -oN, custom scripts...) cannot be expressed;
// the plugin validates the selection again before it starts nmap.
import { CommandError } from "./tokenize.ts";

export type Selection = Record<string, string | number | boolean>;
interface Choice { args: string[] }
export interface CatalogOption { id: string; kind: string; args?: string[]; choices?: Record<string, Choice> }
export interface Catalog { options: CatalogOption[]; is_root: boolean }

/** Flags that take a value, written as "--flag value", "--flag=value" or "-p80". */
const WITH_VALUE = ["--top-ports", "--script", "--max-rate", "-p", "-T"];
/** Always added or harmless: accepted and ignored. */
const IGNORED = new Set(["-v", "-vv"]);

function lookup(catalog: Catalog, args: string): [string, string | boolean] | null {
  for (const o of catalog.options) {
    if (o.kind === "flag" && o.args?.join(" ") === args) return [o.id, true];
    for (const [name, c] of Object.entries(o.choices ?? {})) if (c.args.length && c.args.join(" ") === args) return [o.id, name];
  }
  return null;
}

/** Flags the command line understands, for the help text. */
export const knownFlags = (catalog: Catalog): string[] => [
  ...catalog.options.flatMap((o) => (o.kind === "flag" ? [(o.args ?? []).join(" ")] : Object.values(o.choices ?? {}).map((c) => c.args.join(" ")))).filter(Boolean),
  "-p <ports>", "--max-rate <n>"];

/** Split nmap words into the builder selection and the targets. Throws CommandError for anything not in the catalog. */
export function parseNmap(words: string[], catalog: Catalog): { selection: Selection; targets: string[] } {
  // Same defaults as nmap itself, not the builder's: SYN scan as root, normal timing.
  const defaults: Selection = { scan_type: catalog.is_root ? "syn" : "connect", timing: "T3" };
  const chosen: Selection = {}, targets: string[] = [];
  const choose = (id: string, value: string | number | boolean, flag: string) => {
    if (id in chosen && chosen[id] !== value) throw new CommandError(`${flag} conflicts with another flag: only one ${id.replace("_", " ")} setting per scan`);
    chosen[id] = value;
  };
  const queue = words.flatMap((w) => (/^-s[A-Z]{2,}$/.test(w) ? [...w.slice(2)].map((c) => `-s${c}`) : [w])); // -sSV = -sS -sV
  while (queue.length) {
    const w = queue.shift() as string;
    if (!w.startsWith("-")) { targets.push(w); continue; }
    if (IGNORED.has(w)) continue;
    if (w === "-A") throw new CommandError("-A is not available as one flag: use -sV -sC -O");
    const exact = lookup(catalog, w);
    if (exact) { choose(...exact, w); continue; }
    const flag = WITH_VALUE.find((f) => w === f || w.startsWith(`${f}=`) || (f.length === 2 && w.startsWith(f)));
    if (!flag) throw new CommandError(`nmap flag ${w} is not available here. Type "help nmap" for the ones that are.`);
    const value = w === flag ? queue.shift() : w.slice(flag.length).replace(/^=/, "");
    if (!value) throw new CommandError(`${flag} needs a value`);
    if (flag === "-p") { if (value === "-") choose("ports", "all", w); else { choose("ports", "custom", w); choose("custom_ports", value, w); } continue; }
    if (flag === "--max-rate") { choose("max_rate", value, w); continue; }
    const option = { "--script": "scripts", "--top-ports": "ports", "-T": "timing" }[flag] as string;
    const names = Object.keys(catalog.options.find((o) => o.id === option)?.choices ?? {});
    const byName = { "--script": value, "--top-ports": `top${value}`, "-T": `T${value}` }[flag] as string;
    if (names.includes(byName)) choose(option, byName, w);
    else throw new CommandError(`${flag} ${value} is not available. Choose one of: ${names.filter((n) => !["none", "all", "custom"].includes(n)).map((n) => n.replace(/^(top|T)(?=\d)/, "")).join(", ")}`);
  }
  return { selection: { ...defaults, ...chosen }, targets };
}
