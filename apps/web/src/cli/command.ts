// Turns one typed line into a Command. Pure: no network, no DOM. What a command may do is fixed by this list, and
// every command ends in an API call the rest of the UI already makes, with the same checks (ADR 0028).
import { detectType } from "../entityTypes.ts";
import { CommandError, tokenize } from "./tokenize.ts";

export interface Tool { id: string; name: string; description: string; plugin: string; input_types: string[]; passive: boolean; needs_options: boolean }
export interface Known { id: number; type: string; value: string }
export interface Target { type: string; value: string; id?: number } // id: already in the case

export type Command =
  | { kind: "empty" | "clear" | "jobs" | "scope" | "vpn" | "history" }
  | { kind: "help"; topic?: string }
  | { kind: "tools"; words: string[] }
  | { kind: "ls"; type?: string; words: string[] }
  | { kind: "add"; targets: Target[] }
  | { kind: "log" | "cancel"; job: number }
  | { kind: "run"; tool: Tool; targets: Target[]; options: Record<string, string>; background: boolean }
  | { kind: "nmap"; words: string[]; type?: string; background: boolean };

export const HELP: [string, string][] = [
  ["tools [words]", "list the tools you can run, e.g. tools subdomain"],
  ["<tool> <target...>", "run a tool, e.g. subfinder example.com"],
  ["nmap [flags] <target...>", "run nmap with your own flags, e.g. nmap -sV -p 22,80 192.0.2.10"],
  ["add <value...>", "add entities to the case without running anything"],
  ["ls [type] [words]", "list entities of the case, e.g. ls ip"],
  ["jobs", "recent runs in this case"],
  ["log <job>", "show a run's output again, and follow it if it is still running"],
  ["cancel <job>", "stop a run"],
  ["scope", "what active tools may touch in this case"],
  ["vpn", "whether traffic can leave right now, and why not"],
  ["history, clear", "commands typed since you opened the case; empty the screen"],
  ["help <tool>", "what a tool does and what it accepts"],
];
export const BUILTINS = ["help", "tools", "run", "nmap", "add", "ls", "jobs", "log", "cancel", "scope", "vpn", "history", "clear"];
export const NMAP_TOOL = "nmap.custom_scan";

/** Types whose values have a recognisable shape. A value that doesn't look like one is never guessed to be one. */
const SHAPED = new Set(["domain", "host", "ip", "netblock", "asn", "port", "url", "email", "phone", "vulnerability", "software", "certificate"]);

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const shortName = (t: Tool) => t.id.slice(t.id.indexOf(".") + 1);

/** Find a tool by full id ("people.sherlock") or by its short name if only one tool has it. */
export function findTool(name: string, tools: Tool[]): Tool | null {
  const exact = tools.find((t) => same(t.id, name));
  if (exact) return exact;
  const short = tools.filter((t) => same(shortName(t), name));
  if (short.length > 1) throw new CommandError(`${name} is ambiguous: ${short.map((t) => t.id).join(", ")}`);
  return short[0] ?? null;
}

/** Decide what a typed value is: an entity already in the case, the given type, or a guess the tool accepts. */
export function toTarget(value: string, accepts: string[] | null, known: Known[], type?: string): Target {
  if (value.startsWith("-")) throw new CommandError(`unknown option ${value}`);
  const ok = (t: string) => accepts === null || accepts.includes(t);
  const wanted = `${accepts?.join(", ")}`;
  if (type && !ok(type)) throw new CommandError(`this tool does not take a ${type}. It takes: ${wanted}`);
  const guess = detectType(value);
  const matches = known.filter((k) => same(k.value, value) && (type ? k.type === type : ok(k.type)));
  const hit = matches.find((k) => k.type === guess) ?? matches[0];
  if (hit) return { type: hit.type, value: hit.value, id: hit.id };
  if (type) return { type, value };
  if (ok(guess)) return { type: guess, value };
  if (guess === "host" && ok("domain")) return { type: "domain", value };
  if (guess === "domain" && ok("host")) return { type: "host", value };
  if (guess === "username" || guess === "person") {
    const names = (accepts ?? []).filter((t) => !SHAPED.has(t));
    if (names.length === 1) return { type: names[0], value };
    if (names.length === 0 && guess === "username" && ok("host") && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(value)) return { type: "host", value }; // localhost, nas
    if (names.length > 1) throw new CommandError(`is ${JSON.stringify(value)} a ${names.join(" or a ")}? Add --type ${names[0]}`);
  }
  throw new CommandError(`${JSON.stringify(value)} looks like a ${guess}, and this tool takes: ${wanted}`);
}

/** Take --type, --opt key=value and --bg out of the words. */
function flags(words: string[]): { rest: string[]; type?: string; options: Record<string, string>; background: boolean } {
  const rest: string[] = [], options: Record<string, string> = {}, queue = [...words];
  let type: string | undefined, background = false;
  while (queue.length) {
    const w = queue.shift() as string;
    const [name, ...tail] = w.split("=");
    const value = () => { const v = tail.length ? tail.join("=") : queue.shift(); if (!v) throw new CommandError(`${name} needs a value`); return v; };
    if (w === "--bg") background = true;
    else if (name === "--type") type = value().toLowerCase();
    else if (name === "--opt") {
      const [, key, v] = /^([A-Za-z_]\w*)=(.*)$/.exec(value()) ?? [];
      if (!key) throw new CommandError("--opt needs key=value");
      options[key] = v;
    } else rest.push(w);
  }
  return { rest, type, options, background };
}

function jobId(name: string, args: string[]): number {
  const m = /^#?(\d{1,9})$/.exec(args[0] ?? "");
  if (!m || args.length > 1) throw new CommandError(`usage: ${name} <job number>`);
  return Number(m[1]);
}

/** Drop repeats, so one entity is not scanned twice. */
const unique = (ts: Target[]) => ts.filter((t, i) => ts.findIndex((o) => o.type === t.type && o.value === t.value) === i);

/** Parse a line. Throws CommandError with a message for the user. */
export function parseCommand(line: string, tools: Tool[], known: Known[]): Command {
  const words = tokenize(line);
  if (!words.length) return { kind: "empty" };
  const name = words[0].toLowerCase(), args = words.slice(1);
  switch (name) {
    case "help": case "?": return { kind: "help", topic: args[0] };
    case "clear": case "jobs": case "scope": case "vpn": case "history": return { kind: name };
    case "tools": return { kind: "tools", words: args };
    case "log": case "cancel": return { kind: name, job: jobId(name, args) };
    case "ls": {
      const typed = known.some((k) => k.type === args[0]?.toLowerCase());
      return { kind: "ls", type: typed ? args[0].toLowerCase() : undefined, words: typed ? args.slice(1) : args };
    }
    case "add": {
      const f = flags(args);
      if (!f.rest.length) throw new CommandError("usage: add <value...> [--type person]");
      return { kind: "add", targets: unique(f.rest.map((v) => toTarget(v, null, known, f.type))) };
    }
  }
  if (name === "nmap") {
    if (!tools.some((t) => t.id === NMAP_TOOL)) throw new CommandError("the nmap plugin is not loaded");
    const f = flags(args);
    if (Object.keys(f.options).length) throw new CommandError("nmap takes its own flags, not --opt");
    return { kind: "nmap", words: f.rest, type: f.type, background: f.background };
  }
  const wanted = name === "run" ? args[0] : words[0];
  if (!wanted) throw new CommandError("usage: run <tool> <target...>");
  const tool = findTool(wanted, tools);
  if (!tool) throw new CommandError(`unknown command or tool ${JSON.stringify(wanted)}. Type "help" or "tools". For system commands, use the Shell tab.`);
  const f = flags(name === "run" ? args.slice(1) : args);
  if (!f.rest.length) throw new CommandError(`usage: ${shortName(tool)} <${tool.input_types.join(" | ")}>`);
  return { kind: "run", tool, targets: unique(f.rest.map((v) => toTarget(v, tool.input_types, known, f.type))), options: f.options, background: f.background };
}

/** Tab completion of the last word: commands and tools first, then values from the case. */
export function complete(line: string, tools: Tool[], known: Known[]): string[] {
  const m = /^(.*?)(\S*)$/.exec(line);
  const [head, last] = [m?.[1] ?? "", (m?.[2] ?? "").toLowerCase()];
  const names = [...BUILTINS, ...tools.map((t) => (tools.filter((o) => shortName(o) === shortName(t)).length > 1 ? t.id : shortName(t)))];
  const first = head.trim() === "";
  const pool = first || /^\s*(run|help)\s+$/.test(head) ? names : known.map((k) => (/\s/.test(k.value) ? `"${k.value}"` : k.value));
  return [...new Set(pool)].filter((v) => last !== "" && v.toLowerCase().replace(/^"/, "").startsWith(last)).sort().slice(0, 40).map((v) => head + v);
}

// eslint-disable-next-line no-control-regex
const ESCAPES = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)?|[\x00-\x08\x0b-\x1f\x7f]/g;
/** Remove terminal escape codes from tool output: scanned servers control parts of it. */
export const plain = (text: string) => text.replace(ESCAPES, "");
