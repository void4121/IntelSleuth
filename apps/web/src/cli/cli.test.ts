// Run with `npm test` (Node 22.18+ runs TypeScript directly).
import assert from "node:assert/strict";
import { test } from "node:test";
import { complete, parseCommand, plain, type Known, type Tool } from "./command.ts";
import { parseNmap, type Catalog } from "./nmap.ts";
import { tokenize } from "./tokenize.ts";

const tool = (id: string, input_types: string[], passive = true): Tool => ({ id, name: id, description: "", plugin: "", input_types, passive, needs_options: false });
const TOOLS = [tool("recon_tools.subfinder", ["domain"]), tool("vuln_tools.nikto", ["domain", "host", "ip", "url"], false), tool("people.sherlock", ["username"]),
  tool("passive_intel.org_domains", ["company"]), tool("passive_intel.opensanctions", ["person", "company"]), tool("nmap.custom_scan", ["ip", "domain", "host", "netblock"], false),
  tool("a.scan", ["ip"]), tool("b.scan", ["ip"])];
const KNOWN: Known[] = [{ id: 7, type: "domain", value: "example.com" }, { id: 8, type: "person", value: "Jane Doe" }];
const parse = (line: string) => parseCommand(line, TOOLS, KNOWN);
// The parts of plugins/nmap/backend/options.py the tests need, in the same shape.
const CATALOG: Catalog = { is_root: true, options: [
  { id: "scan_type", kind: "choice", choices: { connect: { args: ["-sT"] }, syn: { args: ["-sS"] }, udp: { args: ["-sU"] }, ping_only: { args: ["-sn"] } } },
  { id: "ports", kind: "choice", choices: { top20: { args: ["--top-ports", "20"] }, top100: { args: ["-F"] }, top1000: { args: [] }, all: { args: ["-p-"] }, custom: { args: [] } } },
  { id: "service_version", kind: "flag", args: ["-sV"] },
  { id: "scripts", kind: "choice", choices: { none: { args: [] }, default: { args: ["-sC"] }, vuln: { args: ["--script=vuln"] } } },
  { id: "timing", kind: "choice", choices: { T3: { args: ["-T3"] }, T4: { args: ["-T4"] } } }] };
const nmap = (line: string) => parseNmap(tokenize(line), CATALOG);

test("words and quotes", () => {
  assert.deepEqual(tokenize(`add "Jane Doe"  'a b' O'Brien`), ["add", "Jane Doe", "a b", "O'Brien"]);
  assert.deepEqual(tokenize("nikto https://x.test/?a=1&b=$(id)"), ["nikto", "https://x.test/?a=1&b=$(id)"]); // literal text
  assert.throws(() => tokenize('add "Jane'), /missing closing/);
});

test("shell syntax and system commands are refused", () => {
  for (const line of ["subfinder example.com ; id", "subfinder example.com; id", "subfinder example.com | sh", "subfinder example.com && id", "subfinder example.com > /etc/x", "subfinder example.com &"])
    assert.throws(() => parse(line), /not a system shell/, line);
  for (const line of ["bash", "ls_ -la", "/bin/sh -c id", "sudo id", "$(id)", "run bash -c id"]) assert.throws(() => parse(line), /unknown command or tool/, line);
  for (const line of ["subfinder -oX example.com", "nikto --config=/etc/shadow example.com", "add -x"]) assert.throws(() => parse(line), /unknown option/, line);
  assert.throws(() => parse("nikto $(id)"), /looks like a username/);
  assert.throws(() => parse("nikto `id`"), /looks like a username/);
});

test("runs a tool on known, new and typed targets", () => {
  const targets = (line: string) => { const c = parse(line); assert.equal(c.kind, "run"); return c.kind === "run" ? c.targets : []; };
  assert.deepEqual(targets("subfinder EXAMPLE.com example.com"), [{ type: "domain", value: "example.com", id: 7 }]);
  assert.deepEqual(targets("run recon_tools.subfinder a.b.example.org"), [{ type: "domain", value: "a.b.example.org" }]);
  assert.deepEqual(targets("nikto localhost 192.0.2.1"), [{ type: "host", value: "localhost" }, { type: "ip", value: "192.0.2.1" }]);
  assert.deepEqual(targets(`org_domains "Acme Corp"`), [{ type: "company", value: "Acme Corp" }]);
  assert.throws(() => parse("opensanctions Acme"), /person or a company/);
  assert.deepEqual(targets("opensanctions Acme --type company"), [{ type: "company", value: "Acme" }]);
  assert.throws(() => parse("sherlock 192.0.2.1"), /looks like a ip/);
  assert.throws(() => parse("scan 192.0.2.1"), /ambiguous: a.scan, b.scan/);
  assert.throws(() => parse("subfinder"), /usage/);
});

test("options and job numbers", () => {
  const c = parse("nikto example.com --opt module=recon/a=b --bg");
  assert.ok(c.kind === "run" && c.background && c.options.module === "recon/a=b");
  assert.deepEqual(parse("cancel #12"), { kind: "cancel", job: 12 });
  assert.throws(() => parse("log 1 2"), /usage/);
});

test("nmap flags become a scan builder selection", () => {
  assert.deepEqual(nmap("192.0.2.1"), { selection: { scan_type: "syn", timing: "T3" }, targets: ["192.0.2.1"] });
  assert.deepEqual(nmap("-sTV -p22,80 -T4 --script vuln -v a.test"), { targets: ["a.test"],
    selection: { scan_type: "connect", service_version: true, ports: "custom", custom_ports: "22,80", timing: "T4", scripts: "vuln" } });
  assert.equal(nmap("-p- x").selection.ports, "all");
  assert.equal(nmap("--top-ports 100 x").selection.ports, "top100");
  assert.equal(nmap("-T 4 x").selection.timing, "T4");
  assert.throws(() => nmap("-sS -sU x"), /conflicts/);
  assert.throws(() => nmap("--top-ports 7 x"), /Choose one of: 20, 100, 1000/);
});

test("nmap flags outside the catalog are refused", () => {
  for (const line of ["-oN /root/.ssh/authorized_keys x", "-iL /etc/shadow", "--script-args a=b x", "--datadir /tmp x", "-A x", "--interactive"]) assert.throws(() => nmap(line), /not available/, line);
  for (const s of ["/tmp/evil.nse", "../x", "http-title,/tmp/x"]) assert.throws(() => nmap(`--script=${s} x`), /not available/, s);
});

test("completion and escape codes", () => {
  assert.deepEqual(complete("subf", TOOLS, KNOWN), ["subfinder"]);
  assert.deepEqual(complete("nikto ex", TOOLS, KNOWN), ["nikto example.com"]);
  assert.deepEqual(complete("add jane", TOOLS, KNOWN), ['add "Jane Doe"']);
  assert.equal(plain("\x1b[31mred\x1b[0m \x1b]0;title\x07ok\r\tx"), "red ok\tx");
});
