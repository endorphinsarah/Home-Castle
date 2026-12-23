// Runs ui/app.js against a tiny fake DOM (no browser). Prints "SMOKE OK" when every assertion holds.
const fs = require("fs"), vm = require("vm"), assert = require("assert");
class N {
  constructor(t) { this.tag = t; this.children = []; this.attrs = {}; this.style = {}; this.className = ""; this.value = ""; this.disabled = false; this.scrollTop = 0; this.scrollHeight = 0; this.onclick = null; }
  setAttribute(k, v) { this.attrs[k] = v; if (k === "disabled") this.disabled = true; }
  getAttribute(k) { return this.attrs[k]; }
  append(...k) { this.children.push(...k); }
  replaceChildren(...k) { this.children = [...k]; }
  get firstChild() { return this.children[0]; }
  get textContent() { return txt(this); }
  set textContent(v) { this.children = []; const n = new N("#text"); n.text = String(v); this.children.push(n); }
  addEventListener() {} scrollIntoView() {} remove() {} select() {}
}
const txt = (n) => (n.text !== undefined ? n.text : (n.children || []).map(txt).join("|"));
const find = (n, pred, out = []) => { if (pred(n)) out.push(n); (n.children || []).forEach((c) => find(c, pred, out)); return out; };
const btn = (n, label) => find(n, (x) => x.tag === "button" && txt(x) === label)[0];

function baseState() {
  return { llm: { state: "ready", message: "Ready.", label: "Ready", needs_choice: false }, stages: [1, 2, 3, 4, 5, 6].map((n) => ({ n, id: "s" + n, label: "Stage" + n, status: n === 1 ? "current" : "locked", hint: "later" })), history: [], pending: [], job: { status: "idle" },
    candidates: [{ index: 0, alias: "Wi-Fi", ip: "192.168.1.20", prefix: 24, cidr: "192.168.1.0/24" }], home_connections: [{ index: 0, label: "Wi-Fi: HomeWifi" }], locked_subnet: null, home_confirmed: false, setup: [], inventory: null, summary: null, findings: [], spotlight: [], changes: { headline: "x", lines: [] },
    settings: { theme: "dark", text_scale: 1.2, plain_language: true, first_run_ack: false, idle_unload_minutes: 15, reminder: { enabled: false, every_days: 30, time: "19:00" } },
    status: { model: { dot: "green", label: "Helper ready", state: "ready", can_restart: true }, tools: { scanner: "builtin", mode: "Built-in home network finder" }, network: { ssid: "HomeWifi", label: "Wi-Fi: HomeWifi", connections: [{ index: 0, label: "Wi-Fi: HomeWifi" }], private: true, home: { status: "match", plain: "ok" }, vpn: [] }, offline: { offline: true, label: "Offline" } },
    chips: [{ label: "Check common doors (next step)", kind: "next", value: "" }],
    starter_chips: ["What does this app do?", "Find the devices on my network", "Is everything working?", "What can you never do?"].map((l) => ({ label: l, kind: "ui", value: "about" })),
    device_types: [{ id: "camera", label: "Camera", icon: "C" }, { id: "tv", label: "TV", icon: "T" }], last_zip: null, run_dir: null };
}
async function load(mod) {
  const ids = {}, root = new N("html"), S = baseState(); mod(S);
  const sb = { console, URLSearchParams, Node: N, location: { hash: "#t=abc", pathname: "/" }, history: { replaceState() {} }, setInterval: () => 0, setTimeout: () => 0, Date, JSON, Object, Array, Math, Promise, Set, Map, String, Number, parseInt, Error,
    navigator: { clipboard: { writeText: async (t) => { sb.__copied = t; } } },
    document: { getElementById: (i) => ids[i] || (ids[i] = new N("div")), createElement: (t) => new N(t), createTextNode: (t) => { const n = new N("#text"); n.text = String(t); return n; }, querySelector: () => null, querySelectorAll: () => [], documentElement: root, body: new N("body"), readyState: "complete", addEventListener() {} } };
  sb.window = sb; sb.HH_TOKEN = "abc"; sb.hhClientLog = () => {}; sb.hhShowBootError = () => {};
  sb.calls = []; sb.S = S;
  sb.fetch = async (p, o) => {
    sb.calls.push([p, o && o.body]);
    let j = p === "/api/state" ? sb.S : p === "/api/client-log" ? { ok: true } : p === "/api/selfcheck" ? { overall: "warn", summary: "Works, with a few things you may want to fix.", log_path: "C:\\\\logs\\\\app.log", rows: [{ id: "model", level: "warn", label: "Local helper", plain: "Choose a helper on the setup card.", next_step: "Use the Helper setup card.", link: null }] }
      : p === "/api/explain" ? { text: "Simple words.", source: "built-in" } : p === "/api/audit" ? { entries: [{ when: "Dec 12", kind: "you", text: "You confirmed your home network." }] } : {};
    if (p === "/api/setup/plan") {
      j = { hardware: { best_gpu: { name: "NVIDIA GeForce RTX 3070 Ti", vram_total_mb: 8192, vram_free_mb: 1600 }, ram: { total_mb: 32768 }, free_disk_gb: 3749.2 },
        selection: { pick: { id: "helper-8gb", size_gb: 17.6, label: "17.6 GB helper" }, mode: "partial_offload", speed: "slower",
          reason: "Your computer can run your helper, though it will run a little slower than usual right now.",
          hint: "Closing heavy apps or games can speed it up.", download_label: "17.6 GB download", warnings: [] },
        plain: { headline: "We picked the best AI helper for this computer.",
          speed: "We picked the best AI helper for this computer. Your computer can run your helper, though it will run a little slower than usual right now.",
          hint: "Closing heavy apps or games can speed it up.", size: "about 18 GB",
          time: "About 60 minutes on a typical home connection.", button: "Download the AI helper",
          warnings: [], reuse: false, model_id: "helper-8gb" },
        all_models: [{ id: "helper-8gb", size_gb: 17.6, label: "17.6 GB helper" }] };
    }
    return { ok: true, json: async () => j, statusText: "" };
  };
  vm.createContext(sb);
  vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), sb);
  for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
  return { sb, ids, root };
}
const dev = (ip) => ({ key: "mac:" + ip, ip, display_name: "Camera " + ip, icon: "C", type: "camera", new: true, vendor: "Acme", ports: [23], private_mac: false });
const finding = (extra = {}) => ({ id: "f1", severity: "high", title: "Telnet is open", device_ip: "192.168.1.31", what_it_means: "Anyone nearby could log in.", fix_hint: "Turn it off.", technical: "23/tcp open telnet", verifiable: true, status: "open", ...extra });

(async () => {
  // 1. fresh start: first-run card, theme, text scale, status bar, stages, starter chips
  let { sb, ids, root } = await load(() => {});
  assert(ids.firstrun.className.includes("info") && /DOES/.test(txt(ids.firstrun)) && /NEVER/.test(txt(ids.firstrun)) && btn(ids.firstrun, "Got it"), "first-run card");
  assert(/Looks at the devices/.test(txt(ids.firstrun)) && /Scans the internet/.test(txt(ids.firstrun)), "about lists use subject-verb agreement");
  assert(!/\bScan the internet/.test(txt(ids.firstrun)) && !/\bLook at the devices/.test(txt(ids.firstrun)), "about lists must not use bare infinitives");
  assert.strictEqual(root.attrs["data-theme"], "dark"); assert.strictEqual(root.style.fontSize, "18px");
  const bar = txt(ids.statusbar);
  for (const w of ["Helper ready", "Wi-Fi: HomeWifi", "home \u2713", "Offline mode"]) assert(bar.includes(w), "status bar lacks " + w + ": " + bar);
  assert(!/nmap|Npcap|needs_setup|subnet|CIDR|\/24|adapter/i.test(bar), "status bar still mentions technical network words: " + bar);
  assert(btn(ids.homenet, "Yes, I'm on my home network"), "one-click home confirm button");
  assert(!/Confirm subnet|type the subnet|Detected adapter/i.test(txt(ids.homenet)), "old subnet typing UI is gone");
  const stg = find(ids.stages, (n) => n.className.startsWith("stage "));
  assert.strictEqual(stg.length, 6); assert.strictEqual(stg.filter((n) => n.className.includes("locked")).length, 5);
  assert(stg[1].attrs["aria-label"].includes("locked"), "stage aria-label");
  assert.strictEqual(find(ids.chat, (n) => n.className === "chip").length, 4);
  btn(ids.firstrun, "Got it").onclick(); for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
  assert(sb.calls.some(([p, b]) => p === "/api/settings" && /first_run_ack/.test(b)), "Got it saves the flag");

  // 2. with history: state chips replace starters; first-run hidden once acknowledged; light theme
  ({ sb, ids, root } = await load((S) => { S.history = [{ role: "user", content: "hi" }, { role: "assistant", content: "hello" }]; S.settings.first_run_ack = true; S.settings.theme = "light"; S.settings.text_scale = 1.0; }));
  assert(ids.firstrun.className.includes("hidden")); assert.strictEqual(root.attrs["data-theme"], "light"); assert.strictEqual(root.style.fontSize, "15px");
  const chips = find(ids.chat, (n) => n.className === "chip").map(txt); assert.deepStrictEqual(chips, ["Check common doors (next step)"]);

  // 3. findings: both buttons, details closed in plain mode, open in technical mode, explain posts
  ({ sb, ids } = await load((S) => { S.settings.first_run_ack = true; S.findings = [finding(), finding({ id: "f2", verifiable: false, title: "Other" })]; S.inventory = { devices: [] }; }));
  assert(btn(ids.findings, "Explain more simply") && btn(ids.findings, "Check this fix"));
  let det = find(ids.findings, (n) => n.tag === "details")[0]; assert(!det.attrs.open && det.attrs.open !== "", "details closed in plain mode");
  const verifyBtns = find(ids.findings, (n) => n.tag === "button" && txt(n) === "Check this fix"); assert(!verifyBtns[0].disabled && verifyBtns[1].disabled, "non-verifiable finding has Check this fix disabled");
  btn(ids.findings, "Explain more simply").onclick(); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
  assert(/Simple words/.test(txt(ids.findings)), "explanation shown");
  ({ sb, ids } = await load((S) => { S.settings.first_run_ack = true; S.settings.plain_language = false; S.findings = [finding()]; S.inventory = { devices: [] }; }));
  det = find(ids.findings, (n) => n.tag === "details")[0]; assert(det.attrs.open !== undefined, "details open when plain language is off");

  // 4. job card: estimate + Cancel; error card with Copy details; spotlight inputs
  ({ sb, ids } = await load((S) => { S.settings.first_run_ack = true; S.job = { status: "running", label: "Top-100 scan", elapsed_s: 10, estimate: { seconds: 120, basis: "your last scan" }, cancellable: true, elevated: false }; S.spotlight = [dev("192.168.1.31")]; }));
  assert(/About/.test(txt(ids.job)) && /your last scan/.test(txt(ids.job)) && btn(ids.job, "Cancel look-around"), "job card");
  assert(find(ids.job, (n) => n.attrs && n.attrs.role === "progressbar").length === 1);
  assert(find(ids.spotlight, (n) => n.tag === "input").length === 1 && btn(ids.spotlight, "That's mine") && btn(ids.spotlight, "Not sure"), "spotlight");
  sb.fail({ message: "x", friendly: { code: "scan_failed", title: "The look around did not finish", message: "msg", next_step: "Press Next step and Approve again.", link: null, details: "code=scan_failed" } });
  assert(/look around did not finish/.test(txt(ids.errorcard)) && btn(ids.errorcard, "Copy details"), "error card");
  btn(ids.errorcard, "Copy details").onclick({ target: {} }); await new Promise((r) => setImmediate(r)); assert.strictEqual(sb.__copied, "code=scan_failed");
  sb.fail({ message: "x", friendly: { code: "unknown", title: "Something went wrong", message: "msg", next_step: "Try again." } });
  assert(btn(ids.errorcard, "Dismiss"), "error card Dismiss exists when details are missing");
  btn(ids.errorcard, "Dismiss").onclick();
  assert(ids.errorcard.className.includes("hidden"), "Dismiss hides the error card when details are missing");

  // 5. overlays render: about, settings, audit, selfcheck
  for (const [name, needle] of [["about", "It DOES"], ["settings", "Text size"], ["audit", "You confirmed"], ["selfcheck", "helper"]]) {
    await sb.openOverlay(name); for (let i = 0; i < 4; i++) await new Promise((r) => setImmediate(r));
    assert(txt(ids.overlay).includes(needle), name + " overlay lacks '" + needle + "'");
  }
  // 6. helper setup card stays grandma-plain; technical details stay collapsed
  ({ sb, ids } = await load((S) => {
    S.settings.first_run_ack = true;
    S.llm = { state: "needs_setup", message: "Download the AI helper on the setup card, or use Practice offline.", label: "Download the helper", needs_choice: true };
    S.status.model = { dot: "amber", label: "Download the helper", state: "needs_setup", can_restart: true };
  }));
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
  const setup = txt(ids.modelcard);
  const tech = find(ids.modelcard, (n) => n.tag === "details")[0];
  const defaultSetup = setup.replace(txt(tech) || "", "");
  assert(/We picked the best AI helper for this computer/.test(defaultSetup) && /about 18 GB/.test(defaultSetup) && /typical home connection/.test(defaultSetup), "plain helper setup summary: " + defaultSetup);
  assert(btn(ids.modelcard, "Download the AI helper"), "primary download button");
  assert(/You can stop the download at any time/.test(defaultSetup), "download card says it can be stopped");
  assert(!/Nothing is downloaded until you click Approve/.test(defaultSetup), "download button is the approval");
  assert(!/IQ4_NL|IQ4|Q4_|Q5_|Q6_|Q8_|UD-|K_M|K_XL|GGUF|partial offload|MoE|GiB|VRAM|Or override|GPU:|system RAM|full-GPU/i.test(defaultSetup), "default helper setup still shows jargon: " + defaultSetup);
  assert(!/17\.6 GB helper/.test(defaultSetup), "default view must not list helper options: " + defaultSetup);
  assert(tech && !tech.attrs.open && tech.attrs.open !== "", "technical details closed by default");
  assert(/Technical details/.test(txt(tech)) && /Choose a different helper/.test(txt(tech)), "collapsed technical details");
  assert(/Close other apps/.test(txt(ids.gpucard)) && !/graphics memory|VRAM|GiB|known_heavy|gpu_compute|PID |\.exe/i.test(txt(ids.gpucard)), "gpu card stays plain");

  // 7. approval card: one explanation, no countdown, collapsed details, discovery copy, double-click sends one approve
  const plain = "Look around my home network. Home Castle will find devices that are awake and note their names when it can. It only looks. It changes nothing on any device.";
  ({ sb, ids } = await load((S) => {
    S.settings.first_run_ack = true;
    S.home_confirmed = true;
    S.pending = [{ id: "abc123", action: "inventory_discovery", title: "Look around my home network", command: "Look around my home network",
      plain, origin: "rules", target_count: 1, kind: "scan", expires_in_s: 596 }];
  }));
  const card = txt(ids.approvals);
  assert.strictEqual(card.split(plain).length - 1, 1, "approval explanation appears once: " + card);
  assert(!/expires in/i.test(card) && !/599 seconds|596 seconds/.test(card), "approval card has no countdown: " + card);
  assert(!/Devices in this step/.test(card), "discovery card must not say Devices in this step: " + card);
  const more = find(ids.approvals, (n) => n.tag === "details")[0];
  assert(more && !more.attrs.open && more.attrs.open !== "", "Show more details stays collapsed");
  assert(/Show more details/.test(txt(more)) && /This look stays on your home network/.test(txt(more)), "plain discovery details");
  const approveCalls = [];
  const origFetch = sb.fetch;
  sb.fetch = async (p, o) => {
    if (p === "/api/approve") {
      approveCalls.push(o && o.body);
      await new Promise((r) => setImmediate(r));
      sb.S.pending = [];
      sb.S.job = { status: "running", label: "Look around my home network", elapsed_s: 0 };
      return { ok: true, json: async () => ({ id: "abc123", status: "running" }), statusText: "" };
    }
    if (p === "/api/next") {
      sb.calls.push([p, o && o.body]);
      await new Promise((r) => setImmediate(r));
      return { ok: true, json: async () => ({ proposal: sb.S.pending[0] || null }), statusText: "" };
    }
    return origFetch(p, o);
  };
  await sb.refresh(); await sb.refresh();
  const approveBtn = btn(ids.approvals, "Approve and run");
  assert(approveBtn && approveBtn.onclick, "Approve and run is bound");
  const first = approveBtn.onclick();
  const second = approveBtn.onclick();
  assert.strictEqual(approveBtn.disabled, true, "Approve disables immediately");
  assert.strictEqual(approveBtn.textContent, "Running...", "Approve shows Running...");
  await Promise.all([first, second]);
  for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
  assert.strictEqual(approveCalls.length, 1, "double-click must send one /api/approve, got " + approveCalls.length);
  assert(!/no longer pending/i.test(txt(ids.errorcard) + txt(ids.chat)), "duplicate-fire error must not appear");

  // Re-renders must not stack click handlers: one later click still sends one approve.
  ({ sb, ids } = await load((S) => {
    S.settings.first_run_ack = true;
    S.pending = [{ id: "abc123", action: "inventory_discovery", title: "Look around my home network", command: "Look around my home network",
      plain, origin: "rules", target_count: 1, kind: "scan" }];
  }));
  const laterCalls = [];
  const fetch2 = sb.fetch;
  sb.fetch = async (p, o) => {
    if (p === "/api/approve") { laterCalls.push(o && o.body); sb.S.pending = []; return { ok: true, json: async () => ({}), statusText: "" }; }
    return fetch2(p, o);
  };
  await sb.refresh(); await sb.refresh(); await sb.refresh();
  btn(ids.approvals, "Approve and run").onclick();
  for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r));
  assert.strictEqual(laterCalls.length, 1, "click handler stays bound once across re-renders");

  console.log("SMOKE OK");
})().catch((e) => { console.error("SMOKE FAIL:", e && e.stack || e); process.exit(1); });
