"use strict";
// Shows the AI review results (Gemini + static tools) on top of the Slither results. Loads after explain.js.

document.head.append(h("style", {}, `
.tools { display: flex; flex-wrap: wrap; gap: .35rem; margin: .4rem 0 0; }
.tool { font-size: .78rem; padding: .05rem .5rem; border-radius: 99px; border: 1px solid var(--line); background: #fff; }
.tool-gemini { border-color: #6b5bd2; color: #4b3fae; }
.tool-slither, .tool-mythril { border-color: var(--accent); color: var(--accent); }
.tool.agree { background: #e8f3ec; border-color: #7bb893; color: #1d5a37; }
.cls-confirmed { background: #e8f3ec; border-color: #7bb893; color: #1d5a37; font-weight: 600; }
.cls-likely { background: #fff4d6; border-color: #e0b84a; color: #6b4e00; font-weight: 600; }
.cls-theoretical { background: #eef1f4; border-color: #aab4c0; color: #4a5766; font-weight: 600; }
.fsec p.steps { white-space: pre-wrap; }
.ai-meta { display: block; margin-top: .3rem; }
.src-tools { display: flex; gap: .4rem; }
.codebox.fullscreen { position: fixed; inset: 0; z-index: 50; margin: 0; border-radius: 0; display: flex; flex-direction: column; padding-top: max(1rem, env(safe-area-inset-top)); }
.codebox.fullscreen #code { height: auto; flex: 1; min-height: 0; font-size: 14px; }
#code.wrap .line { width: auto; grid-template-columns: 3.4rem 5px minmax(0, 1fr); }
#code.wrap .line .tx { white-space: pre-wrap; overflow-wrap: anywhere; }
.fguide { border: 1px solid var(--line); border-left: 4px solid var(--accent); border-radius: 6px; padding: .8rem; margin-bottom: .8rem; background: #f7fafb; }
.fguide h3 { margin: 0 0 .3rem; font-size: 1rem; color: var(--ink); }
.fguide ul, .fguide ol { margin: .2rem 0 0; padding-left: 1.2rem; }
.fguide li { margin: .15rem 0; }
.fguide .atk { margin: .3rem 0 .7rem; }
.fguide .atk p { margin: .15rem 0; }
`));

const TOOL_NAME = { slither: "Slither", gemini: "Gemini AI", mythril: "Mythril" };
const CLASS_INFO = {
  confirmed: ["Confirmed", "Backed by static analysis: a tool flagged it, or its key conditions were checked against the code structure. Not tested with a real exploit."],
  likely: ["Likely", "Matches your code and looks real, but no static tool confirmed it. Review it by hand."],
  theoretical: ["Theoretical", "Plausible, but depends on assumptions such as special conditions, other contracts or unusual token behavior."],
};
const baseFindingCard = findingCard;

function classChip(f) {
  const c = CLASS_INFO[f.classification];
  return c ? h("span", { class: `tool cls-${f.classification}`, title: c[1] }, c[0]) : null;
}

function aiNote(f) {
  if (f.agreement === "corroborated") return "More than one tool agrees, so this is very likely real.";
  if (f.needs_review) return "Reported by Gemini AI only. The quoted code matches your source, but AI can be wrong, so check it before acting.";
  return "";
}

function fsecIf(label, text, cls) {
  if (!text || /^(none|n\/a)\.?$/i.test(text.trim())) return null;
  return h("div", { class: "fsec" }, h("h4", {}, label), h("p", cls ? { class: cls } : {}, text));
}

findingCard = function (f) {
  const tools = f.tools || [];
  if (!f.explanation && tools.length < 2) {
    const card = baseFindingCard(f);
    const head = card.querySelector && card.querySelector(".f-head");
    const chip = classChip(f);
    if (head && chip) head.append(chip);
    return card;
  }
  const x = explainFor(f.check);
  const fromStatic = tools.includes("slither") || tools.includes("mythril");
  const related = (f.functions_involved || []).filter((id) => id !== f.function_id);
  return h("article", { class: `finding sev-${f.severity}` },
    h("div", { class: "f-head" }, h("span", { class: "pill" }, SEV_LABEL[f.severity]), h("strong", {}, f.title || x.t)),
    h("div", { class: "tools" },
      classChip(f),
      tools.map((t) => h("span", { class: `tool tool-${t}` }, TOOL_NAME[t] || t)),
      f.agreement === "corroborated" ? h("span", { class: "tool agree" }, "Tools agree") : null),
    h("p", { class: "sev-note" }, `${SEV_MEANING[f.severity] || ""} ${aiNote(f)}`.trim()),
    fsecIf("What this is", f.explanation || (fromStatic ? x.w : "No explanation was provided.")),
    related.length ? fsecIf("Other functions involved", related.join(", ")) : null,
    fsecIf("Rule that gets broken", f.invariant),
    fsecIf("What an attacker needs first", f.preconditions),
    fsecIf("How it could be abused", f.exploit_scenario || x.a, "steps"),
    fsecIf("Effect on funds", f.impact),
    f.vulnerable_code
      ? h("div", { class: "fsec" }, h("h4", {}, `Vulnerable code (lines ${f.start_line}-${f.end_line})`), h("pre", { class: "snip" }, f.vulnerable_code))
      : codeSnippet(f),
    fsecIf("How to fix it", f.recommended_fix || (fromStatic ? x.f : "No fix was suggested.")),
    !f.recommended_fix && x.c ? h("pre", { class: "fixcode" }, x.c) : null,
    f.claims_total ? fsecIf("Checked against the code structure", `${f.claims_verified} of ${f.claims_total} facts behind this finding were confirmed by static analysis.`) : null,
    f.review_note ? fsecIf("Second-opinion review", f.review_note) : null,
    fromStatic ? h("details", {}, h("summary", {}, "Technical details from the static tool"), h("pre", { class: "desc" }, f.description)) : null,
    f.start_line ? h("button", { type: "button", onclick: () => focusFinding(f) }, "Show in full code") : null);
};

// ---- Source box: expand to full screen, wrap long lines ----
(function setupSourceTools() {
  const box = document.querySelector(".codebox");
  if (!box) return;
  const bar = box.querySelector(".codebar"), code = document.querySelector("#code");
  const wrap = h("button", { type: "button" }, "Wrap lines"), big = h("button", { type: "button" }, "Expand");
  bar.insertBefore(h("div", { class: "src-tools" }, wrap, big), bar.querySelector("#file"));
  const setBig = (on) => { box.classList.toggle("fullscreen", on); big.textContent = on ? "Close" : "Expand"; document.body.style.overflow = on ? "hidden" : ""; };
  big.addEventListener("click", () => setBig(!box.classList.contains("fullscreen")));
  wrap.addEventListener("click", () => { const on = code.classList.toggle("wrap"); wrap.textContent = on ? "Scroll sideways" : "Wrap lines"; });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") setBig(false); });
})();

// ---- Function guide: what it is for, how it works, what is wrong, how it could be abused ----
const TOKEN_OP_NAMES = new Set(["transfer", "transferFrom", "safeTransfer", "safeTransferFrom", "safeBatchTransferFrom", "approve", "safeApprove", "increaseAllowance", "decreaseAllowance", "mint", "burn", "burnFrom", "deposit", "withdraw", "redeem", "permit", "flashLoan"]);

function devComment(src, startLine) {
  const lines = src.split("\n"), out = [];
  for (let i = startLine - 2; i >= 0; i--) {
    const t = lines[i].trim();
    if (!t || !(/^(\/\/|\/\*|\*)/.test(t) || t.endsWith("*/"))) break;
    out.unshift(t.replace(/^(\/\/\/?|\/\*\*?|\*\/|\*)\s?/, "").replace(/\*\/$/, "").trim());
  }
  return out.filter(Boolean).join(" ").slice(0, 500);
}

function stepText(c) {
  if (c.kind === "internal") return `Runs the internal step ${c.function}().`;
  if (c.kind === "transfer" || c.kind === "send") return "Sends ETH to an address.";
  if (c.kind === "low_level") return `Makes a low-level ${c.function}${c.sends_eth ? " and sends ETH with it" : ""}.`;
  const base = `Calls ${c.target ? c.target + "." : ""}${c.function}()`;
  return base + (TOKEN_OP_NAMES.has(c.function) ? " (a token operation)." : c.sends_eth ? " and sends ETH." : ".");
}

function whoCanCall(fn, facts) {
  if (fn.visibility === "private" || fn.visibility === "internal") return "Only other code inside this contract can call it.";
  if (!facts) return "Part of the contract's public interface. The access details are still loading.";
  if (facts.guard === "none") return facts.mutability === "view" || facts.mutability === "pure" ? "Anyone can call it. It only reads data." : "Anyone can call it. No access check was found.";
  if (facts.guard.startsWith("modifiers")) return `It uses modifiers (${facts.guard.slice(11)}). Check whether they limit who can call it.`;
  return `Callers are limited by an access check (${facts.guard}).`;
}

function factsLine(facts) {
  if (!facts) return "";
  const parts = [];
  if (facts.reads.length) parts.push(`Reads: ${facts.reads.join(", ")}.`);
  if (facts.writes.length) parts.push(`Changes: ${facts.writes.join(", ")}.`);
  if (facts.writes_after_call.length) parts.push(`Changes ${facts.writes_after_call.join(", ")} after an outside call.`);
  return parts.join(" ");
}

function listSec(label, items, ordered) {
  return h("div", { class: "fsec" }, h("h4", {}, label), h(ordered ? "ol" : "ul", {}, items.map((t) => h("li", {}, t))));
}

function risksSection(mine, ex) {
  const rows = [];
  if (!mine.length) rows.push(h("p", {}, "No findings were reported for this function. That does not prove it is safe."));
  for (const f of mine) {
    const how = f.exploit_scenario || explainFor(f.check).a || "";
    const label = CLASS_INFO[f.classification] ? `, ${CLASS_INFO[f.classification][0].toLowerCase()}` : "";
    rows.push(h("div", { class: "atk" }, h("strong", {}, `${SEV_LABEL[f.severity]}${label}: ${f.title || explainFor(f.check).t}`), how ? h("p", { class: "steps" }, how) : null));
  }
  for (const r of (ex && ex.risks) || []) {
    rows.push(h("div", { class: "atk" }, h("strong", {}, `AI: ${r.title}`),
      r.how_attacker_exploits.length ? h("p", { class: "steps" }, r.how_attacker_exploits.map((x, i) => `${i + 1}. ${x}`).join("\n")) : null,
      r.effect_on_funds ? h("p", {}, `Effect on funds: ${r.effect_on_funds}`) : null,
      r.fix ? h("p", {}, `Fix: ${r.fix}`) : null));
  }
  return h("div", { class: "fsec" }, h("h4", {}, "Vulnerabilities found and how an attacker could use them"), rows);
}

function explainButton(fn, res) {
  if (res.status === "ok") return null;
  const busy = res.status === "loading";
  return h("div", { class: "fsec" },
    h("button", Object.assign({ type: "button", onclick: () => fetchExplain(fn) }, busy ? { disabled: "" } : {}),
      busy ? "Asking Gemini..." : res.status ? "Try the AI explanation again" : "Explain this function with AI"),
    h("p", { class: "hint" }, res.status && !busy ? (res.message || "The AI explanation failed.") : "Gemini reads this function and the whole contract, then explains it in plain language. Your code is sent to Google's Gemini API."));
}

function functionGuide(fn) {
  const facts = (((state.ai || {}).overview || {}).functions || {})[fn.id];
  const mine = state.scan.findings.filter((f) => f.function_id === fn.id || (f.functions_involved || []).includes(fn.id));
  const res = (state.fnAI || {})[fn.id] || {};
  const ex = res.status === "ok" ? res.explanation : null;
  const steps = facts ? [...new Set((facts.calls || []).slice().sort((a, b) => (a.line || 0) - (b.line || 0)).map(stepText))].slice(0, 12) : [];
  return h("section", { class: "fguide" },
    h("h3", {}, `Function guide: ${fn.name}()`),
    h("div", { class: "tools" }, h("span", { class: "tool" }, `${fn.visibility} ${fn.mutability}`), h("span", { class: "tool" }, mine.length ? `${mine.length} finding(s)` : "no findings")),
    fsecIf("What the developers wrote about it", devComment(state.ingest.files[fn.file] || "", fn.start_line)),
    ex ? fsecIf("What it is meant to do (AI)", ex.purpose) : null,
    fsecIf("Who can call it", (ex && ex.who_can_call) || whoCanCall(fn, facts)),
    fsecIf("What it reads and changes", factsLine(facts)),
    ex && ex.how_it_works.length ? listSec("How it works, step by step (AI)", ex.how_it_works, true) : steps.length ? listSec("What the code does, in order", steps, true) : null,
    risksSection(mine, ex),
    ex && ex.things_to_check.length ? listSec("What to check (AI)", ex.things_to_check, false) : null,
    explainButton(fn, res));
}

async function fetchExplain(fn) {
  state.fnAI = state.fnAI || {};
  state.fnAI[fn.id] = { status: "loading" };
  renderFindings();
  const facts = (((state.ai || {}).overview || {}).functions || {})[fn.id];
  const findings = state.scan.findings.filter((f) => f.function_id === fn.id || (f.functions_involved || []).includes(fn.id)).slice(0, 8)
    .map((f) => ({ title: f.title, severity: f.severity, description: (f.explanation || f.description || "").slice(0, 400), exploit_scenario: (f.exploit_scenario || "").slice(0, 400) }));
  const context = [whoCanCall(fn, facts), factsLine(facts)].filter(Boolean);
  try {
    state.fnAI[fn.id] = await api("/explain/function", {
      files: state.ingest.files, entry_file: state.ingest.entry_file, function_id: fn.id, file: fn.file,
      start_line: fn.start_line, end_line: fn.end_line, findings, context,
    });
  } catch (e) {
    state.fnAI[fn.id] = { status: "error", message: e.message };
  }
  if (state.fnId === fn.id) renderFindings();
}

// "How the functions work together": built from whole-contract static analysis, so it also works when the AI step is off.
const HINT_TEXT = {
  unguarded_state_writer: "Anyone can call this and it changes saved data",
  state_write_after_external_call: "Saved data changes after an outside call",
  asset_movement_without_state_write: "Moves assets without recording it in saved data",
  asset_intake_without_state_write: "Receives assets without recording it in saved data",
  shared_state_across_entrypoints: "Saved data changed from several entry points",
  delegatecall: "Uses delegatecall",
  uses_tx_origin: "Uses tx.origin",
  uses_block_timestamp: "Depends on the block time",
};

function overviewCard() {
  const a = state.ai || {}, o = a.overview;
  const shared = (o && o.shared_state) || [], hints = (o && o.observations) || [];
  const summary = a.protocol_summary, rules = a.invariants || [];
  if (!shared.length && !hints.length && !summary && !rules.length) return null;
  const short = (ids) => ids.map((id) => String(id).replace(/^[^.]*\./, "")).join(", ");
  const rows = shared.map((v) => `${v.variable}: changed by ${short(v.written_by)}`
    + (v.read_by.length ? `; read by ${short(v.read_by)}` : "")
    + (v.unguarded_writers.length ? `. Anyone can change it through ${short(v.unguarded_writers)}` : "")
    + (v.after_call_writers.length ? `. Updated after an outside call in ${short(v.after_call_writers)}` : "") + ".");
  const notes = hints.map((x) => `${HINT_TEXT[x.kind] || x.kind}: ${short(String(x.function).split(", "))}`);
  const kinds = (a.protocol_types || []).length ? ` Looks like: ${a.protocol_types.join(", ")}.` : "";
  return h("details", { class: "fsec", open: "" },
    h("summary", {}, `How the whole contract fits together (${shared.length} shared variables, ${hints.length} hints)`),
    summary ? h("div", { class: "fsec" }, h("h4", {}, "What this contract does (AI reading, can be wrong)"), h("p", {}, summary + kinds)) : null,
    rules.length ? h("div", { class: "fsec" }, h("h4", {}, "Rules it depends on (the findings below try to break these)"), h("ul", {}, rules.map((t) => h("li", {}, t)))) : null,
    rows.length ? h("div", { class: "fsec" }, h("h4", {}, "Saved data used by more than one function (static analysis)"), h("ul", {}, rows.map((t) => h("li", {}, t)))) : null,
    notes.length ? h("div", { class: "fsec" }, h("h4", {}, "Things worth checking (hints, not confirmed bugs)"), h("ul", {}, notes.map((t) => h("li", {}, t)))) : null);
}

// Whole-contract view: every finding at once, so nothing depends on picking a single function.
const baseRenderFunctions = renderFunctions;
renderFunctions = function () {
  baseRenderFunctions();
  if (state.scan) $("#fn-list").prepend(fnItem("__all", "All findings", "whole contract, every function", countsOf(state.scan.findings)));
};

const baseRenderFindings = renderFindings;
renderFindings = function () {
  if (state.scan && state.fnId && state.fnId !== "__all" && state.fnId !== "__contract") {
    baseRenderFindings();
    const fn = state.ingest.functions.find((f) => f.id === state.fnId);
    if (fn) $("#findings-list").prepend(functionGuide(fn));
    return;
  }
  if (state.fnId !== "__all" || !state.scan) return baseRenderFindings();
  const box = $("#findings-list"), title = $("#findings-title");
  box.replaceChildren();
  const items = state.scan.findings;
  title.textContent = `All findings (${items.length})`;
  const overview = overviewCard();
  if (overview) box.append(overview);
  if (!items.length) {
    box.append(h("p", { class: "hint" }, "No findings were reported. That does not prove the code is safe."));
    return;
  }
  box.append(h("p", { class: "hint" }, "Every finding across the whole contract, most serious first. Tap a function to see only its findings."));
  for (const f of items) {
    box.append(h("p", { class: "hint" }, f.function_id ? `In ${f.function_id}` : "Contract-wide"), findingCard(f));
  }
};

function showAllByDefault() {
  if (state.scan && !state.fnId) { state.fnId = "__all"; renderFunctions(); renderFindings(); }
}

function showAiStatus() {
  const a = state.ai;
  if (!a) return;
  const ok = a.status === "ok";
  const cc = a.classification_counts || {};
  setStatus(ok
    ? `Analysis complete. Gemini added ${a.added} finding(s) and confirmed ${a.corroborated} from static analysis.`
    : `Slither results are shown. AI review: ${a.message}`);
  const chip = h("span", { class: "muted ai-meta" });
  const parts = [];
  if (ok) {
    if ((a.protocol_types || []).length) parts.push(`Looks like: ${a.protocol_types.join(", ")}${(a.standards || []).length ? " (" + a.standards.join(", ").toUpperCase() + ")" : ""}.`);
    if (Object.keys(cc).length) parts.push(`Confirmed ${cc.confirmed || 0}, likely ${cc.likely || 0}, theoretical ${cc.theoretical || 0}. Nothing is exploit-tested.`);
    const dropped = (a.dropped_unverified || 0) + (a.dropped_refuted || 0) + (a.dropped_by_review || 0);
    if (dropped) parts.push(`${dropped} AI claim(s) removed because they did not match your code.`);
    if (a.message) parts.push(a.message);
  } else {
    parts.push(`AI review unavailable: ${a.message}`);
  }
  chip.textContent = parts.join(" ");
  $("#chips").append(chip);
}

run = async function (path, body) {
  showError(""); $("#results").hidden = true;
  Object.assign(state, { ingest: null, scan: null, ai: null, fnId: null, file: null, focus: null, fnAI: {} });
  document.querySelectorAll("button.primary").forEach((b) => (b.disabled = true));
  try {
    setStatus("Fetching source and listing functions. If the server was idle this can take a minute...");
    const ing = await api(path, body);
    Object.assign(state, { ingest: ing, file: ing.entry_file });
    $("#results").hidden = false;
    renderAll();
    setStatus("Running Slither...");
    const payload = { files: ing.files, entry_file: ing.entry_file, compiler_version: ing.compiler_version };
    state.scan = await api("/scan", payload);
    renderAll(); showAllByDefault();
    setStatus("Slither done. Running the deep AI review across all functions (your code is sent to Google's Gemini API). This can take a minute or two...");
    try {
      const merged = await api("/scan/ai", payload);
      state.scan = merged; state.ai = merged.ai;
    } catch (e) {
      state.ai = { status: "error", message: e.message };
    }
    renderAll(); showAllByDefault(); showAiStatus();
  } catch (e) {
    showError(e.message); setStatus("");
  } finally {
    document.querySelectorAll("button.primary").forEach((b) => (b.disabled = false));
  }
};
