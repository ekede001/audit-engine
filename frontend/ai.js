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
  Object.assign(state, { ingest: null, scan: null, ai: null, fnId: null, file: null, focus: null });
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
