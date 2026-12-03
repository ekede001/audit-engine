"use strict";
// Adds the Gemini AI review on top of the Slither results. Loads after explain.js.

document.head.append(h("style", {}, `
.tools { display: flex; flex-wrap: wrap; gap: .35rem; margin: .4rem 0 0; }
.tool { font-size: .78rem; padding: .05rem .5rem; border-radius: 99px; border: 1px solid var(--line); background: #fff; }
.tool-gemini { border-color: #6b5bd2; color: #4b3fae; }
.tool-slither { border-color: var(--accent); color: var(--accent); }
.tool.agree { background: #e8f3ec; border-color: #7bb893; color: #1d5a37; }
.tool.review { background: #fff4d6; border-color: #e0b84a; color: #6b4e00; }
`));

const TOOL_NAME = { slither: "Slither", gemini: "Gemini AI", mythril: "Mythril" };
const baseFindingCard = findingCard;

function aiNote(f) {
  if (f.agreement === "corroborated") return "Confirmed by more than one tool, so this is very likely real.";
  if (f.needs_review) return "Found by Gemini AI only. The quoted code matches your source, but AI can be wrong, so check it before acting.";
  return "";
}

findingCard = function (f) {
  const tools = f.tools || [];
  if (!f.explanation && tools.length < 2) return baseFindingCard(f);
  const x = explainFor(f.check);
  const fromSlither = tools.includes("slither");
  const abuse = f.exploit_scenario || x.a;
  return h("article", { class: `finding sev-${f.severity}` },
    h("div", { class: "f-head" }, h("span", { class: "pill" }, SEV_LABEL[f.severity]), h("strong", {}, f.title || x.t)),
    h("div", { class: "tools" },
      tools.map((t) => h("span", { class: `tool tool-${t}` }, TOOL_NAME[t] || t)),
      f.agreement === "corroborated" ? h("span", { class: "tool agree" }, "Tools agree") : null,
      f.needs_review ? h("span", { class: "tool review" }, "AI only: please review") : null),
    h("p", { class: "sev-note" }, `${SEV_MEANING[f.severity] || ""} ${aiNote(f)}`.trim()),
    fsec("What this is", f.explanation || (fromSlither ? x.w : "No explanation was provided.")),
    abuse ? fsec("How it could be abused", abuse) : null,
    f.vulnerable_code
      ? h("div", { class: "fsec" }, h("h4", {}, `Vulnerable code (lines ${f.start_line}-${f.end_line})`), h("pre", { class: "snip" }, f.vulnerable_code))
      : codeSnippet(f),
    fsec("How to fix it", f.recommended_fix || (fromSlither ? x.f : "No fix was suggested.")),
    !f.recommended_fix && x.c ? h("pre", { class: "fixcode" }, x.c) : null,
    fromSlither ? h("details", {}, h("summary", {}, "Technical details from Slither"), h("pre", { class: "desc" }, f.description)) : null,
    f.start_line ? h("button", { type: "button", onclick: () => focusFinding(f) }, "Show in full code") : null);
};

function showAiStatus() {
  const a = state.ai;
  if (!a) return;
  const ok = a.status === "ok";
  setStatus(ok
    ? `Analysis complete. Gemini added ${a.added} finding(s) and confirmed ${a.corroborated} from Slither.`
    : `Slither results are shown. AI review: ${a.message}`);
  $("#chips").append(h("span", { class: "muted" }, ok
    ? `AI review: ${a.added} added, ${a.corroborated} confirmed, ${a.dropped_unverified} dropped (not found in your code)${a.message ? ". " + a.message : ""}`
    : `AI review unavailable: ${a.message}`));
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
    renderAll();
    setStatus("Slither done. Asking Gemini for a second opinion (your code is sent to Google's Gemini API)...");
    try {
      const merged = await api("/scan/ai", payload);
      state.scan = merged; state.ai = merged.ai;
    } catch (e) {
      state.ai = { status: "error", message: e.message };
    }
    renderAll(); showAiStatus();
  } catch (e) {
    showError(e.message); setStatus("");
  } finally {
    document.querySelectorAll("button.primary").forEach((b) => (b.disabled = false));
  }
};
