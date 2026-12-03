"use strict";

const API = (window.API_URL || "http://localhost:8000").replace(/\/$/, "");
const SEVS = ["high", "medium", "low", "informational", "optimization"];
const SEV_LABEL = { high: "High", medium: "Medium", low: "Low", informational: "Info", optimization: "Optimization" };
const $ = (sel) => document.querySelector(sel);
const state = { ingest: null, scan: null, fnId: null, file: null, focus: null };

// Build DOM with text nodes only, so contract source can never inject HTML.
function h(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null) node.append(kid);
  return node;
}

async function api(path, body) {
  let res;
  try {
    res = await fetch(API + path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Cannot reach the analysis server. If it was idle, wait a minute and try again.");
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const msg = data?.error?.message || (Array.isArray(data?.detail) && data.detail[0]?.msg);
    throw new Error(msg || `Request failed (${res.status}).`);
  }
  return data;
}

const setStatus = (t) => { $("#status").textContent = t; };
const showError = (t) => { const e = $("#error"); e.textContent = t; e.hidden = !t; };
const worst = (sevs) => SEVS.find((s) => sevs.includes(s));
const currentFn = () => state.ingest?.functions.find((f) => f.id === state.fnId);
const contractLevel = () => (state.scan?.findings || []).filter((f) => !f.function_id);

async function run(path, body) {
  showError(""); $("#results").hidden = true;
  Object.assign(state, { ingest: null, scan: null, fnId: null, file: null, focus: null });
  document.querySelectorAll("button.primary").forEach((b) => (b.disabled = true));
  try {
    setStatus("Fetching source and listing functions. If the server was idle this can take a minute...");
    const ing = await api(path, body);
    Object.assign(state, { ingest: ing, file: ing.entry_file });
    $("#results").hidden = false;
    renderAll();
    setStatus("Running Slither...");
    state.scan = await api("/scan", { files: ing.files, entry_file: ing.entry_file, compiler_version: ing.compiler_version });
    setStatus("Analysis complete.");
    renderAll();
  } catch (e) {
    showError(e.message); setStatus("");
  } finally {
    document.querySelectorAll("button.primary").forEach((b) => (b.disabled = false));
  }
}

function renderAll() { renderSummary(); renderFunctions(); renderFiles(); renderCode(); renderFindings(); }

function renderSummary() {
  const ing = state.ingest;
  $("#contract-title").textContent = ing.contract_name || "Pasted code";
  const bits = [`solc ${ing.compiler_version}`, ing.origin === "paste" ? "pasted code" : `${ing.chain} ${ing.address}`];
  if (ing.proxy_address) bits.push(`proxy ${ing.proxy_address} (analyzing implementation)`);
  $("#contract-meta").textContent = bits.join(", ");
  const chips = $("#chips"); chips.replaceChildren();
  if (state.scan) {
    for (const s of SEVS) chips.append(h("span", { class: `chip sev-${s}` }, `${SEV_LABEL[s]} ${state.scan.summary[s] || 0}`));
    if (state.scan.dependency_findings_hidden)
      chips.append(h("span", { class: "muted" }, `${state.scan.dependency_findings_hidden} library findings hidden`));
  }
  $("#export").disabled = !state.scan;
}

function fnItem(id, name, meta, counts) {
  const sevs = counts ? Object.keys(counts) : [];
  const total = counts ? Object.values(counts).reduce((a, b) => a + b, 0) : null;
  const w = counts && total ? worst(sevs) : null;
  const badge = h("span", { class: "badge" }, state.scan ? String(total) : "...");
  return h("button", {
    type: "button", class: `fn${w ? " sev-" + w : ""}`, "aria-pressed": String(state.fnId === id),
    onclick: () => selectFn(id),
  }, h("span", { class: "name" }, name), h("span", { class: "meta" }, meta), badge);
}

function renderFunctions() {
  const list = $("#fn-list"); list.replaceChildren();
  const by = state.scan?.by_function || {};
  if (state.scan) list.append(fnItem("__contract", "Contract-wide findings", "not tied to one function", countsOf(contractLevel())));
  let lastContract = null;
  for (const f of state.ingest.functions) {
    if (f.contract !== lastContract) { list.append(h("h3", {}, f.contract)); lastContract = f.contract; }
    list.append(fnItem(f.id, f.is_constructor ? "constructor" : f.name, `${f.visibility} ${f.mutability}`, by[f.id] || {}));
  }
}

function countsOf(findings) {
  const c = {};
  for (const f of findings) c[f.severity] = (c[f.severity] || 0) + 1;
  return c;
}

function renderFiles() {
  const sel = $("#file"); sel.replaceChildren();
  const names = Object.keys(state.ingest.files);
  sel.hidden = names.length < 2;
  for (const n of names) sel.append(h("option", { value: n, ...(n === state.file ? { selected: "" } : {}) }, n));
}

function renderCode(scrollToLine) {
  const box = $("#code"); box.replaceChildren();
  const lines = (state.ingest.files[state.file] ?? "").split("\n");
  const fn = currentFn();
  const sevAt = new Array(lines.length + 2).fill(null);
  for (const f of state.scan?.findings || []) {
    if (f.file !== state.file || !f.start_line) continue;
    for (let l = f.start_line; l <= (f.end_line || f.start_line); l++) {
      if (l < sevAt.length && (!sevAt[l] || SEVS.indexOf(f.severity) < SEVS.indexOf(sevAt[l]))) sevAt[l] = f.severity;
    }
  }
  const frag = document.createDocumentFragment();
  const rows = lines.map((text, i) => {
    const n = i + 1, cls = ["line"];
    if (fn && fn.file === state.file && n >= fn.start_line && n <= fn.end_line) cls.push("in-fn");
    const fo = state.focus;
    if (fo && fo.file === state.file && n >= fo.start && n <= fo.end) cls.push("focus");
    if (sevAt[n]) cls.push("sev-" + sevAt[n]);
    const row = h("div", { class: cls.join(" ") }, h("span", { class: "ln" }, String(n)), h("span", { class: "gut" }), h("span", { class: "tx" }, text || " "));
    frag.append(row);
    return row;
  });
  box.append(frag);
  if (scrollToLine && rows[scrollToLine - 1]) box.scrollTop = Math.max(0, rows[scrollToLine - 1].offsetTop - 60);
}

function renderFindings() {
  const box = $("#findings-list"), title = $("#findings-title"); box.replaceChildren();
  title.textContent = "Findings";
  if (!state.scan) { box.append(h("p", { class: "hint" }, "Slither is still running...")); return; }
  if (!state.fnId) { box.append(h("p", { class: "hint" }, "Select a function to see its findings.")); return; }
  const fn = currentFn();
  title.textContent = state.fnId === "__contract" ? "Contract-wide findings" : `Findings in ${fn.name}`;
  const items = state.fnId === "__contract" ? contractLevel() : state.scan.findings.filter((f) => f.function_id === state.fnId);
  if (!items.length) {
    box.append(h("p", { class: "hint" }, "Slither found nothing here. That does not prove the code is safe."));
    return;
  }
  for (const f of items) {
    const where = f.start_line ? `Show in code (lines ${f.start_line}-${f.end_line || f.start_line})` : null;
    box.append(h("article", { class: `finding sev-${f.severity}` },
      h("div", { class: "f-head" }, h("span", { class: "pill" }, SEV_LABEL[f.severity]), h("strong", {}, f.title),
        h("span", { class: "conf" }, `${f.confidence} confidence`)),
      h("pre", { class: "desc" }, f.description),
      where && h("button", { type: "button", onclick: () => focusFinding(f) }, where)));
  }
}

function selectFn(id) {
  state.fnId = id; state.focus = null;
  const fn = currentFn();
  if (fn && state.ingest.files[fn.file]) state.file = fn.file;
  renderFunctions(); renderFiles(); renderCode(fn?.start_line); renderFindings();
  if (matchMedia("(max-width: 860px)").matches) $("#findings").scrollIntoView({ block: "start" });
}

function focusFinding(f) {
  if (f.file && state.ingest.files[f.file]) state.file = f.file;
  state.focus = { file: f.file, start: f.start_line, end: f.end_line || f.start_line };
  renderFiles(); renderCode(f.start_line);
  if (matchMedia("(max-width: 860px)").matches) $("#code").scrollIntoView({ block: "center" });
}

$("#file").addEventListener("change", (e) => { state.file = e.target.value; renderCode(); });

for (const name of ["address", "paste"]) {
  $(`#tab-${name}`).addEventListener("click", () => {
    for (const other of ["address", "paste"]) {
      $(`#tab-${other}`).setAttribute("aria-selected", String(other === name));
      $(`#panel-${other}`).hidden = other !== name;
    }
  });
}

$("#panel-address").addEventListener("submit", (e) => {
  e.preventDefault();
  run("/contracts/address", { chain: $("#chain").value, address: $("#address").value.trim() });
});

$("#panel-paste").addEventListener("submit", (e) => {
  e.preventDefault();
  const v = $("#compiler").value;
  run("/contracts/paste", { code: $("#code-input").value, compiler_version: v === "auto" ? null : v });
});

$("#export").addEventListener("click", () => {
  const ing = state.ingest, scan = state.scan;
  const report = { contract: ing.contract_name, address: ing.address, chain: ing.chain, compiler: ing.compiler_version,
    summary: scan.summary, functions: scan.functions, findings: scan.findings };
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  h("a", { href: url, download: "audit-report.json" }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
