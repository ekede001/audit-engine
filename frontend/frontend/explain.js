"use strict";
// Plain-language explanations for Slither findings. Loads after app.js and replaces renderFindings.

const SEV_MEANING = {
  high: "Serious: could let someone steal funds or break the contract. Fix before deploying.",
  medium: "Could cause problems in some situations. Worth fixing.",
  low: "Small risk. Fix when convenient.",
  informational: "Good practice, not a vulnerability.",
  optimization: "Saves gas. No security impact.",
};
const CONF_NOTE = {
  high: "Slither is highly confident about this one.",
  medium: "Slither is moderately confident. Check it by hand.",
  low: "Slither is not very sure. It may be a false alarm.",
};

const CEI = "Update your records first, then send the ETH or call the other contract (checks-effects-interactions). Adding OpenZeppelin's nonReentrant modifier gives extra protection.";
const CEI_CODE = 'uint256 amount = balances[msg.sender];\nbalances[msg.sender] = 0;   // update first\n(bool ok, ) = msg.sender.call{value: amount}("");\nrequire(ok);';
const RE_ABUSE = "An attacker's contract calls this function. When it receives the call, it immediately calls back in, before your records are updated. Each repeat pays out again until the contract is empty.";

const EXPLAIN = {
  "reentrancy-eth": {
    t: "Reentrancy: funds can be drained",
    w: "This function sends ETH to another address before it updates its own records. The receiver can call back into the function while the old balance is still recorded.",
    a: RE_ABUSE, f: CEI, c: CEI_CODE,
  },
  "reentrancy-no-eth": {
    t: "Reentrancy: values change after an outside call",
    w: "This function changes its variables after calling another contract. That contract can call back in and see old, out-of-date values.",
    a: "A malicious contract uses the callback to run this function again while your values are stale, which can break your accounting.",
    f: CEI,
  },
  "reentrancy-benign": {
    t: "Reentrancy (limited impact)",
    w: "A variable is written after an outside call. Slither judges the damage as limited, but the pattern is still risky.",
    f: "Move the variable update before the outside call.",
  },
  "reentrancy-events": {
    t: "Event emitted after an outside call",
    w: "Events are emitted after calling another contract, so on re-entry they can appear in the wrong order. Funds are not at risk, but apps that read events can be misled.",
    f: "Emit the event before the outside call.",
  },
  "arbitrary-send-eth": {
    t: "ETH may be sent to an address anyone can choose",
    w: "This function sends ETH to an address that is not clearly the caller's own, and may have no permission check.",
    a: "If a caller can pick the recipient, or call the function without permission, they can send the contract's money to themselves.",
    f: "Restrict who can call it (for example onlyOwner), or only pay msg.sender their own balance.",
  },
  suicidal: {
    t: "Anyone may be able to destroy this contract",
    w: "selfdestruct can be reached without a proper permission check.",
    a: "An attacker calls it, takes the contract's ETH, and the contract stops working.",
    f: "Remove selfdestruct, or limit it to the owner.",
  },
  "controlled-delegatecall": {
    t: "delegatecall to an address the caller controls",
    w: "delegatecall runs another contract's code using this contract's storage.",
    a: "An attacker passes in their own contract and can overwrite the owner and balances, or drain funds.",
    f: "Only delegatecall fixed, trusted addresses. Never use an address supplied by a caller.",
  },
  "tx-origin": {
    t: "tx.origin used to check permission",
    w: "tx.origin is the wallet that started the transaction, not the contract that called you.",
    a: "An attacker tricks the owner into using a malicious contract. It calls yours, and the check passes because tx.origin is the owner.",
    f: "Use msg.sender for permission checks.",
  },
  "unchecked-lowlevel": {
    t: "A failed call is ignored",
    w: "Low-level calls (call, send) can fail without stopping the transaction. Here the result is never checked.",
    a: "The function carries on as if money was sent when it was not, which leaves wrong balances behind.",
    f: "Check the result.", c: '(bool ok, ) = target.call{value: amount}("");\nrequire(ok, "call failed");',
  },
  "unchecked-transfer": {
    t: "Token transfer result is ignored",
    w: "Some ERC-20 tokens return false instead of failing, and this code does not check the result.",
    a: "A transfer fails silently while your contract records it as done.",
    f: "Use OpenZeppelin's SafeERC20 (safeTransfer, safeTransferFrom).",
  },
  "low-level-calls": {
    t: "Low-level call used",
    w: "call and delegatecall skip safety checks that normal function calls have.",
    f: "Make sure the result is checked and the target is trusted. Prefer calling through an interface.",
  },
  timestamp: {
    t: "Logic depends on the block time",
    w: "Block producers can shift block.timestamp by a few seconds.",
    a: "Only matters when small time differences decide who wins money or a random outcome.",
    f: "Do not use it for randomness or tight deadlines. Leave a margin of minutes.",
  },
  "weak-prng": {
    t: "Predictable randomness",
    w: "Values like block.timestamp or blockhash can be predicted or influenced.",
    a: "An attacker works out the result in the same transaction and only plays when they will win.",
    f: "Use a verifiable randomness source such as Chainlink VRF.",
  },
  "uninitialized-state": {
    t: "A variable is used but never set",
    w: "A state variable is read but nothing ever gives it a value, so it stays at its default (0, false or the zero address).",
    f: "Set it in the constructor.",
  },
  "locked-ether": {
    t: "ETH can get stuck",
    w: "The contract can receive ETH but has no function to send it out.",
    f: "Add a protected withdraw function, or stop the contract from accepting ETH.",
  },
  "missing-zero-check": {
    t: "Address is not checked for zero",
    w: "An address can be set to 0x0 by mistake, which can lock funds or an admin role.",
    f: "Check it.", c: "require(newOwner != address(0), \"zero address\");",
  },
  "calls-loop": {
    t: "Outside call inside a loop",
    w: "If one call fails or runs out of gas, the whole loop fails and the function is blocked for everyone.",
    f: "Let users withdraw for themselves (pull payments), or process in small batches.",
  },
  "divide-before-multiply": {
    t: "Rounding loss in a calculation",
    w: "Dividing before multiplying throws away precision, so amounts can come out too small.",
    f: "Multiply first, divide last.",
  },
  "incorrect-equality": {
    t: "Exact equality on a balance",
    w: "A check like balance == x can be broken by forcing a little ETH into the contract.",
    f: "Use >= or <=, or track balances in your own variables.",
  },
  "unused-return": {
    t: "A returned value is ignored",
    w: "A function returns a result (such as a success flag or amount) and the code throws it away.",
    f: "Check or use the returned value.",
  },
  "solc-version": {
    t: "Compiler version has known problems",
    w: "The pragma allows a Solidity version with known bugs, or a very wide range of versions.",
    f: "Pin one recent, stable version.", c: "pragma solidity 0.8.24;",
  },
  pragma: {
    t: "Different compiler versions in use",
    w: "Files allow different Solidity versions, so behavior can differ between them.",
    f: "Use the same fixed version everywhere.",
  },
  "naming-convention": {
    t: "Naming style",
    w: "Names do not follow Solidity conventions. This is readability only, not a security problem.",
    f: "Rename if you like: contracts in CapWords, functions and variables in mixedCase.",
  },
  "external-function": {
    t: "Function could be external",
    w: "A public function is never called from inside the contract. Marking it external saves a little gas.",
    f: "Change public to external.",
  },
  "constable-states": {
    t: "Variable could be constant",
    w: "A variable is never changed, so it can be marked constant to save gas.",
    f: "Add the constant keyword.",
  },
  "immutable-states": {
    t: "Variable could be immutable",
    w: "A variable is only set once, in the constructor. Marking it immutable saves gas.",
    f: "Add the immutable keyword.",
  },
  "dead-code": {
    t: "Code that is never used",
    w: "A function is never called, which adds clutter and cost.",
    f: "Remove it if you do not need it.",
  },
  assembly: {
    t: "Inline assembly used",
    w: "assembly skips Solidity's safety checks and is easy to get wrong.",
    f: "Keep it small and review it carefully.",
  },
};

function explainFor(check) {
  return EXPLAIN[check] || {
    t: check.replace(/-/g, " ").replace(/^./, (c) => c.toUpperCase()),
    w: `Slither flagged a pattern called "${check}". The technical details below say where and why.`,
    f: "Read the technical details, then look up this name in Slither's detector documentation (github.com/crytic/slither/wiki/Detector-Documentation).",
  };
}

function fsec(label, text) {
  return h("div", { class: "fsec" }, h("h4", {}, label), h("p", {}, text));
}

function codeSnippet(f) {
  const src = state.ingest.files[f.file];
  if (!src || !f.start_line) return null;
  const lines = src.split("\n");
  const last = f.end_line || f.start_line;
  const end = Math.min(last, f.start_line + 13);
  const rows = [];
  for (let n = f.start_line; n <= end; n++) rows.push(String(n).padStart(3, " ") + "  " + (lines[n - 1] ?? ""));
  if (last > end) rows.push("   ...");
  return h("div", { class: "fsec" }, h("h4", {}, `Affected code (lines ${f.start_line}-${last})`), h("pre", { class: "snip" }, rows.join("\n")));
}

function findingCard(f) {
  const x = explainFor(f.check);
  return h("article", { class: `finding sev-${f.severity}` },
    h("div", { class: "f-head" }, h("span", { class: "pill" }, SEV_LABEL[f.severity]), h("strong", {}, x.t)),
    h("p", { class: "sev-note" }, `${SEV_MEANING[f.severity] || ""} ${CONF_NOTE[f.confidence] || ""}`),
    fsec("What this is", x.w),
    x.a ? fsec("How it could be abused", x.a) : null,
    codeSnippet(f),
    fsec("How to fix it", x.f),
    x.c ? h("pre", { class: "fixcode" }, x.c) : null,
    h("details", {}, h("summary", {}, "Technical details from Slither"), h("pre", { class: "desc" }, f.description)),
    f.start_line ? h("button", { type: "button", onclick: () => focusFinding(f) }, "Show in full code") : null);
}

renderFindings = function () {
  const box = $("#findings-list"), title = $("#findings-title");
  box.replaceChildren(); title.textContent = "Findings";
  if (!state.scan) { box.append(h("p", { class: "hint" }, "Slither is still running...")); return; }
  if (!state.fnId) { box.append(h("p", { class: "hint" }, "Select a function to see its findings.")); return; }
  const wide = state.fnId === "__contract";
  title.textContent = wide ? "Contract-wide findings" : `Findings in ${currentFn().name}()`;
  const items = wide ? contractLevel() : state.scan.findings.filter((f) => f.function_id === state.fnId);
  if (!items.length) {
    box.append(h("p", { class: "hint" }, "Slither found nothing here. That does not prove the code is safe."));
    return;
  }
  for (const f of items) box.append(findingCard(f));
};
