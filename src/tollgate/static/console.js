"use strict";
// Agent-supplied text is only ever set through textContent, never parsed as HTML.
const $ = (id) => document.getElementById(id);
let token = "";

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function api(path, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body && JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

// Makes characters that could mislead a reviewer visible.
const reveal = (text) =>
  text.replace(/[\p{Cf}\p{Co}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);

function card(approval) {
  const node = el("article", undefined, "card");
  node.append(el("h3", approval.tool));
  const minutes = Math.max(0, Math.round((approval.expires * 1000 - Date.now()) / 60000));
  node.append(el("p", `${approval.agent} for ${approval.subject} · rule ${approval.reasons.join(", ")} · expires in ${minutes} min`, "meta"));
  node.append(el("pre", reveal(JSON.stringify(approval.arguments, null, 2))));
  const row = el("div", undefined, "row");
  for (const [decision, label] of [["approve", "Approve once"], ["deny", "Deny"]]) {
    const button = el("button", label, decision);
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await api(`/admin/approvals/${approval.id}`, { decision });
        await refresh();
      } catch (error) {
        $("status").textContent = error.message;
        button.disabled = false;
      }
    });
    row.append(button);
  }
  node.append(row);
  return node;
}

let shown = "";
async function refresh() {
  const [{ approvals }, { decisions, quarantined }] = await Promise.all([api("/admin/approvals"), api("/admin/decisions")]);
  // Redraw cards only on change, so a button never moves under the reviewer's cursor or loses focus.
  const key = approvals.map((a) => a.id).join();
  if (key !== shown || !$("approvals").hasChildNodes()) {
    shown = key;
    $("approvals").replaceChildren(...(approvals.length ? approvals.map(card) : [el("p", "Nothing is waiting.", "meta")]));
  }
  $("decisions").replaceChildren(...decisions.map((d) => {
    const row = el("tr");
    row.append(
      el("td", new Date(d.ts * 1000).toLocaleTimeString()), el("td", d.agent), el("td", d.tool),
      el("td", d.effect.replaceAll("_", " "), `effect ${d.effect}`), el("td", d.reasons.join(", ")),
      el("td", (d.labels || []).join(", ") || "–"),
    );
    return row;
  }));
  const held = Object.entries(quarantined);
  $("quarantine").hidden = !held.length;
  $("quarantined").replaceChildren(...held.map(([name, why]) => el("li", `${name}: ${why.replaceAll("_", " ")}`)));
  $("status").textContent = "Connected";
}

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  token = $("token").value.trim();
  try {
    await refresh();
    $("token").value = "";
    $("login").hidden = true;
    $("app").hidden = false;
    setInterval(() => refresh().catch((e) => { $("status").textContent = e.message; }), 2000);
  } catch (error) {
    $("status").textContent = error.message;
  }
});
