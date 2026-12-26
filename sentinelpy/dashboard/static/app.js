"use strict";
// Alerts contain text sent by attackers. It is only ever inserted as text, never as HTML.

const REFRESH_MS = 5000;
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const GROUPS = [
  { css: "sev-serious", label: "Critical and high", levels: ["critical", "high"] },
  { css: "sev-medium", label: "Medium", levels: ["medium"] },
  { css: "sev-minor", label: "Low and informational", levels: ["low", "informational"] },
];

const $ = (id) => document.getElementById(id);
const form = $("filters");
let timeline = { step: 0, buckets: [] };
let alertRows = [];
let silences = null;
let openAlert = null;
let hasOlder = false;
let requestNumber = 0;
let lastUpdate = null;

// --- Helpers ---------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function svg(tag, attributes = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

const number = (n) => n.toLocaleString("en-US");
const compact = (n) => (n < 10000 ? number(n) : n.toLocaleString("en-US", { notation: "compact", maximumFractionDigits: 1 }));
const capitalize = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const readable = (text) => capitalize((text || "").replaceAll("_", " ").toLowerCase());
const groupOf = (severity) => GROUPS.find((g) => g.levels.includes(severity)) || GROUPS[2];
const sum = (counts, levels) => levels.reduce((total, level) => total + counts[level], 0);

function dateTime(value) {
  const date = new Date(value);
  const options = { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" };
  if (date.getFullYear() !== new Date().getFullYear()) options.year = "numeric";
  return date.toLocaleString(undefined, options);
}

const badge = (severity) => el("span", { className: `badge ${groupOf(severity).css}`, textContent: capitalize(severity) });

function fillTable(table, columns, rows, emptyText) {
  if (!rows.length) {
    table.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { className: "empty", textContent: emptyText }))));
    return;
  }
  const head = el("tr", {}, ...columns.map((c) => el("th", { scope: "col", textContent: c.title, className: c.css || "" })));
  const body = rows.map((row) => {
    const cells = columns.map((c) => el("td", { className: c.css || "" }, c.value(row) ?? ""));
    return el("tr", {}, ...cells);
  });
  table.replaceChildren(el("thead", {}, head), el("tbody", {}, ...body));
}

async function request(url, options) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data?.error || `Request failed (${response.status})`);
  return data;
}

const get = (path, params = {}) => request(`${path}?${new URLSearchParams(params)}`);
const post = (path, data) => request(path, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data),
});

const filters = () => Object.fromEntries(new FormData(form));

// --- Tabs --------------------------------------------------------------------------

const VIEWS = ["overview", "incidents", "alerts", "silenced", "blocked"];

function openView(name) {
  const view = VIEWS.includes(name) ? name : "overview";
  for (const other of VIEWS) {
    const tab = $(`tab-${other}`);
    tab.setAttribute("aria-selected", other === view);
    tab.tabIndex = other === view ? 0 : -1; // the arrow keys reach the others
    $(`view-${other}`).hidden = other !== view;
  }
  form.hidden = view === "silenced" || view === "blocked"; // the filters do not apply there
  $("tooltip").hidden = true;
  history.replaceState(null, "", view === "overview" ? "#" : `#${view}-view`); // survives a reload
}

function setTabCount(name, count, limit = Infinity) {
  $(`tab-${name}`).querySelector("span").textContent = count >= limit ? `${number(limit)}+` : compact(count);
}

$("tabs").addEventListener("click", (event) => {
  const tab = event.target.closest("[role=tab]");
  if (tab) openView(tab.id.slice("tab-".length));
});
$("tabs").addEventListener("keydown", (event) => {
  const current = VIEWS.findIndex((name) => $(`tab-${name}`) === document.activeElement);
  const next = { ArrowLeft: current - 1, ArrowUp: current - 1, ArrowRight: current + 1, ArrowDown: current + 1, Home: 0, End: VIEWS.length - 1 }[event.key];
  if (next === undefined) return;
  event.preventDefault();
  const name = VIEWS[(next + VIEWS.length) % VIEWS.length];
  openView(name);
  $(`tab-${name}`).focus();
});

function openAlerts(severity) {
  form.elements.severity.value = severity;
  openView("alerts");
  refresh(true);
}
$("open-alerts").addEventListener("click", () => openView("alerts"));
$("open-serious").addEventListener("click", () => openAlerts("serious"));
$("view-all").addEventListener("click", () => openView("alerts"));
for (const tile of document.querySelectorAll(".tile")) { // the graph lies above the button's click area
  tile.querySelector(".spark").addEventListener("click", () => tile.querySelector("button")?.click());
}
$("open-incidents").addEventListener("click", () => openView("incidents"));

// --- Small graphs on the totals ----------------------------------------------------

function drawSpark(name, valueOf) {
  const { buckets } = timeline;
  const holder = $(`spark-${name}`);
  const values = buckets.map(valueOf);
  const largest = Math.max(0, ...values);
  if (buckets.length < 2) return holder.replaceChildren();
  const points = values.map((value, i) =>
    `${(i / (values.length - 1)) * 100},${largest ? 38 - (value / largest) * 36 : 38}`);
  const cursor = svg("line", { y1: 0, y2: 40, class: "spark-cursor", visibility: "hidden" });
  const graph = svg("svg", { viewBox: "0 0 100 40", preserveAspectRatio: "none", "aria-hidden": "true" },
    svg("path", { d: `M0,40L${points.join("L")}L100,40Z`, fill: `url(#fill-c-${name})` }),
    svg("path", { d: `M${points.join("L")}`, class: "spark-line" }), cursor);
  graph.addEventListener("pointermove", (event) => {
    const box = graph.getBoundingClientRect();
    const share = Math.max(0, Math.min(1, (event.clientX - box.left) / box.width));
    const index = Math.round(share * (values.length - 1));
    const x = (index / (values.length - 1)) * 100;
    cursor.setAttribute("x1", x);
    cursor.setAttribute("x2", x);
    cursor.setAttribute("visibility", "visible");
    placeTooltip([el("p", { textContent: slotLabel(buckets[index]) }), el("b", { textContent: number(values[index]) })],
      box.left + (x / 100) * box.width, box.top);
  });
  graph.addEventListener("pointerleave", () => {
    cursor.setAttribute("visibility", "hidden");
    $("tooltip").hidden = true;
  });
  holder.replaceChildren(graph, el("span", { textContent: compact(largest) }), el("span", { textContent: "0" }));
}

function drawSparks() {
  drawSpark("alerts", (b) => sum(b.counts, SEVERITIES));
  drawSpark("serious", (b) => sum(b.counts, ["critical", "high"]));
  drawSpark("incidents", (b) => b.incidents);
  drawSpark("sources", (b) => b.sources);
}

// --- Alerts over time --------------------------------------------------------

function slotLabel(bucket) {
  const start = new Date(bucket.start * 1000);
  if (timeline.step >= 86400) {
    const day = { month: "short", day: "numeric", year: "numeric" };
    const from = start.toLocaleDateString(undefined, day);
    if (timeline.step === 86400) return from;
    return `${from} – ${new Date((bucket.start + timeline.step - 1) * 1000).toLocaleDateString(undefined, day)}`;
  }
  const time = { hour: "2-digit", minute: "2-digit" };
  const end = new Date((bucket.start + timeline.step) * 1000);
  return `${start.toLocaleDateString(undefined, { month: "short", day: "numeric" })}, ` +
    `${start.toLocaleTimeString(undefined, time)} – ${end.toLocaleTimeString(undefined, time)}`;
}

function axisLabel(bucket, spansDays) {
  const date = new Date(bucket.start * 1000);
  return spansDays
    ? date.toLocaleDateString(undefined, { month: "short", day: "numeric" })
    : date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function niceMaximum(value) {
  const unit = 10 ** Math.floor(Math.log10(Math.max(value, 1)));
  return Math.max(4, [1, 2, 4, 5, 10].map((m) => m * unit).find((m) => m >= value));
}

// Rounded at the top end only, square at the baseline
function columnPath(x, y, width, height, radius) {
  const r = Math.min(radius, width / 2, height);
  return `M${x},${y + height}V${y + r}Q${x},${y} ${x + r},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + height}Z`;
}

function drawChart() {
  const holder = $("chart");
  const { buckets, step } = timeline;
  if (!buckets.length) {
    holder.replaceChildren(el("p", { className: "empty", textContent: "No alerts match these filters." }));
    return;
  }
  const width = Math.max(holder.clientWidth, 200);
  const plot = { left: 40, top: 8, width: width - 40, height: 180 };
  const totals = buckets.map((b) => sum(b.counts, SEVERITIES));
  const maximum = niceMaximum(Math.max(...totals));
  const scale = plot.height / maximum;
  const band = plot.width / buckets.length;
  const barWidth = Math.max(1, Math.min(24, band - 2));
  const baseline = plot.top + plot.height;
  const root = svg("svg", {
    viewBox: `0 0 ${width} ${baseline + 24}`, height: baseline + 24, tabindex: 0, role: "img",
    "aria-label": `${number(totals.reduce((a, b) => a + b, 0))} alerts over time. Use the arrow keys to read single columns, or open the table below.`,
  });

  for (let i = 0; i <= 4; i++) {
    const value = (maximum / 4) * i;
    const y = baseline - value * scale;
    root.append(svg("line", { x1: plot.left, x2: width, y1: y, y2: y, class: i ? "grid" : "axis" }));
    root.append(svg("text", { x: plot.left - 8, y: y + 4, "text-anchor": "end" }, compact(value)));
  }

  const cursor = svg("rect", { y: plot.top, width: band, height: plot.height, class: "cursor", visibility: "hidden" });
  root.append(cursor);

  buckets.forEach((bucket, i) => {
    const x = plot.left + i * band + (band - barWidth) / 2;
    const parts = GROUPS.map((g) => ({ ...g, count: sum(bucket.counts, g.levels) })).filter((p) => p.count);
    let y = baseline;
    parts.forEach((part, n) => {
      const height = part.count * scale;
      const gap = n ? Math.min(2, height / 2) : 0; // surface shows between stacked segments
      y -= height;
      const isTop = n === parts.length - 1;
      root.append(svg("path", { d: columnPath(x, y, barWidth, height - gap, isTop ? 4 : 0), class: `segment ${part.css}` }));
    });
  });

  const spansDays = step >= 86400 || buckets.length * step > 2 * 86400;
  const every = Math.ceil(64 / band);
  let previous = "";
  for (let i = 0; i < buckets.length; i += every) {
    const text = axisLabel(buckets[i], spansDays);
    const x = plot.left + i * band + band / 2;
    if (text !== previous && x < width - 16) {
      root.append(svg("text", { x, y: baseline + 17, "text-anchor": "middle" }, text));
    }
    previous = text;
  }

  let selected = -1;
  const select = (index) => {
    selected = Math.max(0, Math.min(buckets.length - 1, index));
    const x = plot.left + selected * band;
    cursor.setAttribute("x", x);
    cursor.setAttribute("visibility", "visible");
    const box = root.getBoundingClientRect();
    showTooltip(buckets[selected], box.left + x + band / 2, box.top + plot.top);
  };
  const clear = () => {
    cursor.setAttribute("visibility", "hidden");
    $("tooltip").hidden = true;
  };
  root.addEventListener("pointermove", (event) => {
    const x = event.clientX - root.getBoundingClientRect().left - plot.left;
    if (x < 0) clear(); else select(Math.floor(x / band));
  });
  root.addEventListener("pointerleave", clear);
  root.addEventListener("blur", clear);
  root.addEventListener("keydown", (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!move) return;
    event.preventDefault();
    select(selected < 0 ? (move > 0 ? 0 : buckets.length - 1) : selected + move);
  });
  const hadFocus = holder.contains(document.activeElement);
  clear();
  holder.replaceChildren(root);
  if (hadFocus) root.focus();
}

function showTooltip(bucket, x, y) {
  const rows = GROUPS.map((g) =>
    el("li", { className: g.css }, el("b", { textContent: number(sum(bucket.counts, g.levels)) }), g.label));
  placeTooltip([el("p", { textContent: slotLabel(bucket) }), el("ul", {}, ...rows)], x, y);
}

function placeTooltip(content, x, y) {
  const tooltip = $("tooltip");
  tooltip.replaceChildren(...content);
  tooltip.hidden = false;
  const { width, height } = tooltip.getBoundingClientRect();
  const left = x + 14 + width > window.innerWidth ? x - width - 14 : x + 14;
  tooltip.style.left = `${Math.max(4, left)}px`;
  tooltip.style.top = `${Math.max(4, Math.min(y, window.innerHeight - height - 4))}px`;
}

function drawTimelineTable() {
  const rows = timeline.buckets.filter((b) => sum(b.counts, SEVERITIES)).reverse();
  fillTable($("timeline-table"), [
    { title: "Time", css: "nowrap", value: slotLabel },
    ...SEVERITIES.map((s) => ({ title: capitalize(s), css: "num", value: (b) => number(b.counts[s]) })),
  ], rows, "No alerts match these filters.");
}

// --- Lists and tables -----------------------------------------------------------

function drawBars(list, items) {
  if (!items.length) {
    list.replaceChildren(el("li", { className: "empty", textContent: "Nothing to show." }));
    return;
  }
  const largest = items[0].count;
  list.replaceChildren(...items.map((item) => {
    const bar = svg("svg", { "aria-hidden": "true" }, svg("rect", { width: `${(item.count / largest) * 100}%`, height: 6, rx: 3 }));
    const button = el("button", { type: "button", title: `${item.label} (${item.key}): show only these alerts` },
      el("span", { className: "name", textContent: item.label }),
      el("span", { className: "count", textContent: number(item.count) }), bar);
    button.addEventListener("click", () => searchFor(item.key));
    return el("li", {}, button);
  }));
}

function searchFor(text) {
  form.elements.q.value = text;
  openView("alerts");
  refresh(true);
}

function linkTo(text, action) {
  const button = el("button", { type: "button", className: "link", textContent: text });
  button.addEventListener("click", (event) => { event.stopPropagation(); action(); });
  return button;
}

function drawIncidents(incidents) {
  setTabCount("incidents", incidents.length, 20);
  fillTable($("incidents"), [
    { title: "Incident", css: "nowrap", value: (i) => linkTo(i.incident_id, () => searchFor(i.incident_id)) },
    { title: "Severity", value: (i) => badge(i.severity) },
    { title: "Attacker", css: "nowrap", value: (i) => i.attacker },
    { title: "Phases", value: (i) => i.phases.map(readable).join(" → ") },
    { title: "Alerts", css: "num", value: (i) => number(i.alerts) },
    { title: "Targets", css: "num", value: (i) => number(i.targets) },
    { title: "Last seen", css: "nowrap", value: (i) => dateTime(i.last_seen) },
  ], incidents, "No incidents match these filters.");
}

function drawBlocks(blocks) {
  setTabCount("blocked", blocks.length, 100);
  fillTable($("blocks"), [
    { title: "Address", css: "nowrap", value: (b) => b.ip },
    { title: "State", css: "nowrap", value: (b) => (b.dry_run ? "Dry run, not blocked" : "Blocked") },
    { title: "Reason", value: (b) => b.reason },
    { title: "Since", css: "nowrap", value: (b) => dateTime(b.blocked_at) },
    { title: "Until", css: "nowrap", value: (b) => dateTime(b.expires_at) },
  ], blocks, "No address is blocked.");
}

// --- Silenced alerts --------------------------------------------------------------

const scopeText = (s) => (s.src_ip ? `From ${s.src_ip}` : s.dst_ip ? `To ${s.dst_ip}` : "All addresses");
const covers = (s, alert) => s.rule_id === alert.rule_id &&
  (!s.src_ip || s.src_ip === alert.src_ip) && (!s.dst_ip || s.dst_ip === alert.dst_ip);

function undoButton(silence) {
  const button = el("button", { type: "button", textContent: "Undo" });
  button.setAttribute("aria-label", `Undo: ${silence.rule_name}, ${scopeText(silence)}`);
  button.addEventListener("click", () => changeSilences(button, "/api/unsilence", { id: silence.id }));
  return button;
}

async function changeSilences(button, path, data) {
  button.disabled = true;
  try {
    drawSilences((await post(path, data)).silences);
    refresh(); // also drops the answer to a request that was sent before this change
  } catch (error) {
    button.disabled = false;
    showStatus(error);
    if (openAlert) $("detail-silence").append(el("p", { className: "error", textContent: `Not saved. ${error.message}` }));
  }
}

function drawSilences(current) {
  if (JSON.stringify(current) === JSON.stringify(silences)) return; // keeps the focus and the chosen option
  silences = current;
  setTabCount("silenced", silences.length);
  fillTable($("silences"), [
    { title: "Rule", value: (s) => `${s.rule_name} (${s.rule_id})` },
    { title: "Applies to", css: "nowrap", value: scopeText },
    { title: "Since", value: (s) => dateTime(s.created_at) },
    { title: "", value: undoButton },
  ], silences, "Nothing is silenced. To silence a false alarm, open an alert.");
  drawSilenceChoice();
}

function drawSilenceChoice() {
  if (!openAlert) return;
  const alert = openAlert;
  const active = silences.filter((s) => covers(s, alert));
  if (active.length) {
    $("detail-silence").replaceChildren(...active.map((s) =>
      el("p", { className: "choice" }, `Silenced: ${scopeText(s)}`, undoButton(s))));
    return;
  }
  const option = (value, address, text) => (address ? [el("option", { value, textContent: text })] : []);
  const scope = el("select", {},
    ...option("source", alert.src_ip, `From ${alert.src_ip}`),
    ...option("destination", alert.dst_ip, `To ${alert.dst_ip}`),
    ...option("rule", true, "All addresses"));
  scope.setAttribute("aria-label", "Which alerts to silence");
  const button = el("button", { type: "button", textContent: "Silence" });
  button.addEventListener("click", () => changeSilences(button, "/api/silence", { alert: alert.id, scope: scope.value }));
  $("detail-silence").replaceChildren(
    el("p", { className: "choice" }, `Silence ${alert.rule_id}`, scope, button),
    el("p", { className: "note", textContent: "New alerts like this will not be recorded, sent or used for blocking. You can undo this at any time." }));
}

const LATEST = 8;

function drawAlerts() {
  fillAlertTable($("alerts"), alertRows);
  fillAlertTable($("latest"), alertRows.slice(0, LATEST));
  $("more").hidden = !hasOlder;
}

function fillAlertTable(table, rows) {
  fillTable(table, [
    { title: "Time", css: "nowrap", value: (a) => dateTime(a.timestamp) },
    { title: "Severity", value: (a) => badge(a.severity) },
    { title: "Rule", value: (a) => linkTo(a.rule_name, () => openDetail(a.id)) },
    { title: "Source", css: "nowrap", value: (a) => a.src_ip },
    { title: "Destination", css: "nowrap", value: (a) => a.dst_ip },
    { title: "Tactic", value: (a) => a.mitre_tactic },
  ], rows, "No alerts match these filters.");
  rows.forEach((alert, i) => {
    table.tBodies[0].rows[i].addEventListener("click", () => openDetail(alert.id));
  });
}

async function openDetail(id) {
  let alert;
  try {
    alert = await get("/api/alert", { id });
  } catch (error) {
    showStatus(error);
    return;
  }
  const field = (name, value) => [el("dt", { textContent: name }), el("dd", {}, value)];
  $("detail-title").textContent = alert.rule_name;
  $("detail-fields").replaceChildren(
    ...field("Severity", badge(alert.severity)),
    ...field("Time", dateTime(alert.timestamp)),
    ...field("Rule", alert.rule_id),
    ...field("Source", alert.src_ip),
    ...field("Destination", alert.dst_ip),
    ...(alert.attacker_ip === alert.dst_ip ? field("Attacker", alert.attacker_ip) : []),
    ...field("Protocol", (alert.protocol || "").toUpperCase()),
    ...field("MITRE ATT&CK", [alert.mitre_tactic, alert.mitre_technique].filter(Boolean).join(" / ") || "–"),
    ...field("Attack phase", readable(alert.classification) || "–"),
    ...field("Incident", alert.incident_id || "–"),
    ...field("Sensor", alert.sensor || "–"),
  );
  const evidence = Object.entries(alert.evidence).filter(([, value]) => value !== null && value !== "");
  $("detail-evidence").replaceChildren(...evidence.flatMap(([key, value]) =>
    field(readable(key), typeof value === "object" ? JSON.stringify(value, null, 2) : String(value))));
  openAlert = alert;
  drawSilenceChoice();
  $("detail").showModal();
}

// --- Loading ----------------------------------------------------------------------

function showStatus(error) {
  const status = $("status");
  status.classList.toggle("error", Boolean(error));
  const time = lastUpdate ? lastUpdate.toLocaleTimeString() : "never";
  if (!error) status.textContent = `Live, updated ${time}`;
  else if (error instanceof TypeError) status.textContent = `Dashboard stopped. Start it again with "python main.py dashboard". Last update: ${time}`;
  else status.textContent = `${error.message} Last update: ${time}`;
}

async function refresh(filtersChanged = false) {
  const current = ++requestNumber; // answers to older requests are ignored
  if (filtersChanged) $("content").classList.add("loading");
  try {
    const [overview, alerts] = await Promise.all([
      get("/api/overview", { ...filters(), tz: new Date().getTimezoneOffset() }),
      get("/api/alerts", filters()),
    ]);
    if (current !== requestNumber) return;
    lastUpdate = new Date();
    showStatus();

    $("n-alerts").textContent = compact(overview.alerts);
    setTabCount("alerts", overview.alerts);
    $("n-serious").textContent = compact(sum(overview.by_severity, ["critical", "high"]));
    $("n-incidents").textContent = compact(overview.multi_stage_incidents);
    $("n-sources").textContent = compact(overview.sources);

    const changed = JSON.stringify(timeline) !== JSON.stringify(overview.timeline);
    timeline = overview.timeline;
    if (changed || filtersChanged) { // otherwise a refresh would close the tooltip
      drawSparks();
      drawChart();
      drawTimelineTable();
    }
    drawBars($("top-rules"), overview.top_rules);
    drawBars($("top-sources"), overview.top_sources);
    drawBars($("tactics"), overview.tactics);
    drawIncidents(overview.incidents);
    drawBlocks(overview.blocks);
    drawSilences(overview.silences);

    // Keep older alerts the visitor has loaded, unless the filters changed
    const oldest = alerts.length ? alerts[alerts.length - 1].id : 0;
    const older = filtersChanged ? [] : alertRows.filter((a) => a.id < oldest);
    if (!older.length) hasOlder = alerts.length === 50;
    alertRows = [...alerts, ...older];
    drawAlerts();
  } catch (error) {
    if (current === requestNumber) showStatus(error);
  } finally {
    if (current === requestNumber) $("content").classList.remove("loading");
  }
}

$("more").addEventListener("click", async () => {
  const chosen = JSON.stringify(filters());
  try {
    const last = alertRows[alertRows.length - 1].id;
    const older = await get("/api/alerts", { ...filters(), before: last });
    if (chosen !== JSON.stringify(filters())) return; // the list shows something else by now
    alertRows = [...alertRows.filter((a) => a.id >= last), ...older];
    hasOlder = older.length === 50;
    drawAlerts();
  } catch (error) {
    showStatus(error);
  }
});

let typing;
form.addEventListener("input", (event) => {
  clearTimeout(typing);
  typing = setTimeout(() => refresh(true), event.target.name === "q" ? 300 : 0);
});
form.addEventListener("submit", (event) => { event.preventDefault(); refresh(true); });
form.addEventListener("reset", () => setTimeout(() => refresh(true)));
$("detail-close").addEventListener("click", () => $("detail").close());
$("detail").addEventListener("close", () => { openAlert = null; });
new ResizeObserver(drawChart).observe($("chart"));

openView(location.hash.slice(1).replace("-view", ""));
refresh(true);
setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
