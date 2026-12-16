// Asks for the latest state every second and redraws the page.
//
// Alerts contain text written by attackers, such as web addresses with
// <script> in them. textContent shows text as text and never runs it, so
// this file must not use innerHTML.

"use strict";

const SEVERITY = { 1: "High", 2: "Medium", 3: "Low" };
const BUCKET_SIZES = [5, 10, 30, 60, 300, 900, 3600, 21600, 86400]; // seconds
const MOST_COLUMNS = 40;

const find = (id) => document.getElementById(id);
const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString("en-GB");

function make(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  element.className = className;
  return element;
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

// ---- Alerts over time ----------------------------------------------------

function drawTimeline(state) {
  const box = find("timeline");
  if (!state.times.length) {
    box.replaceChildren(make("p", "No alerts yet.", "note"));
    return;
  }
  // Live, the chart runs up to now. A replay ends at its last alert.
  const isLive = state.mode === "live" && state.running;
  const start = Math.min(...state.times);
  const end = Math.max(...state.times, isLive ? Date.now() / 1000 : 0, start + 60);
  const size = BUCKET_SIZES.find((s) => (end - start) / s < MOST_COLUMNS - 1)
    || BUCKET_SIZES.at(-1);
  const first = Math.floor(start / size);
  const counts = new Array(Math.floor(end / size) - first + 1).fill(0);
  for (const time of state.times) counts[Math.floor(time / size) - first] += 1;

  // An even number at the top, so the halfway line is a whole number too.
  const top = Math.max(2, 2 * Math.ceil(Math.max(...counts) / 2));
  const plot = make("div", "", "plot");
  for (const value of [0, top / 2, top]) {
    const line = make("div", "", "grid");
    line.style.bottom = `${(100 * value) / top}%`;
    line.append(make("span", value));
    plot.append(line);
  }

  const columns = make("div", "", "columns");
  counts.forEach((count, index) => {
    const from = (first + index) * size;
    const slot = make("div", "", "slot");
    slot.dataset.tip = `${clock(from)} to ${clock(from + size)}: ${plural(count, "alert")}`;
    const column = make("i");
    column.style.height = `${(100 * count) / top}%`;
    slot.append(column);
    columns.append(slot);
  });
  plot.append(columns);

  const range = make("div", "", "range");
  range.append(make("span", clock(first * size)),
               make("span", clock((first + counts.length) * size)));
  box.replaceChildren(plot, range);
}

// ---- Horizontal bars -----------------------------------------------------

function drawBars(id, rows) {
  if (!rows.length) {
    find(id).replaceChildren(make("p", "No alerts yet.", "note"));
    return;
  }
  const biggest = rows[0][1];
  find(id).replaceChildren(...rows.map(([name, count]) => {
    const row = make("div", "", "bar");
    row.dataset.tip = `${name}: ${plural(count, "alert")}`;
    const line = make("div");
    const bar = make("i");
    bar.style.width = `${(90 * count) / biggest}%`;
    line.append(bar, make("b", count));
    row.append(make("p", name), line);
    return row;
  }));
}

// ---- Tables --------------------------------------------------------------

function drawTable(id, rows, columns, emptyText) {
  if (!rows.length) {
    const cell = make("td", emptyText, "empty");
    cell.colSpan = columns;
    const row = make("tr");
    row.append(cell);
    find(id).replaceChildren(row);
    return;
  }
  find(id).replaceChildren(...rows.map((cells) => {
    const row = make("tr");
    row.append(...cells);
    return row;
  }));
}

const withPort = (address, port) => (port ? `${address}:${port}` : address);

function alertCells(alert) {
  const severity = make("td");
  severity.append(make("span", SEVERITY[alert.severity] || "Low",
                       `severity s${alert.severity}`));
  return [
    make("td", clock(alert.time)), severity, make("td", alert.name),
    make("td", alert.source), make("td", withPort(alert.target, alert.target_port)),
    make("td", alert.detail, "detail"),
  ];
}

function responseCells(response) {
  return [clock(response.time), response.source, response.action, response.reason]
    .map((text) => make("td", text));
}

// ---- Putting it together -------------------------------------------------

function statusText(state) {
  if (state.mode === "demo") {
    return state.running ? "Replaying simulated attacks" : "Replay of simulated attacks, finished";
  }
  return state.running ? "Live: watching the network" : "Stopped";
}

function draw(state) {
  find("status").textContent = statusText(state);
  find("total").textContent = state.total.toLocaleString("en-GB");
  find("high").textContent = state.high.toLocaleString("en-GB");
  find("source-count").textContent = state.source_count.toLocaleString("en-GB");
  find("packets").textContent = state.packets.toLocaleString("en-GB");
  find("blocking").textContent = state.blocking
    ? "Blocking is on, using Windows Firewall."
    : "Dry run: this shows what would be blocked. Nothing is really blocked.";
  drawTimeline(state);
  drawBars("rules", state.rules);
  drawBars("sources", state.sources);
  drawTable("responses", state.responses.map(responseCells), 4, "No responses yet.");
  drawTable("alerts", state.alerts.map(alertCells), 6, "No alerts yet.");
}

let lastDrawn = "";
async function refresh() {
  try {
    const answer = await fetch("/api/state");
    if (!answer.ok) throw new Error(answer.status);
    const text = await answer.text();
    const state = JSON.parse(text);
    // Redraw only when something changed, or to move a live chart along.
    if (text !== lastDrawn || (state.mode === "live" && state.running)) {
      draw(state);
      lastDrawn = text;
    }
  } catch {
    find("status").textContent = "Not connected. Is main.py still running?";
    lastDrawn = "";
  }
  setTimeout(refresh, 1000);
}

document.addEventListener("mousemove", (event) => {
  const tooltip = find("tooltip");
  const target = event.target.closest?.("[data-tip]");
  tooltip.hidden = !target;
  if (!target) return;
  tooltip.textContent = target.dataset.tip;
  const right = window.innerWidth - tooltip.offsetWidth - 8;
  tooltip.style.left = `${Math.min(event.clientX + 12, right)}px`;
  tooltip.style.top = `${event.clientY + 16}px`;
});

refresh();
