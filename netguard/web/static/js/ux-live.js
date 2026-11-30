/* Live evidence visualization and compact lab navigation.
   No invented packets, progress percentages, or fake connections. */
(() => {
  "use strict";
  const live = document.getElementById("live-scan-track");
  const state = document.getElementById("live-scan-state");
  const desc = document.getElementById("live-scan-description");
  const chart = document.getElementById("ng-scan-bars");
  const lastSeen = { id: document.body.dataset.scanId || "" };
  const phases = ["adapter", "discovery", "saving", "complete"];
  let chartBusy = false;
  const labels = {
    unconfigured: ["Set up network", "Choose a network to start scanning."],
    scanning: ["Scanning now", "NetGuard is examining actual network evidence. Counts update after the scan is saved."],
    router: ["Reading Router", "Checking the authorized Router source before ARP discovery."],
    adapter: ["Checking Adapter", "Verifying that the configured Wi-Fi/Ethernet Adapter matches Network CIDR."],
    discovery: ["Discovering devices", "Collecting device evidence from available network sources."],
    degraded: ["Reduced coverage", "One or more discovery sources failed. Review Network readiness."],
    stale: ["Evidence out of date", "No recent successful cycle. Saved records remain available."],
    saving: ["Saving evidence", "Recording the latest network observations."],
    complete: ["Monitoring active", "Automatic monitoring continues between discovery cycles."],
    error: ["Scan needs attention", "The last Scan failed. Open Network readiness to see what's blocking it."],
    waiting: ["Ready for first Scan", "Waiting for the first automatic scan of the selected network."],
    idle: ["Monitoring paused", "Previously discovered devices remain available."]
  };

  function updateLive(data) {
    if (!live || !state || !desc) return;
    const scan = data.scan || {};
    const running = Boolean(scan.running);
    const configured = Boolean(data.monitor_configured);
    const hasSaved = Boolean(data.last_scan);
    const failed = Boolean(scan.last_error) && !running;
    const phase = running ? (["adapter", "router", "discovery", "saving"].includes(scan.scan_phase)
      ? scan.scan_phase : "adapter") : "idle";
    const age = scan.last_success_utc ? (Date.now() - Date.parse(scan.last_success_utc)) / 1000 : Infinity;
    const fresh = Number.isFinite(age) && age >= 0 && age < Math.max(35, Number(scan.monitor_interval_seconds || 10) * 3);
    const degraded = Object.values(scan.discovery_sources || {}).some(item => item?.status === "failed");
    const visual = !configured ? "unconfigured" : failed ? "error" : running ? phase
      : !scan.monitor_enabled ? "idle" : fresh ? (degraded ? "degraded" : "complete") : hasSaved ? "stale" : "waiting";
    const text = labels[visual] || labels.waiting;
    const translate = (value) => window.NetGuardI18n?.translate(value) || value;
    state.textContent = translate(text[0]);
    desc.textContent = translate(text[1]);
    state.dataset.state = visual;
    live.dataset.running = String(running);
    const activeIndex = phases.indexOf(phase === "router" ? "adapter" : phase);
    live.querySelectorAll("[data-scan-stage]").forEach((step, index) => {
      const current = running && index === activeIndex;
      const done = running ? index < activeIndex : hasSaved && fresh && !failed && !running;
      step.classList.toggle("is-active", current);
      step.classList.toggle("is-complete", Boolean(done));
      step.setAttribute("aria-current", current ? "step" : "false");
    });
    const fill = document.getElementById("live-track-fill");
    if (fill) {
      const fixed = running ? Math.max(0, activeIndex) / (phases.length - 1) * 100
        : hasSaved && fresh && !failed ? 100 : 0;
      fill.dataset.progress = String(Math.round(fixed));
    }
    if (chart && data.last_scan?.id != null) {
      const id = String(data.last_scan.id);
      if (id !== lastSeen.id) {
        lastSeen.id = id;
        updateChart();
      }
    }

  }

  async function updateChart() {
    if (!chart || chartBusy || document.hidden) return;
    chartBusy = true;
    try {
      const response = await fetch("/api/scan-activity", {
        cache: "no-store", credentials: "same-origin",
        headers: { Accept: "application/json" }
      });
      if (!response.ok) return;
      const json = await response.json();
      const days = Array.isArray(json.days) ? json.days : [];
      const bars = Array.from(chart.querySelectorAll("[data-day]"));
      for (const [index, entry] of days.entries()) {
        const day = bars[index];
        if (!day) continue;
        const count = Math.max(0, Number(entry.count) || 0);
        const limit = Math.max(1, Number(entry.max) || 1);
        const countLabel = day.querySelector("strong");
        if (countLabel) countLabel.textContent = String(count);
        day.dataset.day = entry.date;
        const label = day.querySelector("small");
        if (label) label.textContent = entry.label;
        const bar = day.querySelector(".ng-scan-bars__column rect");
        const height = Math.min(100, 100 * count / limit);
        if (bar) { bar.setAttribute("height", String(height)); bar.setAttribute("y", String(100-height)); }
        day.title = entry.date + " · " + count + " saved scans";
      }
    } catch (_error) {
      // Keep the previously saved chart; never replace real evidence with a guess.
    } finally {
      chartBusy = false;
    }
  }

  const lab = document.querySelector("[data-lab-list]");
  const picker = document.querySelector("[data-lab-picker]");
  const previous = document.querySelector("[data-lab-previous]");
  const next = document.querySelector("[data-lab-next]");
  if (lab && picker && previous && next) {
    const steps = Array.from(lab.querySelectorAll("[data-lab-step]"));
    if (steps.length > 0) {
      document.querySelectorAll("[data-lab-wizard]").forEach((element) => {
        element.hidden = false;
      });
      const initial = steps.findIndex((step) => step.dataset.labStatus !== "PASS");
      let selected = initial >= 0 ? initial : steps.length - 1;
      const position = document.querySelector("[data-lab-position]");
      const show = (index) => {
        selected = Math.max(0, Math.min(steps.length - 1, Number(index) || 0));
        steps.forEach((step, i) => {
          step.hidden = i !== selected;
          if (i !== selected) step.querySelectorAll("details").forEach((d) => { d.open = false; });
        });
        picker.value = String(selected);
        if (position) position.textContent = "Test " + (selected + 1) + " of " + steps.length;
        previous.disabled = selected === 0;
        next.disabled = selected === steps.length - 1;
        next.textContent = selected === steps.length - 1 ? "Last test" : "Next test →";
        // The step remains in the same panel; do not unexpectedly jump the page.
      };
      picker.addEventListener("change", () => show(Number(picker.value)));
      previous.addEventListener("click", () => show(selected - 1));
      next.addEventListener("click", () => show(selected + 1));
      show(selected);
    }
  }
  window.NetGuardUx = Object.freeze({ updateLive, updateChart });
})();