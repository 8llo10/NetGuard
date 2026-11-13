/* Progressive enhancement only; core functionality works with JS disabled. */
(() => {
  "use strict";
  const shell = document.getElementById("app-shell");
  const menu = document.getElementById("menu-toggle");
  const backdrop = document.getElementById("sidebar-backdrop");
  const setMenu = (open) => {
    if (!shell || !menu) return;
    shell.classList.toggle("nav-open", open);
    menu.setAttribute("aria-expanded", String(open));
  };
  menu?.addEventListener("click", () => setMenu(!shell.classList.contains("nav-open")));
  backdrop?.addEventListener("click", () => setMenu(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") setMenu(false);
  });

  document.querySelectorAll(".flash-dismiss").forEach((button) => {
    button.addEventListener("click", () => button.closest(".flash")?.remove());
  });
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm || "Are you sure?")) event.preventDefault();
    });
  });

  const search = document.querySelector("[data-table-search]");
  const filterTable = document.querySelector("[data-filter-table]");
  const noMatch = document.querySelector("[data-no-matches]");
  if (search && filterTable) {
    const rows = Array.from(filterTable.querySelectorAll("tbody tr"));
    search.addEventListener("input", () => {
      const query = search.value.trim().toLocaleLowerCase();
      let visible = 0;
      rows.forEach((row) => {
        const matches = row.textContent.toLocaleLowerCase().includes(query);
        row.hidden = !matches;
        if (matches) visible++;
      });
      if (noMatch) noMatch.hidden = visible !== 0;
    });
  }

  // Poll only while logged in. The API never guesses that missed devices are offline.
  if (shell) {
    const initialScan = document.body.dataset.scanId || "";
    let lastSeenScan = initialScan;
    const page = document.body.dataset.page || "";
    let lastReportedError = "";
    const scanButtons = document.querySelectorAll("[data-scan-trigger]");
    const monitor = document.getElementById("monitor-state");
    const update = async () => {
      if (document.hidden) return;
      try {
        const response = await fetch("/api/status", {
          method: "GET", credentials: "same-origin",
          headers: { "Accept": "application/json" },
          cache: "no-store",
        });
        if (!response.ok) return;
        const data = await response.json();
        const busy = Boolean(data.scan?.running);
        const lastFinished = data.scan?.last_finished_utc;
        const age = lastFinished ? Math.max(0, Math.floor(
          (Date.now() - Date.parse(lastFinished)) / 1000
        )) : null;
        const active = data.scan?.monitor_enabled;
        if (liveLabel) {
          liveLabel.textContent = busy
            ? "Scanning LAN..."
            : data.scan?.last_error
              ? "Scan error"
              : active
                ? (age == null ? "Watching · awaiting scan" : "Updated " + age + "s ago")
                : "Manual mode";
        }
        if (badge) badge.classList.toggle("live-badge--stale",
          !active || Boolean(data.scan?.last_error) || (age != null && age > 30));
        scanButtons.forEach((button) => {
          button.disabled = busy;
          button.setAttribute("aria-busy", String(busy));
        });
        if (monitor) {
          monitor.textContent = busy
            ? "Scanning your authorized local network…"
            : data.scan?.monitor_enabled
              ? "Background monitoring enabled"
              : "Manual scanning mode";
        }
        const currentScan = data.last_scan?.id == null ? "" : String(data.last_scan.id);
        // Do not throw away unsaved settings or open device approval forms.
        const editing = page === "settings" ||
          Boolean(document.querySelector("details[open], input:focus, textarea:focus, select:focus"));
        if (currentScan && currentScan !== lastSeenScan && !editing) {
          window.location.reload();
          return;
        }
        const error = data.scan?.last_error || "";
        const alert = document.getElementById("scan-error");
        if (alert) {
          alert.hidden = !error;
          if (error) alert.textContent = "Scan failed: " + error;
        }
        if (error && error !== lastReportedError && !alert && !busy) {
          // Non-dashboard screens can still show the scan error near the top.
          const notice = document.createElement("div");
          notice.className = "flash flash--error";
          notice.setAttribute("role", "alert");
          notice.textContent = "Network scan failed: " + error;
          const pageWrap = document.querySelector(".page-wrap");
          if (pageWrap) pageWrap.prepend(notice);
        }
        lastReportedError = error;
      } catch (_error) {
        // The dashboard still works if the local service/network briefly fails.
      }
    };
    let inFlight = false;
    const liveLabel = document.getElementById("live-badge-text");
    const badge = document.getElementById("live-badge");
    const originalUpdate = update;
    const tick = async () => {
      // No overlapping fetches, including on slow Windows machines.
      if (inFlight || document.hidden) return;
      inFlight = true;
      try {
        await originalUpdate();
      } finally {
        inFlight = false;
      }
    };
    window.setInterval(tick, 1000);
    tick();
  }
})();
