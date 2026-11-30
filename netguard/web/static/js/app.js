/* NetGuard local UI. One-second status polling; ARP scanning is independent.
   Trust comes from admin verification. Router AP presence and partial ARP
   observations have different confidence levels. */
(() => {
  "use strict";
  const uiText = (value) => window.NetGuardI18n?.translate(value) || value;
  const shell = document.getElementById("app-shell");
  const passwordToggle = document.getElementById("ng-password-toggle");
  const passwordField = document.getElementById("password");
  passwordToggle?.addEventListener("click", () => {
    if (!passwordField) return;
    const reveal = passwordField.type === "password";
    passwordField.type = reveal ? "text" : "password";
    passwordToggle.setAttribute("aria-pressed", String(reveal));
    const label = uiText(reveal ? "Hide password" : "Show password");
    passwordToggle.setAttribute("aria-label", label);
    passwordToggle.title = label;
  });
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
  document.addEventListener("click", (event) => {
    const button = event.target.closest(".flash-dismiss");
    if (button) button.closest(".flash")?.remove();
  });
  document.addEventListener("submit", (event) => {
    const form = event.target.closest("form[data-confirm]");
    if (form && !window.confirm(uiText(form.dataset.confirm || "Are you sure?"))) {
      event.preventDefault();
    }
  });

  const search = document.querySelector("[data-table-search]");
  const filterTable = document.querySelector("[data-filter-table]");
  const noMatch = document.querySelector("[data-no-matches]");
  const clearSearch = document.querySelector("[data-clear-search]");
  const searchFeedback = document.querySelector("[data-matches-count]");
  const deviceSort = document.querySelector("[data-device-sort]");
  const ipNumber = (value) => {
    const parts = String(value || "").split(".").map(Number);
    if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255))
      return Infinity;
    return parts.reduce((total, part) => total * 256 + part, 0);
  };
  const sortInventory = () => {
    if (!deviceSort || !filterTable) return;
    const tbody = filterTable.querySelector("tbody");
    if (!tbody) return;
    const rows = Array.from(tbody.querySelectorAll("tr[data-search-row]"));
    if (rows.length < 2) return;
    const mode = deviceSort.value;
    rows.sort((left, right) => {
      const byRecent = (right.dataset.deviceSeen || "").localeCompare(left.dataset.deviceSeen || "");
      if (mode === "name") {
        return (left.dataset.deviceName || "").localeCompare(right.dataset.deviceName || "") || byRecent;
      }
      if (mode === "ip") {
        return ipNumber(left.dataset.deviceIp) - ipNumber(right.dataset.deviceIp) || byRecent;
      }
      return byRecent;
    });
    rows.forEach((row) => tbody.append(row));
  };
  deviceSort?.addEventListener("change", sortInventory);
  const applyFilter = () => {
    if (!search || !filterTable) return;
    const term = search.value.trim().toLocaleLowerCase();
    const compact = term.replace(/[^a-f0-9]/g, "");
    const looksLikeIp = term.includes(".") && term.split(".").every(
      (segment) => segment.length >= 1 && segment.length <= 3 && [...segment].every(
        (character) => character >= "0" && character <= "9"));
    const macQuery = compact.length >= 4 && !looksLikeIp && (
      term.includes(":") || term.includes("-") ||
      (term.length >= 4 && [...term].every(
        (character) => "abcdef0123456789".includes(character))));
    let found = 0;
    const rows = filterTable.querySelectorAll("tbody tr");
    rows.forEach((row) => {
      if (!row.querySelector(".ng-table-device")) {
        row.hidden = Boolean(term);
        return;
      }
      const searchable = row.dataset.searchValues || row.textContent.toLocaleLowerCase();
      const match = !term || searchable.includes(term)
        || (macQuery && (row.dataset.macCompact || "").includes(compact));
      row.hidden = !match;
      if (match) found++;
    });
    if (noMatch) noMatch.hidden = found !== 0 || !term;
    if (clearSearch) clearSearch.hidden = !term;
    if (searchFeedback) searchFeedback.textContent = term
      ? found + (found === 1 ? " matching device" : " matching devices")
      : "";
  };
  search?.addEventListener("input", applyFilter);
  clearSearch?.addEventListener("click", () => {
    if (!search) return;
    search.value = "";
    applyFilter();
    search.focus();
  });
  document.addEventListener("keydown", (event) => {
    if (!search || event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    const target = event.target;
    if (target instanceof Element && target.closest("input, textarea, select, [contenteditable]")) return;
    if (document.querySelector("dialog[open]")) return;
    event.preventDefault();
    search.focus();
  });

  // Device review and editable details live OUTSIDE the inventory table while
  // open. Native dialog restores focus and prevents giant, overlapping rows.
  // The original <details> remains usable as the no-JavaScript fallback.
  if (filterTable && typeof HTMLDialogElement !== "undefined"
      && typeof HTMLDialogElement.prototype.showModal === "function") {
    const dialog = document.createElement("dialog");
    dialog.className = "ng-device-dialog";
    dialog.setAttribute("aria-labelledby", "ng-device-dialog-title");
    dialog.innerHTML = [
      '<div class="ng-device-dialog__head">',
      '<div><h2 id="ng-device-dialog-title">Device details</h2>',
      '<p class="ng-device-dialog__identity"></p></div>',
      '<button type="button" class="ng-device-dialog__close" aria-label="Close device panel" title="Close device panel">&times;</button>',
      '</div><div class="ng-device-dialog__content"></div>',
    ].join("");
    document.body.append(dialog);
    const title = dialog.querySelector("#ng-device-dialog-title");
    const identity = dialog.querySelector(".ng-device-dialog__identity");
    const content = dialog.querySelector(".ng-device-dialog__content");
    let movedDetails = null;
    let returnMarker = null;
    let returnFocus = null;
    dialog.querySelector(".ng-device-dialog__close").addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
    dialog.addEventListener("close", () => {
      document.documentElement.classList.remove("ng-dialog-open");
      if (!movedDetails || !returnMarker) return;
      movedDetails.open = false;
      returnMarker.replaceWith(movedDetails);
      movedDetails = null;
      returnMarker = null;
      if (returnFocus?.isConnected) returnFocus.focus({ preventScroll: true });
      returnFocus = null;
    });
    document.addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const summary = target.closest(
        "details.ng-device-details > summary, details.review-details > summary");
      if (!summary || !filterTable.contains(summary) || dialog.open) return;
      event.preventDefault();
      const details = summary.parentElement;
      if (!details) return;
      const row = details.closest("tr");
      const deviceName = row?.querySelector(".ng-table-device-text strong")?.textContent?.trim() || "Device";
      const mac = row?.querySelector(".ng-table-device-text .mono")?.textContent?.trim() || "";
      returnFocus = summary;
      returnMarker = document.createComment("restore NetGuard device panel here");
      details.before(returnMarker);
      movedDetails = details;
      content.append(details);
      details.open = true;
      title.textContent = details.classList.contains("review-details") ? "Verify device" : "Device details";
      identity.textContent = deviceName + (mac ? " · " + mac : "");
      dialog.showModal();
      document.documentElement.classList.add("ng-dialog-open");
      dialog.querySelector(".ng-device-dialog__close").focus();
    });
  }

  // A single Adapter selector fills the observed network fields; no duplicate buttons.
  const adapterSelect = document.getElementById("profile-interface");
  adapterSelect?.addEventListener("change", () => {
    const option = adapterSelect.selectedOptions[0];
    const data = option?.dataset || {};
    const fields = [
      ["profile-network", "networkCidr"],
      ["profile-host-ip", "hostIp"],
      ["profile-subnet-mask", "subnetMask"],
      ["profile-gateway", "gatewayIp"],
    ];
    fields.forEach(([id, key]) => {
      const field = document.getElementById(id);
      if (field) field.value = data[key] || "";
    });
  });

  // Copy guidance only. A browser cannot toggle MAC privacy on another phone.
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-mac-steps]");
    if (!button) return;
    const mac = button.dataset.copyMacSteps || "";
    const network = button.dataset.networkName || "the current Wi-Fi";
    const guide =
      "NetGuard - Device MAC check for " + network + "\n" +
      "1. On the device, open the Wi-Fi settings for this network.\n" +
      "2. iPhone (iOS 18+): tap (i) > Private Wi-Fi Address > Off or Fixed, as required by the administrator.\n" +
      "   Android: network details > Privacy / MAC address type > Use device MAC if your policy requires Off.\n" +
      "   Windows: Wi-Fi > network properties > Random hardware addresses > Off.\n" +
      "3. Reconnect to this network; changing modes may change your network MAC.\n" +
      "4. Send the MAC shown in the device Wi-Fi details to the administrator through an approved channel.\n" +
      "5. Compare it to NetGuard: " + mac + "\n" +
      "The administrator must review and approve; this message cannot change device settings.";
    try {
      await navigator.clipboard.writeText(guide);
      button.textContent = "Instructions copied";
    } catch (_error) {
      button.textContent = "Copy unavailable in this browser";
    }
  });

  // Owner-initiated setup sharing; a desktop browser cannot silently push
  // a notification to an unknown phone or open the phone's settings.
  function phoneMacGuide(platform, mac, network) {
    const steps = platform === "ios"
      ? "iPhone/iPad: Settings > Wi-Fi > (i) beside " + network +
        " > Private Wi-Fi Address. Set to Off or Fixed ONLY if the owner agrees and the administrator's network policy permits. Reconnect after changing it."
      : "Android: Settings > Wi-Fi / Internet > current network > Network details > Privacy / MAC address type. If required by policy, choose Device MAC / Phone MAC. Names vary by Android manufacturer. Reconnect after changing it.";
    return "NetGuard · device verification for " + network + "\n\n" +
      steps + "\n\n" +
      "Then check the Wi-Fi MAC displayed by this phone and compare it with: " + mac + "\n" +
      "Only the network administrator can approve the matching identity in NetGuard. " +
      "This message does not grant network access or change phone settings.";
  }
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-share-device-guide]");
    if (!button) return;
    const platform = button.dataset.shareDeviceGuide;
    if (!["ios", "android"].includes(platform)) return;
    const mac = button.dataset.guideMac || "";
    const network = button.dataset.networkName || "this Wi-Fi";
    const message = phoneMacGuide(platform, mac, network);
    try {
      if (navigator.share) {
        await navigator.share({ title: "NetGuard · device verification", text: message });
        button.textContent = "Share sheet opened";
      } else {
        await navigator.clipboard.writeText(message);
        button.textContent = "Copied · send to device owner";
      }
    } catch (error) {
      if (error && error.name === "AbortError") return;
      button.textContent = "Unable to share · use Copy full guide";
    }
  });

  // Read-only, user-triggered local diagnostics. This does not probe the LAN.
  document.getElementById("preflight-refresh")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const result = document.getElementById("preflight-result");
    const checks = document.getElementById("preflight-checks");
    if (!result || !checks) return;
    button.disabled = true;
    try {
      const response = await fetch("/api/network-preflight", {
        credentials: "same-origin", cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (!response.ok) throw new Error("Could not check local adapter status.");
      const data = await response.json();
      result.textContent = data.message;
      result.dataset.ready = data.ready_to_try_scan ? "yes" : "no";
      document.querySelector(".ng-lab-readiness__light")?.classList.toggle(
        "ng-lab-readiness__light--ready", Boolean(data.ready_to_try_scan));
      checks.replaceChildren();
      for (const item of data.checks) {
        const row = document.createElement("div");
        row.className = "ng-preflight-check ng-preflight-check--" + item.status;
        const symbol = document.createElement("span");
        symbol.className = "ng-preflight-mark";
        symbol.setAttribute("aria-hidden", "true");
        symbol.textContent = item.status === "passed" ? "✓"
          : item.status === "failed" ? "!" : "·";
        const container = document.createElement("div");
        const name = document.createElement("strong");
        name.textContent = item.title;
        const description = document.createElement("p");
        description.textContent = item.detail;
        container.append(name, description);
        row.append(symbol, container);
        checks.append(row);
      }
    } catch (error) {
      result.textContent = error.message || "Network check unavailable.";
      result.dataset.ready = "no";
    } finally {
      button.disabled = false;
    }
  });

  // Alert filters affect real, database-backed rows only.
  const eventFilterButtons = document.querySelectorAll("[data-event-filter]");
  let selectedEventFilter = "all";
  const applyEventFilter = () => {
    let visible = 0;
    document.querySelectorAll(".ng-event-row").forEach((row) => {
      const match = selectedEventFilter === "all"
        || row.dataset.eventType === selectedEventFilter
        || (selectedEventFilter === "network" && row.dataset.networkEvent === "yes");
      row.hidden = !match;
      if (match) visible++;
    });
    const none = document.querySelector("[data-no-events]");
    if (none) none.hidden = visible !== 0 ||
      !document.querySelector(".ng-event-row");
  };
  eventFilterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      selectedEventFilter = button.dataset.eventFilter || "all";
      eventFilterButtons.forEach((node) => {
        const active = node === button;
        node.classList.toggle("is-active", active);
        node.setAttribute("aria-pressed", String(active));
      });
      applyEventFilter();
    });
  });

  if (!shell) return;

  const page = document.body.dataset.page || "";
  const badge = document.getElementById("live-badge");
  const liveLabel = document.getElementById("live-badge-text");
  const monitor = document.getElementById("monitor-state");
  const scanButtons = document.querySelectorAll("[data-scan-trigger]");

  // Browser notifications are explicitly opted in by the local admin.
  // They report new UNKNOWN identifiers, never claim a Wi-Fi association
  // and cannot silently message the detected phone.
  let desktopAlertsButton, desktopAlertsTest, desktopAlertsState;
  const desktopAlertsKey = "netguard-desktop-unknown-alerts";
  const supportsDesktopAlerts = "Notification" in window && window.isSecureContext;
  function desktopAlertsOptedIn() {
    try {
      return document.body.dataset.nativeDesktop !== "yes" && supportsDesktopAlerts && window.localStorage.getItem(desktopAlertsKey) === "enabled"
        && window.Notification.permission === "granted";
    } catch (_error) {
      return false;
    }
  }
  function displayDesktopAlertState() {
    if (!desktopAlertsButton || !desktopAlertsState) return;
    const enabled = desktopAlertsOptedIn();
    const denied = supportsDesktopAlerts && window.Notification.permission === "denied";
    desktopAlertsButton.disabled = !supportsDesktopAlerts || denied;
    if (desktopAlertsTest) desktopAlertsTest.disabled = !enabled;
    desktopAlertsButton.textContent = enabled ? "Turn off browser alerts"
      : denied ? "Blocked in browser settings"
      : supportsDesktopAlerts ? "Enable on this computer" : "Not supported";
    desktopAlertsState.textContent = enabled
      ? "Enabled on this browser. Keep a NetGuard page open for desktop alerts."
      : denied ? "This browser has blocked notifications. Change permission in browser settings."
      : supportsDesktopAlerts ? "Off. You decide whether to enable this optional feature."
      : "This browser does not support desktop notifications here.";
  }
  const boundDesktopControls = new WeakSet();
  function bindDesktopControls(root = document) {
  desktopAlertsButton = root.querySelector("#desktop-alerts-toggle");
  desktopAlertsTest = root.querySelector("#desktop-alerts-test");
  desktopAlertsState = root.querySelector("#desktop-alerts-state");
  if (desktopAlertsButton && boundDesktopControls.has(desktopAlertsButton)) { displayDesktopAlertState(); return; }
  if (desktopAlertsButton) boundDesktopControls.add(desktopAlertsButton);
  desktopAlertsButton?.addEventListener("click", async () => {
    if (!supportsDesktopAlerts) return;
    try {
      if (desktopAlertsOptedIn()) {
        window.localStorage.removeItem(desktopAlertsKey);
      } else {
        const permission = window.Notification.permission === "granted"
          ? "granted" : await window.Notification.requestPermission();
        if (permission === "granted") {
          window.localStorage.setItem(desktopAlertsKey, "enabled");
        }
      }
    } catch (_error) {
      if (desktopAlertsState) desktopAlertsState.textContent = "Notification permission unavailable.";
    }
    displayDesktopAlertState();
  });
  displayDesktopAlertState();
  desktopAlertsTest?.addEventListener("click", () => {
    if (!desktopAlertsOptedIn()) return;
    try {
      new window.Notification("NetGuard", {body: uiText("This is a notification test."), tag: "netguard-notification-test"});
    } catch (_error) {
      if (desktopAlertsState) desktopAlertsState.textContent = uiText("Notification permission unavailable.");
    }
  });

  }
  bindDesktopControls();
  const alertsDialog = document.getElementById("ng-alert-dialog");
  const alertsContent = document.getElementById("ng-alert-dialog-content");
  let alertsInvoker, alertsRequest = 0;
  const alertIndicator = document.getElementById("ng-alert-indicator");
  let lastViewedAlertCount = null;
  let lastViewedNetwork = null;
  async function loadAlerts(response = null) {
    const serial = ++alertsRequest;
    try {
      const res = response || await fetch(alertsDialog.dataset.alertUrl, {credentials:"same-origin", cache:"no-store"});
      if (!res.ok || new URL(res.url, location.href).pathname !== new URL(alertsDialog.dataset.alertUrl, location.href).pathname || !new URL(res.url, location.href).searchParams.has("fragment")) throw Error("alerts");
      const html = await res.text();
      if (serial !== alertsRequest || !alertsDialog.open) return;
      alertsContent.innerHTML = html;
      alertsContent.removeAttribute("aria-busy");
      bindDesktopControls(alertsContent);
      updateAge();
    } catch (_) {
      if (serial === alertsRequest && alertsDialog.open) {
        alertsContent.removeAttribute("aria-busy");
        alertsContent.textContent = uiText("Could not load alerts. Close and try again.");
      }
    }
  }
  document.addEventListener("click", event => {
    const trigger = event.target.closest("[data-open-alerts], a[href='/alerts']");
    if (trigger && alertsDialog) {
      event.preventDefault();
      if (!alertsDialog.open) {
        alertsInvoker = trigger;
        alertsDialog.showModal();
        document.body.classList.add("ng-modal-open");
        alertsContent.setAttribute("aria-busy", "true");
        if (alertIndicator) alertIndicator.hidden = true;
        lastViewedAlertCount = initialAlertCount;
        alertsContent.textContent = uiText("Loading alerts…");
        loadAlerts();
      }
    }
    if (event.target.closest("[data-close-alerts]") || event.target === alertsDialog) { if (alertsDialog?.open) alertsDialog.close(); }
    const filter = event.target.closest("#ng-alert-dialog [data-event-filter]");
    if (filter) {
      let count = 0;
      alertsContent.querySelectorAll("[data-event-filter]").forEach(b => {
        b.classList.toggle("is-active", b === filter);
        b.setAttribute("aria-pressed", String(b === filter));
      });
      const key = filter.dataset.eventFilter;
      alertsContent.querySelectorAll(".ng-event-row").forEach(row => {
        row.hidden = !(key === "all" || row.dataset.eventType === key || (key === "network" && row.dataset.networkEvent === "yes"));
        if (!row.hidden) count++;
      });
      const empty = alertsContent.querySelector("[data-no-events]");
      if (empty) empty.hidden = count !== 0 || !alertsContent.querySelector(".ng-event-row");
    }
  });
  alertsDialog?.addEventListener("close", () => {
    ++alertsRequest;
    document.body.classList.remove("ng-modal-open");
    alertsContent.removeAttribute("aria-busy");
    alertsContent.replaceChildren();
    bindDesktopControls();
    alertsInvoker?.focus();
  });
  alertsDialog?.addEventListener("submit", async event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    event.preventDefault();
    const data = new FormData(form);
    data.set("popup", "1");
    const button = form.querySelector("button[type='submit']");
    if (button) button.disabled = true;
    try {
      const res = await fetch(form.action, {method:"POST",body:data,credentials:"same-origin"});
      await loadAlerts(res);
    } catch (_) {
      if (button) button.disabled = false;
      alertsContent.prepend(document.createTextNode(uiText("Could not load alerts. Close and try again.")));
    }
  });

  function notifyDesktopUnknown(delta, eventKey, profileId) {
    if (!desktopAlertsOptedIn() || delta <= 0) return;
    const display = () => {
    try {
      const key = "netguard-last-desktop-event:" + profileId;
      if (window.localStorage.getItem(key) === eventKey) return;
      const notice = new window.Notification(uiText("NetGuard · new unknown MAC observed"), {
        body: uiText(delta === 1
          ? "One new MAC identifier needs administrator verification."
          : delta + " new MAC identifiers need administrator verification."),
        tag: "netguard-unknown-review",
      });
      window.localStorage.setItem(key, eventKey);
      notice.onclick = () => {
        window.focus();
        window.location.href = "/unknown";
      };
    } catch (_error) {
      // Permission can be revoked at any time. In-page alert remains available.
    }
    };
    if (navigator.locks) navigator.locks.request("netguard-desktop-notification", display).catch(() => {});
    else display();
  }

  function showScanNotice(message, isError = false) {
    const container = document.querySelector(".page-wrap");
    if (!container) return;
    container.querySelector(".ng-scan-action")?.remove();
    const notice = document.createElement("div");
    notice.className = "ng-scan-action" + (isError ? " ng-scan-action--error" : "");
    notice.setAttribute("role", isError ? "alert" : "status");
    const copy = document.createElement("span");
    copy.textContent = message;
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = "×";
    dismiss.setAttribute("aria-label", "Dismiss notice");
    dismiss.addEventListener("click", () => notice.remove());
    notice.append(copy, dismiss);
    container.prepend(notice);
  }

  // Scanning should not redirect the user away from a device review or filter.
  // Native HTML form POST remains the no-JavaScript fallback.
  document.querySelectorAll("form.scan-form").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = form.querySelector("[data-scan-trigger]");
      if (button?.disabled) return;
      if (button) button.disabled = true;
      try {
        const response = await fetch(form.action, {
          method: "POST",
          credentials: "same-origin",
          headers: { Accept: "application/json" },
          body: new FormData(form),
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Scan request failed.");
        // Dashboard already reports live scan state. Do not show a second
        // success banner on top of the real scan workbench.
        if (!document.getElementById("live-scan-track")) {
          showScanNotice(result.started ? "Scan started. Results will update automatically."
            : "A scan is already running.");
        }
      } catch (error) {
        showScanNotice(error.message || "Scan unavailable.", true);
      } finally {
        if (button) button.disabled = false;
        refreshStatus();
      }
    });
  });
  const liveRows = document.getElementById("live-rows");
  const recentEvents = document.getElementById("dashboard-events");
  const recentScans = document.getElementById("dashboard-scans");
  const mountedProfileId = document.body.dataset.profileId || "";
  let displayedScanId = document.body.dataset.scanId || "";
  let displayedRevision = [
    mountedProfileId,
    displayedScanId,
    document.body.dataset.alertCount || "",
    document.body.dataset.wifiEventId || "",
    document.body.dataset.confirmedCount || "",
    document.body.dataset.trustedCount || "",
    document.body.dataset.unknownCount || "",
    document.body.dataset.recentCount || "",
    document.body.dataset.presenceRevision || "",
    document.body.dataset.eventRevision || "",
  ].join("|");
  let fetching = false;
  let fragmentFetching = false;
  let lastReportedError = "";
  let initialAlertCount = document.body.dataset.alertCount
    ? Number(document.body.dataset.alertCount) : null;
  let initialUnknownAlertCount = document.body.dataset.unknownAlertCount
    ? Number(document.body.dataset.unknownAlertCount) : null;
  let alertNetwork = mountedProfileId;
  let lastHiddenStatusPoll = 0;
  function notifySecurityEvent(delta, newUnknown) {
    const root = document.querySelector(".page-wrap");
    if (!root || delta <= 0) return;
    root.querySelector(".ng-new-alert")?.remove();
    const box = document.createElement("div");
    box.className = "ng-new-alert " + (newUnknown > 0 ? "ng-new-alert--unknown" : "ng-new-alert--revoked");
    box.setAttribute("role", "alert");
    const graphic = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    graphic.setAttribute("class", "icon");
    graphic.setAttribute("aria-hidden", "true");
    const symbol = document.createElementNS("http://www.w3.org/2000/svg", "use");
    symbol.setAttribute("href", "/static/img/icons.svg#" +
      (newUnknown > 0 ? "device-unknown" : "trust-revoked"));
    graphic.append(symbol);
    const copy = document.createElement("span");
    copy.textContent = newUnknown > 0
      ? (newUnknown === 1 ? "Unknown-device event requires review."
        : newUnknown + " unknown-device events require review.")
      : "Network or trust event recorded. Review Alerts.";
    const link = document.createElement("a");
    link.href = newUnknown > 0 ? "/unknown" : "/alerts";
    link.textContent = newUnknown > 0 ? "Review Unknown" : "View Alerts";
    const close = document.createElement("button");
    close.type = "button";
    close.setAttribute("aria-label", "Dismiss alert");
    close.textContent = "×";
    close.addEventListener("click", () => box.remove());
    box.append(graphic, copy, link, close);
    root.prepend(box);
  }

  function updateAge() {
    document.querySelectorAll("[data-time-utc]").forEach((element) => {
      const age = (Date.now() - Date.parse(element.dataset.timeUtc)) / 1000;
      if (!Number.isFinite(age)) return;
      const seconds = Math.max(0, Math.floor(age));
      element.textContent = seconds < 60
        ? seconds + "s ago"
        : seconds < 3600
          ? Math.floor(seconds / 60) + "m ago"
          : seconds < 86400
            ? Math.floor(seconds / 3600) + "h ago"
            : Math.floor(seconds / 86400) + "d ago";
    });
  }

  function editing() {
    return page === "settings"
      || Boolean(document.querySelector(".review-details[open], .ng-device-details[open], .review-form:focus-within"))
      || Boolean(document.querySelector("form.settings-form:focus-within"));
  }

  async function refreshFragment(revision, currentScan) {
    if (fragmentFetching) return;
    // Settings and lab pages have no live fragment. Record the revision
    // without repeatedly attempting a refresh while a form is being edited.
    if (!liveRows && page !== "alerts" && page !== "history") {
      displayedScanId = currentScan;
      displayedRevision = revision;
      return;
    }
    const pause = document.getElementById("device-refresh-paused");
    if (editing()) {
      if (pause) pause.hidden = false;
      return;
    }
    fragmentFetching = true;
    try {
      let url;
      if (liveRows) {
        const view = liveRows.dataset.liveView || "all";
        url = "/api/device-rows?view=" + encodeURIComponent(view);
      } else if (page === "alerts" || page === "history") {
        url = window.location.pathname;
      }
      const res = await fetch(url, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "text/html" },
      });
      if (res.redirected) { window.location.reload(); return; }
      if (!res.ok) return;
      const responseText = await res.text();
      // A review panel may have opened while the request was in flight.
      if (editing()) { if (pause) pause.hidden = false; return; }
      if (liveRows) {
        // This HTML has already been escaped by our server-side Jinja templates.
        liveRows.innerHTML = responseText;
        sortInventory();
        applyFilter();
        updateAge();
        if (recentEvents) {
          const eventsResponse = await fetch("/api/recent-events", {
            credentials: "same-origin", cache: "no-store",
            headers: { Accept: "text/html" },
          });
          if (eventsResponse.ok) {
            recentEvents.innerHTML = await eventsResponse.text();
            updateAge();
          }
        }
        if (recentScans) {
          const scansResponse = await fetch("/api/recent-scans", {
            credentials: "same-origin", cache: "no-store",
            headers: { Accept: "text/html" },
          });
          if (!scansResponse.ok) return;
          recentScans.innerHTML = await scansResponse.text();
          updateAge();
        }
      } else {
        const doc = new DOMParser().parseFromString(responseText, "text/html");
        const next = doc.querySelector(".ng-dynamic");
        const current = document.querySelector(".ng-dynamic");
        if (next && current) {
          current.innerHTML = next.innerHTML;
          applyEventFilter();
          updateAge();
        }
      }
      displayedScanId = currentScan;
      displayedRevision = revision;
      document.body.dataset.scanId = currentScan;
      if (pause) pause.hidden = true;
    } catch (_err) {
      // Retry on the next status poll; do not replace evidence with dummy rows.
    } finally {
      fragmentFetching = false;
    }
  }

  function textForTime(value) {
    if (!value) return "Not yet";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  }

  async function refreshStatus() {
    if (fetching) return;
    if (document.hidden) {
      if (Date.now() - lastHiddenStatusPoll < 10000) return;
      lastHiddenStatusPoll = Date.now();
    }
    fetching = true;
    try {
      const response = await fetch("/api/status", {
        credentials: "same-origin", cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (response.redirected) { window.location.reload(); return; }
      if (!response.ok) throw new Error("Status unavailable");
      const data = await response.json();
      const selectedProfileId = data.profile_id == null ? "" : String(data.profile_id);
      // A second browser tab may switch the selected profile. Reload rather
      // than leave the old title and actions pointed at a different network.
      if (selectedProfileId !== mountedProfileId) {
        window.location.reload();
        return;
      }
      const scan = data.scan || {};
      const pulse = document.querySelector(".ng-command-pulse");
      if (pulse) pulse.classList.toggle("ng-command-pulse--idle",
        !scan.monitor_enabled || Boolean(scan.last_error));
      if (alertNetwork !== selectedProfileId) {
        alertNetwork = selectedProfileId;
        initialAlertCount = null;
        initialUnknownAlertCount = null;
      }
      const totalAlerts = Number(data.alert_count || 0);
      if (lastViewedNetwork !== selectedProfileId) {
        lastViewedNetwork = selectedProfileId;
        lastViewedAlertCount = totalAlerts;
      }
      if (alertIndicator) alertIndicator.hidden = lastViewedAlertCount === null || totalAlerts <= lastViewedAlertCount;
      const unknownAlerts = Number(data.unknown_alert_count || 0);
      if (initialAlertCount !== null && totalAlerts > initialAlertCount) {
        const unknownDelta = initialUnknownAlertCount === null ? 0
          : Math.max(0, unknownAlerts - initialUnknownAlertCount);
        notifySecurityEvent(totalAlerts - initialAlertCount, unknownDelta);
      }
      initialAlertCount = totalAlerts;
      if (initialUnknownAlertCount !== null && unknownAlerts > initialUnknownAlertCount) {
        notifyDesktopUnknown(unknownAlerts - initialUnknownAlertCount, selectedProfileId + ":" + totalAlerts + ":" + (data.last_scan?.scanned_at_utc || ""), selectedProfileId);
      }
      initialUnknownAlertCount = unknownAlerts;
      const viewCount = document.querySelector("[data-alert-view-count]");
      if (viewCount && !alertsDialog?.open) viewCount.textContent =
        Math.min(150, totalAlerts) + " recent events";
      const busy = Boolean(scan.running);
      const active = Boolean(scan.monitor_enabled);
      const since = scan.last_finished_utc
        ? (Date.now() - Date.parse(scan.last_finished_utc)) / 1000
        : null;
      const age = since != null && Number.isFinite(since) ? Math.max(0, Math.floor(since)) : null;

      scanButtons.forEach((btn) => {
        btn.disabled = busy;
        btn.setAttribute("aria-busy", String(busy));
        btn.setAttribute("aria-label", busy ? "Network scan in progress" : "Run scan");
        const label = btn.querySelector("span");
        if (label) label.textContent = busy ? "Scanning..." : "Scan now";
      });
      const configured = Boolean(data.monitor_configured);
      const succeeded = Boolean(scan.last_success_utc);
      const successAge = succeeded
        ? (Date.now() - Date.parse(scan.last_success_utc)) / 1000
        : null;
      const evidenceFresh = successAge !== null && Number.isFinite(successAge)
        && successAge >= 0 && successAge < Math.max(35, Number(scan.monitor_interval_seconds || 10) * 3);
      const isRouterMode = data.router_mode === "openwrt_ssh";
      const routerSuccessAge = scan.last_router_success_utc
        ? (Date.now() - Date.parse(scan.last_router_success_utc)) / 1000 : null;
      const routerFresh = Number.isFinite(routerSuccessAge)
        && routerSuccessAge >= 0 && routerSuccessAge < 40
        && !scan.router_error;
      const degraded = Object.values(scan.discovery_sources || {}).some(item => item?.status === "failed");
      const monitorHealthy = configured && active && !scan.last_error
        && (busy || evidenceFresh) && (!isRouterMode || routerFresh);
      if (badge) badge.classList.toggle("live-badge--stale", !monitorHealthy || degraded);
      if (liveLabel) {
        liveLabel.textContent = !configured ? "No network"
          : scan.reset_in_progress ? "Resetting data"
          : busy ? "Scanning..."
          : isRouterMode && scan.router_error ? "OpenWrt unavailable"
          : scan.last_error ? "Scan error"
          : degraded && evidenceFresh ? "Reduced coverage"
          : isRouterMode && routerFresh ? "Wi-Fi · " + Math.round(routerSuccessAge) + "s ago"
          : degraded && evidenceFresh ? "Reduced coverage"
        : monitorHealthy ? "Monitoring active"
          : isRouterMode ? "Waiting for router" 
          : active ? "Waiting for successful scan" : "Manual mode";
      }
      if (monitor) monitor.textContent = !configured ? "Choose a network"
        : scan.last_error ? "Scan error"
        : busy ? "Scanning local network..."
        : degraded && evidenceFresh ? "Reduced coverage"
        : monitorHealthy ? "Continuous discovery active"
        : active ? "Monitoring scheduled · no fresh scan evidence"
        : "Manual scanning";
      const mode = document.getElementById("monitor-settings-mode");
      if (mode) mode.textContent = !configured ? "No network"
        : busy ? "Scanning local network"
        : scan.last_error ? "Scan error"
        : monitorHealthy ? "Monitoring active"
        : active ? "Waiting for first successful scan" : "Manual mode";
      const lastSuccess = document.getElementById("monitor-last-success");
      if (lastSuccess) lastSuccess.textContent = scan.last_success_utc
        ? textForTime(scan.last_success_utc) : "None yet";
      const recovery = document.getElementById("scan-error-action");
      if (recovery) recovery.hidden = !scan.last_error && !degraded;
      const error = document.getElementById("scan-error");
      if (error) {
        error.hidden = !scan.last_error;
        error.textContent = scan.last_error || "";
      }
      if (scan.last_error && scan.last_error !== lastReportedError && !error) {
        document.querySelectorAll(".ng-scan-flash").forEach((el) => el.remove());
        const notice = document.createElement("div");
        notice.setAttribute("role", "alert");
        notice.className = "flash flash--error ng-scan-flash";
        notice.textContent = "Scan error: " + scan.last_error;
        document.querySelector(".page-wrap")?.prepend(notice);
      } else if (!scan.last_error) {
        document.querySelectorAll(".ng-scan-flash").forEach((el) => el.remove());
      }
      lastReportedError = scan.last_error || "";

      const keys = ["inventory_count", "observed_count", "unknown_count", "recent_unknown_count", "review_unknown_count", "archived_unknown_count", "trusted_count", "router_confirmed_count", "disconnected_count"];
      keys.forEach((key) => {
        document.querySelectorAll('[data-stat="' + key + '"]').forEach((node) => {
          node.textContent = String(data[key] ?? 0);
        });
      });
      const total = document.querySelector("[data-view-count]");
      if (total) {
        const view = total.dataset.viewCount;
        const number = view === "recent" ? data.observed_count
          : view === "connected" ? data.router_confirmed_count
          : view === "disconnected" ? data.disconnected_count
          : view === "unknown" ? data.review_unknown_count
          : view === "archived" ? data.archived_unknown_count
          : view === "trusted" ? data.trusted_count : data.inventory_count;
        total.textContent = number + " devices";
      }
      const scanLabel = document.getElementById("last-scan-label");
      if (scanLabel) scanLabel.textContent = textForTime(data.latest_scan_time);

      window.NetGuardUx?.updateLive(data);
      const current = data.last_scan?.id == null ? "" : String(data.last_scan.id);
      const revision = [
        selectedProfileId,
        current,
        String(data.alert_count ?? ""),
        String(data.latest_wifi_event_id ?? ""),
        String(data.router_confirmed_count ?? ""),
        String(data.trusted_count ?? ""),
        String(data.unknown_count ?? ""),
        String(data.observed_count ?? ""),
        String(data.presence_revision ?? ""),
        String(data.event_revision ?? ""),
      ].join("|");
      if (revision !== displayedRevision) {
        await refreshFragment(revision, current);
      }
      updateAge();
    } catch (_err) {
      if (badge) badge.classList.add("live-badge--stale");
      if (liveLabel) liveLabel.textContent = "Disconnected from local server";
    } finally {
      fetching = false;
    }
  }

  // Router station snapshot and hostapd events are rendered from real SQLite
  // evidence only. Automatic refresh is presentation; no fake connections.
  const wifiLive = document.getElementById("wifi-live-data");
  let wifiLoading = false;
  async function refreshWifi() {
    if (!wifiLive || wifiLoading || document.hidden) return;
    wifiLoading = true;
    try {
      const response = await fetch("/api/wifi-fragment", {
        credentials: "same-origin", cache: "no-store",
        headers: { Accept: "text/html" },
      });
      if (response.ok) wifiLive.innerHTML = await response.text();
    } catch (_err) {
      // Keep last known evidence with its original timestamp.
    } finally {
      wifiLoading = false;
    }
  }
  if (wifiLive) window.setInterval(refreshWifi, 3000);

  window.setInterval(refreshStatus, 3000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refreshStatus();
  });
  refreshStatus();
})();
