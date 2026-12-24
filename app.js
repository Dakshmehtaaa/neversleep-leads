(() => {
  "use strict";

  const SESSION_STORAGE = "ns_leads_session_v2";
  const LEGACY_KEY_STORAGE = "ns_leads_key_v1";
  const STATE_STORAGE = "ns_leads_state_v1";
  const THEME_STORAGE = "ns_leads_theme_v1";
  const WA_TPL_STORAGE = "ns_leads_wa_tpl_v1";

  const STATUSES = ["To Do", "WA Sent", "Called", "Follow Up", "Interested", "Not a Fit"];
  const STATUS_COLORS = {
    "To Do": "#7B3CF0",
    "WA Sent": "#10B981",
    "Called": "#3B82F6",
    "Follow Up": "#F59E0B",
    "Interested": "#059669",
    "Not a Fit": "#94A3B8",
  };
  const TIER_RANK = { hot: 0, warm: 1, explore: 2 };

  let leadsData = [];
  let metaSummary = {};
  let userState = {};
  let activePage = "tracker";
  let waTemplate = localStorage.getItem(WA_TPL_STORAGE) || "intro";
  let filters = {
    search: "",
    status: "All",
    sort: "priority",
    attr: new Set(),
    city: null,
    timeline: null,
  };
  let openDrawers = new Set();
  let snackbarTimer = null;
  let lastUndo = null;
  let eventsBound = false;
  let currentEmail = "";

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function applyTheme(theme) {
    const t = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem(THEME_STORAGE, t);
    $("themeIcon").textContent = t === "dark" ? "☀️" : "🌙";
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function bytesToB64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  async function sha256Hex(str) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  async function deriveKek(email, password, saltBytes, iterations) {
    const raw = new TextEncoder().encode(`${email}:${password}`);
    const baseKey = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function decryptPayloadWithDek(enc, dekBytes) {
    const dekKey = await crypto.subtle.importKey("raw", dekBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(enc.payload.iv) },
      dekKey,
      b64ToBytes(enc.payload.data)
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  // A failed download is not a wrong password: callers must keep the session and say so.
  async function loadEncrypted() {
    try {
      const resp = await fetch("leads.enc.json", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return await resp.json();
    } catch {
      const err = new Error("Could not load the leads. Check your connection and try again.");
      err.offline = true;
      throw err;
    }
  }

  async function unlockWithCredentials(email, password) {
    const enc = await loadEncrypted();
    const e = email.trim().toLowerCase();
    const tag = (await sha256Hex(`${enc.emailSalt}:${e}`)).slice(0, 24);
    const slot = (enc.slots || []).find((s) => s.tag === tag);
    if (!slot) throw new Error("Access denied.");
    const kek = await deriveKek(e, password, b64ToBytes(slot.salt), enc.iterations);
    const dekBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(slot.iv) },
      kek,
      b64ToBytes(slot.wrapped)
    );
    const dekBytes = new Uint8Array(dekBuf);
    const data = await decryptPayloadWithDek(enc, dekBytes);
    localStorage.setItem(SESSION_STORAGE, JSON.stringify({ email: e, dek: bytesToB64(dekBytes) }));
    return { email: e, data };
  }

  async function unlockWithSession(session) {
    const enc = await loadEncrypted();
    const dekBytes = b64ToBytes(session.dek);
    if (dekBytes.length !== 32) throw new Error("Invalid session.");
    const data = await decryptPayloadWithDek(enc, dekBytes);
    return { email: session.email, data };
  }

  function getLeadState(id) {
    return userState[id] || { status: "To Do", note: "", updatedAt: null };
  }

  // Keeps only well-formed entries, so a wrong or damaged file can never break the counts.
  function cleanState(raw) {
    const clean = {};
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return clean;
    for (const [id, st] of Object.entries(raw)) {
      if (!st || typeof st !== "object" || !STATUSES.includes(st.status)) continue;
      clean[id] = {
        status: st.status,
        note: typeof st.note === "string" ? st.note : "",
        updatedAt: typeof st.updatedAt === "string" ? st.updatedAt : null,
      };
    }
    return clean;
  }

  function saveUserState() {
    localStorage.setItem(STATE_STORAGE, JSON.stringify(userState));
  }

  function setLeadStatus(id, nextStatus, { allowUndo = false } = {}) {
    const prev = getLeadState(id);
    if (prev.status === nextStatus) return;
    if (allowUndo) {
      lastUndo = { id, prevStatus: prev.status };
    }
    userState[id] = {
      status: nextStatus,
      note: prev.note || "",
      updatedAt: new Date().toISOString(),
    };
    saveUserState();
    renderAll();
    if (allowUndo) {
      showSnackbar(`Marked "${nextStatus}"`, true);
    }
  }

  function setLeadNote(id, note) {
    const prev = getLeadState(id);
    userState[id] = {
      status: prev.status || "To Do",
      note,
      updatedAt: new Date().toISOString(),
    };
    saveUserState();
    updateProgressHeader();
  }

  function showSnackbar(msg, withUndo = false) {
    clearTimeout(snackbarTimer);
    $("snackbarText").textContent = msg;
    $("snackbarUndoBtn").classList.toggle("hidden", !withUndo);
    $("snackbar").classList.remove("hidden");
    snackbarTimer = setTimeout(() => {
      $("snackbar").classList.add("hidden");
    }, 4000);
  }

  function buildWhatsAppUrl(lead) {
    const locText = lead.location === "Other" ? "your city" : lead.location;
    const brochure = metaSummary.brochureUrl || "https://neversleepstore.in/";
    let text = "";
    if (waTemplate === "intro") {
      text = `Hi ${lead.firstName}, Harsh here from Never Sleep Store 24x7 (Phase 5, Mohali). Thanks for applying for our franchise in ${locText}! Here is our official Franchise Partner Kit: ${brochure} — let me know a good time for a quick 5-min call.`;
    } else if (waTemplate === "quick") {
      text = `Hi ${lead.firstName}, Harsh from Never Sleep Store 24x7 (Mohali). Got your franchise inquiry for ${locText}. Are you free for a quick 5-minute call today?`;
    } else {
      text = `Hi ${lead.firstName}, following up on your Never Sleep Store 24x7 franchise inquiry. Did you get a chance to check the brochure? Happy to answer any questions or host you at our Phase 5, Mohali store.`;
    }
    return `https://wa.me/91${lead.phone10}?text=${encodeURIComponent(text)}`;
  }

  function getFilteredLeads() {
    const q = filters.search.trim().toLowerCase();
    let list = leadsData.filter((l) => {
      const st = getLeadState(l.id);
      if (filters.status !== "All" && st.status !== filters.status) return false;
      if (filters.city && l.location !== filters.city) return false;
      if (filters.timeline && l.timeline !== filters.timeline) return false;
      if (filters.attr.has("hot") && l.tier !== "hot") return false;
      if (filters.attr.has("budget") && !l.budgetReady) return false;
      if (filters.attr.has("tricity") && !l.isTricity) return false;
      if (filters.attr.has("immediate") && l.timeline !== "Immediately (<30d)") return false;
      if (filters.attr.has("exp") && !l.experience) return false;
      if (q) {
        const hay = `${l.name} ${l.phone10} ${l.phoneDisplay} ${l.location} ${st.note || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      if (filters.sort === "priority") {
        const sa = getLeadState(a.id).status === "Not a Fit" ? 1 : 0;
        const sb = getLeadState(b.id).status === "Not a Fit" ? 1 : 0;
        if (sa !== sb) return sa - sb;
        if (TIER_RANK[a.tier] !== TIER_RANK[b.tier]) return TIER_RANK[a.tier] - TIER_RANK[b.tier];
        return b.createdIsoIst.localeCompare(a.createdIsoIst);
      }
      if (filters.sort === "newest") {
        return b.createdIsoIst.localeCompare(a.createdIsoIst);
      }
      if (filters.sort === "city") {
        return a.location.localeCompare(b.location) || a.name.localeCompare(b.name);
      }
      if (filters.sort === "status") {
        return (
          STATUSES.indexOf(getLeadState(a.id).status) - STATUSES.indexOf(getLeadState(b.id).status) ||
          TIER_RANK[a.tier] - TIER_RANK[b.tier]
        );
      }
      return 0;
    });
    return list;
  }

  function updateProgressHeader() {
    const total = leadsData.length;
    const counts = Object.fromEntries(STATUSES.map((s) => [s, 0]));
    for (const l of leadsData) {
      counts[getLeadState(l.id).status]++;
    }
    const contacted = total - counts["To Do"];
    const pct = total ? Math.round((contacted / total) * 100) : 0;
    $("headerProgressText").textContent = `${contacted} / ${total} contacted`;
    $("progressRatio").textContent = `${contacted} of ${total} contacted (${pct}%)`;
    $("progressFill").style.width = `${pct}%`;
    $("navTodoBadge").textContent = counts["To Do"];
    $("navTodoBadge").classList.toggle("hidden", counts["To Do"] === 0);

    const hotCount = leadsData.filter((l) => l.tier === "hot").length;
    $("quickCountsRow").innerHTML = [
      `🔥 ${hotCount} Hot`,
      `⏳ ${counts["To Do"]} To Do`,
      `✅ ${counts["Interested"]} Interested`,
      `📞 ${counts["Follow Up"]} Follow Up`,
    ]
      .map((t) => `<span class="mini-stat-pill">${t}</span>`)
      .join("");
  }

  function renderChips() {
    const counts = { All: leadsData.length };
    for (const s of STATUSES) counts[s] = 0;
    for (const l of leadsData) counts[getLeadState(l.id).status]++;

    $("statusChips").innerHTML = ["All", ...STATUSES]
      .map(
        (s) =>
          `<button type="button" class="status-chip ${filters.status === s ? "active" : ""}" data-status="${escapeHtml(s)}">${escapeHtml(s)} (${counts[s]})</button>`
      )
      .join("");

    document.querySelectorAll(".attr-chip").forEach((btn) => {
      btn.classList.toggle("active", filters.attr.has(btn.dataset.attr));
    });

    const hasExtra =
      filters.search ||
      filters.status !== "All" ||
      filters.attr.size > 0 ||
      filters.city ||
      filters.timeline;
    $("clearFiltersBtn").classList.toggle("hidden", !hasExtra);
  }

  function renderLeads() {
    const list = getFilteredLeads();
    const parts = [`Showing ${list.length} of ${leadsData.length}`];
    if (filters.city) parts.push(`City: ${filters.city}`);
    if (filters.timeline) parts.push(`Timeline: ${filters.timeline}`);
    $("resultsMeta").textContent = parts.join(" · ");

    if (!list.length) {
      $("leadsList").innerHTML = `<div class="empty-state">No leads match these filters.<br/>Tap <strong>Reset</strong> to show all ${leadsData.length} forms.</div>`;
      return;
    }

    $("leadsList").innerHTML = list
      .map((l) => {
        const st = getLeadState(l.id);
        const isDone = st.status !== "To Do" && st.status !== "Not a Fit";
        const isNotFit = st.status === "Not a Fit";
        const tierLabel = l.tier === "hot" ? "🔥 Hot" : l.tier === "warm" ? "⚡ Warm" : "❄️ Explore";
        const drawerOpen = openDrawers.has(l.id);
        const waUrl = buildWhatsAppUrl(l);
        const statusOpts = STATUSES.map(
          (s) => `<option value="${escapeHtml(s)}" ${st.status === s ? "selected" : ""}>${escapeHtml(s)}</option>`
        ).join("");

        return `
        <article class="lead-card ${isDone ? "is-done" : ""} ${isNotFit ? "is-notfit" : ""}" data-id="${l.id}">
          <div class="lead-top">
            <button type="button" class="todo-toggle ${isDone ? "checked" : ""}" data-action="toggle-done" aria-label="Toggle contacted">
              ${isDone ? "✓" : ""}
            </button>
            <div class="lead-head-main">
              <div class="lead-name-row">
                <span class="tier-pill tier-${l.tier}">${tierLabel}</span>
                <span class="lead-name">${escapeHtml(l.name)}</span>
              </div>
              <div class="lead-time">${escapeHtml(l.timeLabel)} IST · ${escapeHtml(l.phoneDisplay)}</div>
            </div>
            <select class="status-select" data-action="status" data-status="${escapeHtml(st.status)}" aria-label="Lead status">
              ${statusOpts}
            </select>
          </div>

          <div class="lead-tags">
            <span class="q-pill city">📍 ${escapeHtml(l.location)}</span>
            <span class="q-pill ${l.budgetReady ? "good" : ""}">${l.budgetReady ? "💰 ₹25–35L Ready" : "💰 Exploring"}</span>
            <span class="q-pill">⏱️ ${escapeHtml(l.timeline)}</span>
            <span class="q-pill">${l.experience ? "🏪 Biz Exp" : "🆕 No Exp"}</span>
          </div>

          ${st.note && !drawerOpen ? `<div class="note-preview">📝 ${escapeHtml(st.note)}</div>` : ""}

          <div class="lead-actions">
            <a href="${waUrl}" target="_blank" rel="noopener" class="act-btn act-wa" data-action="wa">
              💬 WhatsApp
            </a>
            <a href="tel:+91${l.phone10}" class="act-btn act-call" data-action="call">
              📞 Call
            </a>
            <button type="button" class="act-btn act-more" data-action="drawer" aria-expanded="${drawerOpen}">
              ${drawerOpen ? "▲" : "📝"}
            </button>
          </div>

          ${
            drawerOpen
              ? `<div class="lead-drawer">
                  <div class="drawer-phone-row">
                    <span>${escapeHtml(l.phoneDisplay)}</span>
                    <button type="button" class="copy-btn" data-action="copy">📋 Copy Number</button>
                  </div>
                  <textarea class="note-input" data-action="note" placeholder="Add call notes (e.g., owns shop in Kharar, callback Friday)...">${escapeHtml(st.note || "")}</textarea>
                </div>`
              : ""
          }
        </article>`;
      })
      .join("");
  }

  function donutSvg(pct, color) {
    const r = 34;
    const c = 2 * Math.PI * r;
    const dash = ((pct / 100) * c).toFixed(1);
    return `
      <svg class="donut-svg" viewBox="0 0 84 84" aria-hidden="true">
        <circle cx="42" cy="42" r="${r}" fill="none" stroke="var(--surface-soft)" stroke-width="10" />
        <circle cx="42" cy="42" r="${r}" fill="none" stroke="${color}" stroke-width="10"
          stroke-dasharray="${dash} ${c.toFixed(1)}" stroke-linecap="round"
          transform="rotate(-90 42 42)" />
        <text x="42" y="46" text-anchor="middle" font-size="16" font-weight="800" fill="var(--ink)">${pct}%</text>
      </svg>`;
  }

  function renderStats() {
    const total = leadsData.length;
    const readyCount = leadsData.filter((l) => l.budgetReady).length;
    const tricityCount = leadsData.filter((l) => l.isTricity).length;
    const hotCount = leadsData.filter((l) => l.tier === "hot").length;
    const expCount = leadsData.filter((l) => l.experience).length;
    const powerAll = leadsData.filter((l) => l.budgetReady && l.isTricity && l.experience).length;
    const powerReadyExp = leadsData.filter((l) => l.budgetReady && l.experience).length;

    $("kpiGrid").innerHTML = `
      <div class="kpi-tile">
        <div class="kpi-val">${total}</div>
        <div class="kpi-lbl">Total Forms</div>
        <div class="kpi-sub">3–5 Dec 2026 (IST)</div>
      </div>
      <div class="kpi-tile tappable" id="kpiReady">
        <div class="kpi-val">${readyCount} <span style="font-size:15px;color:var(--muted)">(${Math.round((readyCount / total) * 100)}%)</span></div>
        <div class="kpi-lbl">₹25–35L Ready</div>
        <div class="kpi-sub">Tap to view →</div>
      </div>
      <div class="kpi-tile tappable" id="kpiTricity">
        <div class="kpi-val">${tricityCount} <span style="font-size:15px;color:var(--muted)">(${Math.round((tricityCount / total) * 100)}%)</span></div>
        <div class="kpi-lbl">Tricity Leads</div>
        <div class="kpi-sub">Tap to view →</div>
      </div>
      <div class="kpi-tile tappable" id="kpiHot">
        <div class="kpi-val">${hotCount}</div>
        <div class="kpi-lbl">🔥 Hot Priority</div>
        <div class="kpi-sub">Ready + Tricity + &lt;3m →</div>
      </div>
    `;

    // Outreach progress
    const statusCounts = Object.fromEntries(STATUSES.map((s) => [s, 0]));
    for (const l of leadsData) statusCounts[getLeadState(l.id).status]++;
    const contacted = total - statusCounts["To Do"];
    $("outreachPctBadge").textContent = `${Math.round((contacted / total) * 100)}% contacted`;
    $("outreachStackedBar").innerHTML = STATUSES.map((s) => {
      const w = (statusCounts[s] / total) * 100;
      return `<div class="stack-seg" style="width:${w}%;background:${STATUS_COLORS[s]}" title="${s}: ${statusCounts[s]}"></div>`;
    }).join("");
    $("outreachLegend").innerHTML = STATUSES.map(
      (s) => `
      <div class="legend-item">
        <span class="legend-left"><span class="legend-dot" style="background:${STATUS_COLORS[s]}"></span>${escapeHtml(s)}</span>
        <span>${statusCounts[s]}</span>
      </div>`
    ).join("");

    // Locations
    const locCounts = {};
    for (const l of leadsData) locCounts[l.location] = (locCounts[l.location] || 0) + 1;
    const locEntries = Object.entries(locCounts).sort((a, b) => b[1] - a[1]);
    $("locationBars").innerHTML = locEntries
      .map(([loc, cnt]) => {
        const pct = Math.round((cnt / total) * 100);
        return `
        <button type="button" class="bar-row" data-city="${escapeHtml(loc)}">
          <div class="bar-row-top">
            <span>${escapeHtml(loc)}</span>
            <span>${cnt} (${pct}%)</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </button>`;
      })
      .join("");

    // Donuts
    const readyPct = Math.round((readyCount / total) * 100);
    const expPct = Math.round((expCount / total) * 100);
    $("qualDonuts").innerHTML = `
      <div class="donut-box">
        ${donutSvg(readyPct, "#10B981")}
        <div class="donut-title">₹25–35L Ready</div>
        <div class="donut-sub">${readyCount} Ready · ${total - readyCount} Exploring</div>
      </div>
      <div class="donut-box">
        ${donutSvg(expPct, "#7B3CF0")}
        <div class="donut-title">Prior Biz / Retail Exp</div>
        <div class="donut-sub">${expCount} Yes · ${total - expCount} No</div>
      </div>
    `;
    $("powerOverlapBox").innerHTML = `
      <span>⭐ <strong>${powerAll} leads</strong> have ₹25–35L + Tricity + Experience (${powerReadyExp} Ready + Exp overall)</span>
      <span>→</span>
    `;

    // Timeline
    const tlOrder = ["Immediately (<30d)", "1–3 months", "3–6 months"];
    const tlCounts = Object.fromEntries(tlOrder.map((t) => [t, 0]));
    for (const l of leadsData) tlCounts[l.timeline]++;
    $("timelineBars").innerHTML = tlOrder
      .map((tl) => {
        const cnt = tlCounts[tl];
        const pct = Math.round((cnt / total) * 100);
        return `
        <button type="button" class="bar-row" data-timeline="${escapeHtml(tl)}">
          <div class="bar-row-top">
            <span>${escapeHtml(tl)}</span>
            <span>${cnt} (${pct}%)</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </button>`;
      })
      .join("");

    // Days
    const days = ["03 Dec", "04 Dec", "05 Dec"];
    const dayCounts = Object.fromEntries(days.map((d) => [d, 0]));
    for (const l of leadsData) dayCounts[l.dayIst] = (dayCounts[l.dayIst] || 0) + 1;
    const maxDay = Math.max(...Object.values(dayCounts), 1);
    $("dayChart").innerHTML = days
      .map((d) => {
        const c = dayCounts[d];
        const h = Math.max(12, Math.round((c / maxDay) * 66));
        return `
        <div class="day-col">
          <span class="day-count">${c}</span>
          <div class="day-bar" style="height:${h}px"></div>
          <span class="day-lbl">${d}</span>
        </div>`;
      })
      .join("");

    const morning = leadsData.filter((l) => l.hourIst >= 6 && l.hourIst < 12).length;
    const afternoon = leadsData.filter((l) => l.hourIst >= 12 && l.hourIst < 18).length;
    const eveNight = leadsData.filter((l) => l.hourIst >= 18 || l.hourIst < 6).length;
    $("todPills").innerHTML = `
      <div class="tod-pill"><div class="tod-val">${morning}</div><div class="tod-lbl">Morning 6–12</div></div>
      <div class="tod-pill"><div class="tod-val">${afternoon}</div><div class="tod-lbl">Afternoon 12–6</div></div>
      <div class="tod-pill"><div class="tod-val">${eveNight}</div><div class="tod-lbl">Evening/Night</div></div>
    `;

    $("adRefStrip").textContent =
      `Meta Ad Reference (${metaSummary.campaignDates || "2–5 Dec"}): ₹${Math.round(metaSummary.spendInr || 1349)} spent · ₹${(metaSummary.costPerFormInr || 40.89).toFixed(2)}/form · ${metaSummary.fbForms || 21} FB / ${metaSummary.igForms || 12} IG`;
  }

  function switchPage(page) {
    activePage = page;
    $("pageTracker").classList.toggle("active", page === "tracker");
    $("pageStats").classList.toggle("active", page === "stats");
    document.querySelectorAll(".nav-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.page === page);
    });
    if (page === "stats") renderStats();
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function jumpToFilteredTracker({ status = "All", attr = [], city = null, timeline = null }) {
    filters.status = status;
    filters.attr = new Set(attr);
    filters.city = city;
    filters.timeline = timeline;
    switchPage("tracker");
    renderAll();
  }

  function renderAll() {
    updateProgressHeader();
    renderChips();
    renderLeads();
    renderStats();
  }

  function bindEvents() {
    if (eventsBound) return;
    eventsBound = true;

    $("themeToggle").addEventListener("click", () => {
      const curr = document.documentElement.getAttribute("data-theme");
      applyTheme(curr === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".nav-tab").forEach((tab) => {
      tab.addEventListener("click", () => switchPage(tab.dataset.page));
    });

    document.querySelectorAll(".wa-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tpl === waTemplate);
      btn.addEventListener("click", () => {
        waTemplate = btn.dataset.tpl;
        localStorage.setItem(WA_TPL_STORAGE, waTemplate);
        document.querySelectorAll(".wa-pill").forEach((b) => b.classList.toggle("active", b === btn));
        renderLeads();
      });
    });

    $("searchInput").addEventListener("input", (e) => {
      filters.search = e.target.value;
      $("clearSearchBtn").classList.toggle("hidden", !filters.search);
      renderChips();
      renderLeads();
    });

    $("clearSearchBtn").addEventListener("click", () => {
      filters.search = "";
      $("searchInput").value = "";
      $("clearSearchBtn").classList.add("hidden");
      renderChips();
      renderLeads();
    });

    $("sortSelect").addEventListener("change", (e) => {
      filters.sort = e.target.value;
      renderLeads();
    });

    $("statusChips").addEventListener("click", (e) => {
      const btn = e.target.closest(".status-chip");
      if (!btn) return;
      filters.status = btn.dataset.status;
      renderChips();
      renderLeads();
    });

    document.querySelectorAll(".attr-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const a = btn.dataset.attr;
        if (filters.attr.has(a)) filters.attr.delete(a);
        else filters.attr.add(a);
        renderChips();
        renderLeads();
      });
    });

    $("clearFiltersBtn").addEventListener("click", () => {
      filters.search = "";
      $("searchInput").value = "";
      $("clearSearchBtn").classList.add("hidden");
      filters.status = "All";
      filters.attr.clear();
      filters.city = null;
      filters.timeline = null;
      renderAll();
    });

    $("leadsList").addEventListener("click", (e) => {
      const card = e.target.closest(".lead-card");
      if (!card) return;
      const id = card.dataset.id;
      const lead = leadsData.find((l) => l.id === id);
      const actEl = e.target.closest("[data-action]");
      if (!actEl) return;
      const action = actEl.dataset.action;

      if (action === "toggle-done") {
        const curr = getLeadState(id).status;
        setLeadStatus(id, curr === "To Do" ? "Called" : "To Do", { allowUndo: true });
      } else if (action === "wa") {
        if (getLeadState(id).status === "To Do") {
          setLeadStatus(id, "WA Sent", { allowUndo: true });
        }
      } else if (action === "call") {
        if (getLeadState(id).status === "To Do") {
          setLeadStatus(id, "Called", { allowUndo: true });
        }
      } else if (action === "drawer") {
        if (openDrawers.has(id)) openDrawers.delete(id);
        else openDrawers.add(id);
        renderLeads();
      } else if (action === "copy" && lead) {
        navigator.clipboard?.writeText(`+91${lead.phone10}`).then(() => {
          showSnackbar(`Copied +91 ${lead.phone10}`);
        });
      }
    });

    $("leadsList").addEventListener("change", (e) => {
      const sel = e.target.closest('select[data-action="status"]');
      if (!sel) return;
      const card = sel.closest(".lead-card");
      setLeadStatus(card.dataset.id, sel.value, { allowUndo: true });
    });

    $("leadsList").addEventListener("input", (e) => {
      const ta = e.target.closest('textarea[data-action="note"]');
      if (!ta) return;
      const card = ta.closest(".lead-card");
      setLeadNote(card.dataset.id, ta.value);
    });

    $("snackbarUndoBtn").addEventListener("click", () => {
      if (!lastUndo) return;
      const { id, prevStatus } = lastUndo;
      lastUndo = null;
      setLeadStatus(id, prevStatus, { allowUndo: false });
      $("snackbar").classList.add("hidden");
    });

    // Stats drilldowns
    $("pageStats").addEventListener("click", (e) => {
      const cityBtn = e.target.closest("[data-city]");
      if (cityBtn) return jumpToFilteredTracker({ city: cityBtn.dataset.city });

      const tlBtn = e.target.closest("[data-timeline]");
      if (tlBtn) return jumpToFilteredTracker({ timeline: tlBtn.dataset.timeline });

      if (e.target.closest("#kpiReady")) return jumpToFilteredTracker({ attr: ["budget"] });
      if (e.target.closest("#kpiTricity")) return jumpToFilteredTracker({ attr: ["tricity"] });
      if (e.target.closest("#kpiHot")) return jumpToFilteredTracker({ attr: ["hot"] });
      if (e.target.closest("#powerOverlapBox")) {
        return jumpToFilteredTracker({ attr: ["budget", "tricity", "exp"] });
      }
    });

    $("shareUpdateBtn").addEventListener("click", () => {
      const counts = Object.fromEntries(STATUSES.map((s) => [s, 0]));
      const interestedNames = [];
      for (const l of leadsData) {
        const s = getLeadState(l.id).status;
        counts[s]++;
        if (s === "Interested") interestedNames.push(`${l.name} (${l.location})`);
      }
      const contacted = leadsData.length - counts["To Do"];
      let msg = `Never Sleep Franchise Leads Update (${contacted}/${leadsData.length} contacted):\n• Interested: ${counts["Interested"]}\n• Follow Up: ${counts["Follow Up"]}\n• WA Sent: ${counts["WA Sent"]}\n• Called: ${counts["Called"]}\n• To Do: ${counts["To Do"]}\n• Not a Fit: ${counts["Not a Fit"]}`;
      if (interestedNames.length) {
        msg += `\n\nInterested:\n- ${interestedNames.join("\n- ")}`;
      }
      window.open(`https://wa.me/?text=${encodeURIComponent(msg)}`, "_blank", "noopener");
    });

    // Backup modal
    $("backupBtn").addEventListener("click", () => $("backupModal").classList.remove("hidden"));
    $("closeModalBtn").addEventListener("click", () => $("backupModal").classList.add("hidden"));
    $("backupModal").addEventListener("click", (e) => {
      if (e.target === $("backupModal")) $("backupModal").classList.add("hidden");
    });

    $("exportStateBtn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(userState, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `never-sleep-leads-progress-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
    });

    $("importStateInput").addEventListener("change", (e) => {
      const file = e.target.files?.[0];
      e.target.value = ""; // so the same file can be picked again
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const imported = cleanState(JSON.parse(String(reader.result)));
          if (!Object.keys(imported).length) {
            showSnackbar("No lead progress found in this file");
            return;
          }
          userState = imported;
          saveUserState();
          renderAll();
          $("backupModal").classList.add("hidden");
          showSnackbar("Progress imported");
        } catch {
          showSnackbar("Invalid JSON backup file");
        }
      };
      reader.readAsText(file);
    });

    $("copyAppLinkBtn").addEventListener("click", () => {
      const url = `${location.origin}${location.pathname}`;
      navigator.clipboard?.writeText(url).then(() => {
        $("backupModal").classList.add("hidden");
        showSnackbar("App link copied");
      });
    });

    $("signOutBtn").addEventListener("click", () => {
      localStorage.removeItem(SESSION_STORAGE);
      leadsData = [];
      currentEmail = "";
      $("backupModal").classList.add("hidden");
      $("appShell").classList.add("hidden");
      $("passwordInput").value = "";
      $("loginError").classList.add("hidden");
      $("lockScreen").classList.remove("hidden");
    });

    $("resetStateBtn").addEventListener("click", () => {
      if (!confirm(`Reset all ${leadsData.length} leads back to 'To Do' and clear notes?`)) return;
      userState = {};
      saveUserState();
      renderAll();
      $("backupModal").classList.add("hidden");
      showSnackbar("All statuses reset");
    });
  }

  function enterApp({ email, data }) {
    currentEmail = email || "";
    leadsData = data.leads || [];
    metaSummary = data.metaSummary || {};
    try {
      userState = cleanState(JSON.parse(localStorage.getItem(STATE_STORAGE) || "{}"));
    } catch {
      userState = {};
    }
    if (currentEmail) {
      $("signedInUser").textContent = `Signed in as ${currentEmail}`;
      $("signedInUser").classList.remove("hidden");
    }
    $("lockScreen").classList.add("hidden");
    $("appShell").classList.remove("hidden");
    bindEvents();
    renderAll();
  }

  async function init() {
    applyTheme(localStorage.getItem(THEME_STORAGE) || "light");
    localStorage.removeItem(LEGACY_KEY_STORAGE);
    bindLogin(); // before restoring a session, so the form also works after signing out

    const savedRaw = localStorage.getItem(SESSION_STORAGE);
    if (savedRaw) {
      try {
        const session = JSON.parse(savedRaw);
        if (session?.dek) {
          const unlocked = await unlockWithSession(session);
          enterApp(unlocked);
          return;
        }
      } catch (err) {
        if (err?.offline) {
          $("loginError").textContent = err.message;
          $("loginError").classList.remove("hidden");
        } else {
          localStorage.removeItem(SESSION_STORAGE);
        }
      }
    }

    $("lockScreen").classList.remove("hidden");
  }

  function bindLogin() {
    $("togglePwdBtn").addEventListener("click", () => {
      const inp = $("passwordInput");
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      $("togglePwdBtn").textContent = show ? "🙈" : "👁️";
    });

    $("unlockForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = $("emailInput").value.trim();
      const password = $("passwordInput").value;
      const btn = $("loginSubmitBtn");
      const errEl = $("loginError");
      errEl.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "Verifying...";
      try {
        const unlocked = await unlockWithCredentials(email, password);
        enterApp(unlocked);
      } catch (err) {
        errEl.textContent = err?.offline ? err.message : "Access denied. Check your email and password.";
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });
  }

  init();
})();
