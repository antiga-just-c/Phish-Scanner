/* ==========================================================================
1. SIDEBAR & MOBILE NAVIGATION (Shared across index.html & about.html)
   ========================================================================== */
const sidebar = document.querySelector("#sidebar");
const mobileMenuButton = document.querySelector("#mobile-menu-button");

if (mobileMenuButton && sidebar) {
  mobileMenuButton.addEventListener("click", () => {
    const isOpen = sidebar.classList.toggle("is-open");
    mobileMenuButton.setAttribute("aria-expanded", String(isOpen));
    mobileMenuButton.setAttribute("aria-label", isOpen ? "Close navigation" : "Open navigation");
  });

  document.querySelectorAll(".side-nav a").forEach((link) => {
    link.addEventListener("click", () => {
      sidebar.classList.remove("is-open");
      mobileMenuButton.setAttribute("aria-expanded", "false");
      mobileMenuButton.setAttribute("aria-label", "Open navigation");
    });
  });
}

/* ==========================================================================
2. URL SCANNER, LIVE TELEMETRY & HISTORY (index.html)
   ========================================================================== */
const form = document.querySelector("#url-form");

if (form) {
  const urlInput = document.querySelector("#url-input");
  const inputWrap = document.querySelector("#input-wrap");
  const clearButton = document.querySelector("#clear-button");
  const status = document.querySelector("#form-status");
  const resultContent = document.querySelector("#result-content");
  const resultModelMeta = document.querySelector("#result-model-meta");
  const historyBody = document.querySelector("#history-body");
  const historyFilter = document.querySelector("#history-filter");
  const submitButton = form.querySelector('button[type="submit"]');

  // Feature 1, 2, 4, 5 DOM References
  const anatomySection = document.querySelector("#anatomy-section");
  const urlAnatomyBar = document.querySelector("#url-anatomy-bar");
  const threatCardControls = document.querySelector("#threat-card-controls");
  const toggleFeaturesBtn = document.querySelector("#toggle-features-btn");
  const downloadCardBtn = document.querySelector("#download-card-btn");
  const rawFeaturesDrawer = document.querySelector("#raw-features-drawer");
  const rawFeaturesGrid = document.querySelector("#raw-features-grid");

  // Feature 2 (Bulk Scan) DOM References
  const tabSingle = document.querySelector("#tab-single");
  const tabBulk = document.querySelector("#tab-bulk");
  const singleScanPane = document.querySelector("#single-scan-pane");
  const bulkScanPane = document.querySelector("#bulk-scan-pane");
  const bulkUrlInput = document.querySelector("#bulk-url-input");
  const bulkFileInput = document.querySelector("#bulk-file-input");
  const bulkCountLabel = document.querySelector("#bulk-count-label");
  const runBulkBtn = document.querySelector("#run-bulk-btn");
  const exportCsvBtn = document.querySelector("#export-csv-btn");
  const bulkStatus = document.querySelector("#bulk-status");

  let lastBatchResults = [];
  const scanResultCache = new Map();

  // --- Feature 3: Live Session Telemetry Charts (USM Light Theme) ---
  const sessionRiskBuckets = { low: 2, medium: 0, high: 1 };
  const sessionFeatureTriggers = {
    "Unencrypted (IsHTTPS=0)": 1,
    "Subdomains > 1": 1,
    "Obfuscation (@ / %xx)": 0,
    "IP-Based Host": 0,
    "Long URL (> 75 chars)": 1,
  };

  let donutChart = null;
  let barChart = null;

  function initTelemetryCharts() {
    if (typeof Chart === "undefined") return;

    const donutCanvas = document.getElementById("threatDonutChart");
    if (donutCanvas) {
      donutChart = new Chart(donutCanvas.getContext("2d"), {
        type: "doughnut",
        data: {
          labels: ["Low Risk (<35)", "Medium Risk (35–69)", "High Risk (≥70)"],
          datasets: [
            {
              data: [sessionRiskBuckets.low, sessionRiskBuckets.medium, sessionRiskBuckets.high],
              backgroundColor: ["#15803d", "#d97706", "#dc2626"],
              borderColor: "#ffffff",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "68%",
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: "#52635a", boxWidth: 12, padding: 14, font: { family: "DM Sans", size: 12 } },
            },
          },
        },
      });
    }

    const barCanvas = document.getElementById("riskFactorsBarChart");
    if (barCanvas) {
      barChart = new Chart(barCanvas.getContext("2d"), {
        type: "bar",
        data: {
          labels: Object.keys(sessionFeatureTriggers),
          datasets: [
            {
              label: "Triggered Count",
              data: Object.values(sessionFeatureTriggers),
              backgroundColor: "rgba(0, 104, 55, 0.82)",
              borderColor: "#006837",
              borderWidth: 1,
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { ticks: { color: "#52635a", font: { family: "DM Sans", size: 11 } }, grid: { display: false } },
            y: {
              beginAtZero: true,
              ticks: { color: "#52635a", stepSize: 1, font: { family: "DM Sans", size: 11 } },
              grid: { color: "#e6ece9" },
            },
          },
        },
      });
    }
  }

  function updateTelemetryCharts(data) {
    const score = Number(data.risk_score) || 0;
    if (score >= 70) sessionRiskBuckets.high++;
    else if (score >= 35) sessionRiskBuckets.medium++;
    else sessionRiskBuckets.low++;

    const f = data.features || {};
    if (f.IsHTTPS === 0) sessionFeatureTriggers["Unencrypted (IsHTTPS=0)"]++;
    if (f.NoOfSubDomain > 1) sessionFeatureTriggers["Subdomains > 1"]++;
    if (f.HasObfuscation === 1) sessionFeatureTriggers["Obfuscation (@ / %xx)"]++;
    if (f.IsDomainIP === 1) sessionFeatureTriggers["IP-Based Host"]++;
    if (f.URLLength > 75) sessionFeatureTriggers["Long URL (> 75 chars)"]++;

    if (donutChart) {
      donutChart.data.datasets[0].data = [
        sessionRiskBuckets.low,
        sessionRiskBuckets.medium,
        sessionRiskBuckets.high,
      ];
      donutChart.update();
    }

    if (barChart) {
      barChart.data.datasets[0].data = Object.values(sessionFeatureTriggers);
      barChart.update();
    }
  }

  // --- Validation & Input Helpers ---
  function clearStatus() {
    status.textContent = "";
    inputWrap.classList.remove("invalid");
    urlInput.removeAttribute("aria-invalid");
  }

  function updateClearButton() {
    clearButton.hidden = urlInput.value.length === 0;
  }

  function parseWebAddress(value) {
    try {
      const normalized = /^https?:\/\//i.test(value) ? value : `https://${value}`;
      const url = new URL(normalized);
      return ["http:", "https:"].includes(url.protocol) && url.hostname.includes(".") ? url : null;
    } catch {
      return null;
    }
  }

  function showInvalidAddress() {
    inputWrap.classList.add("invalid");
    urlInput.setAttribute("aria-invalid", "true");
    status.textContent = "Enter a valid website URL (e.g., https://example.com).";
    urlInput.focus();
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // --- KPI Cards Recalculation ---
  function updateDashboardMetrics() {
    const rows = [...document.querySelectorAll(".history-row")];
    const total = rows.length;
    if (total === 0) return;

    let safeCount = 0;
    let threatCount = 0;
    let scoreSum = 0;

    rows.forEach((row) => {
      const score = Number(row.dataset.score || 0);
      const isSafe = row.dataset.safe === "true";
      scoreSum += score;
      if (isSafe) safeCount++;
      else threatCount++;
    });

    const safePct = Math.round((safeCount / total) * 100);
    const threatPct = Math.round((threatCount / total) * 100);
    const avgRisk = Math.round(scoreSum / total);

    document.getElementById("stat-total").textContent = String(total).padStart(2, "0");
    document.getElementById("stat-safe").textContent = String(safeCount).padStart(2, "0");
    document.getElementById("stat-safe-pct").textContent = `${safePct}%`;
    document.getElementById("stat-threats").textContent = String(threatCount).padStart(2, "0");
    document.getElementById("stat-threat-pct").textContent = `${threatPct}%`;
    document.getElementById("stat-avg-risk").textContent = String(avgRisk).padStart(2, "0");
  }

  // --- Feature 1: Interactive "Explain Why" URL Anatomy Bar ---
  function renderUrlAnatomy(data) {
    if (!anatomySection || !urlAnatomyBar || !data.anatomy) return;

    const a = data.anatomy;
    const f = data.features || {};
    const segments = [];

    const isHttps = f.IsHTTPS === 1;
    segments.push({
      text: a.protocol,
      cls: isHttps ? "anat-safe" : "anat-danger",
      tip: isHttps
        ? "Encrypted HTTPS (IsHTTPS = 1)"
        : "Flagged: Unencrypted HTTP protocol (IsHTTPS = 0)",
    });

    if (a.subdomains) {
      const hasAt = a.subdomains.includes("@");
      const deepSub = (f.NoOfSubDomain || 0) > 1;
      segments.push({
        text: a.subdomains,
        cls: hasAt ? "anat-danger" : deepSub ? "anat-warn" : "anat-safe",
        tip: hasAt
          ? "Flagged: @-redirect credential masking in host prefix"
          : `Subdomain depth: ${f.NoOfSubDomain} (NoOfSubDomain > 1 triggers elevated risk)`,
      });
    }

    if (a.registered_domain) {
      const isIp = f.IsDomainIP === 1;
      segments.push({
        text: a.registered_domain,
        cls: isIp ? "anat-danger" : "anat-domain",
        tip: isIp
          ? "Flagged: Raw IPv4 host used instead of registered domain (IsDomainIP = 1)"
          : "Isolated Registered Domain — verify spelling for brand impersonation",
      });
    }

    if (a.path_query) {
      const hasObf = f.HasObfuscation === 1;
      const hasQuery = (f.NoOfQMarkInURL || 0) > 0 || (f.NoOfEqualsInURL || 0) > 0;
      segments.push({
        text: a.path_query,
        cls: hasObf ? "anat-danger" : hasQuery ? "anat-warn" : "anat-safe",
        tip: hasObf
          ? `Flagged: ${f.NoOfObfuscatedChar} obfuscated/encoded tokens (%20, @) detected`
          : hasQuery
          ? `Query parameters present (?=${f.NoOfQMarkInURL}, ==${f.NoOfEqualsInURL}, &=${f.NoOfAmpersandInURL})`
          : "Standard URL path with no obfuscation tokens",
      });
    }

    urlAnatomyBar.innerHTML = segments
      .map(
        (seg) =>
          `<span class="anat-part ${seg.cls}" tabindex="0" data-tooltip="${escapeHtml(seg.tip)}">${escapeHtml(
            seg.text
          )}</span>`
      )
      .join("");

    anatomySection.hidden = false;
  }

  // --- Feature 5: Raw 18-Feature Vector Drawer ---
  function renderRawFeatures(features) {
    if (!rawFeaturesGrid || !threatCardControls || !features) return;

    rawFeaturesGrid.innerHTML = Object.entries(features)
      .map(
        ([key, val]) => `
        <div class="raw-feat-item">
          <span class="feat-name">${escapeHtml(key)}</span>
          <strong class="feat-val">${escapeHtml(val)}</strong>
        </div>`
      )
      .join("");

    threatCardControls.hidden = false;
  }

  // --- Classification Output Renderer (Single URL) ---
  function renderPredictionResult(data) {
    const httpsOk = data.indicators.is_https;
    const obfOk = !data.indicators.has_obfuscation;
    const subCount = data.indicators.subdomains;
    const score = Number(data.risk_score) || 0;
    const formattedScore = String(score).padStart(2, "0");

    if (resultModelMeta && data.timestamp) {
      resultModelMeta.textContent = `${data.model_version || "RF-v3"} · ${data.timestamp}`;
    }

    const ringDeg = Math.round((score / 100) * 360);
    const ringColor = score >= 70 ? "var(--red)" : score >= 35 ? "var(--amber)" : "var(--green)";

    resultContent.innerHTML = `
      <div class="score-area">
        <div class="score-ring" style="background: conic-gradient(${ringColor} 0deg ${ringDeg}deg, #e5ece8 ${ringDeg}deg 360deg);" aria-label="Risk score ${score} out of 100">
          <div><strong>${formattedScore}</strong><span>/ 100</span></div>
        </div>
        <div class="score-description">
          <span class="result-state" style="color: ${ringColor};"><i style="background: ${ringColor};"></i> ${data.label}</span>
          <h3>${data.risk_level} <span class="sample-tag">${data.confidence}% CONF</span></h3>
          <p>Target: <strong>${escapeHtml(data.url)}</strong><br />Phishing: <strong>${data.phishing_prob}%</strong> · Legitimate: <strong>${data.legit_prob}%</strong></p>
        </div>
      </div>
      <div class="result-divider"></div>
      <div class="indicator-list">
        <div>
          <span class="indicator-icon ${httpsOk ? "good" : "caution"}" aria-hidden="true">${httpsOk ? "✓" : "!"}</span>
          <span>HTTPS Encryption</span>
          <strong>${httpsOk ? "Enabled" : "Missing"}</strong>
        </div>
        <div>
          <span class="indicator-icon ${obfOk ? "good" : "caution"}" aria-hidden="true">${obfOk ? "✓" : "!"}</span>
          <span>Obfuscation Check</span>
          <strong>${obfOk ? "Clean" : "Detected"}</strong>
        </div>
        <div>
          <span class="indicator-icon ${subCount <= 1 ? "good" : "caution"}" aria-hidden="true">${subCount <= 1 ? "✓" : "!"}</span>
          <span>Subdomain Depth</span>
          <strong>${subCount}</strong>
        </div>
      </div>
    `;

    renderUrlAnatomy(data);
    renderRawFeatures(data.features);
  }

  // --- Bulk Batch Summary Renderer (Prevents 100% Phishing Confusion) ---
  function renderBatchSummary(results) {
    const total = results.length;
    const phishCount = results.filter((r) => r.prediction === 0).length;
    const safeCount = total - phishCount;
    const avgScore = Math.round(results.reduce((acc, r) => acc + (Number(r.risk_score) || 0), 0) / total);
    const formattedScore = String(avgScore).padStart(2, "0");

    const phishPct = Math.round((phishCount / total) * 100);
    const ringDeg = Math.round((phishPct / 100) * 360);
    const ringColor = phishCount > 0 ? "var(--amber)" : "var(--green)";

    if (resultModelMeta) {
      resultModelMeta.textContent = `BATCH REPORT · ${total} URLS`;
    }

    resultContent.innerHTML = `
      <div class="score-area">
        <div class="score-ring" style="background: conic-gradient(var(--red) 0deg ${ringDeg}deg, var(--green) ${ringDeg}deg 360deg);" aria-label="Batch threat ratio">
          <div><strong>${phishCount}/${total}</strong><span>PHISH</span></div>
        </div>
        <div class="score-description">
          <span class="result-state" style="color: ${ringColor};"><i style="background: ${ringColor};"></i> BATCH COMPLETE</span>
          <h3>${safeCount} Legitimate · ${phishCount} Phishing <span class="sample-tag">AVG ${formattedScore}/100</span></h3>
          <p>Click any individual URL in the <strong>Scan History</strong> table below to inspect its URL anatomy and 18 features.</p>
        </div>
      </div>
      <div class="result-divider"></div>
      <div class="indicator-list">
        <div>
          <span class="indicator-icon good" aria-hidden="true">✓</span>
          <span>Verified Legitimate URLs</span>
          <strong>${safeCount} of ${total}</strong>
        </div>
        <div>
          <span class="indicator-icon ${phishCount === 0 ? "good" : "caution"}" aria-hidden="true">${phishCount === 0 ? "✓" : "!"}</span>
          <span>Flagged Phishing URLs</span>
          <strong>${phishCount} of ${total}</strong>
        </div>
        <div>
          <span class="indicator-icon good" aria-hidden="true">i</span>
          <span>Per-URL Anatomy View</span>
          <strong>Click row below ↓</strong>
        </div>
      </div>
    `;

    if (anatomySection) anatomySection.hidden = true;
    if (threatCardControls) threatCardControls.hidden = true;
    if (rawFeaturesDrawer) rawFeaturesDrawer.hidden = true;
  }

  // --- Scan History Table Management (Instant Cached Inspection) ---
  function attachRowListener(row) {
    const inspectOrReload = () => {
      const targetUrl = row.dataset.url;

      if (scanResultCache.has(targetUrl)) {
        const cachedData = scanResultCache.get(targetUrl);
        urlInput.value = targetUrl;
        updateClearButton();
        clearStatus();
        renderPredictionResult(cachedData);
        status.textContent = `Inspecting logged result for ${targetUrl} (${cachedData.label}).`;
        document.querySelector("#result-heading").scrollIntoView({ behavior: "smooth", block: "nearest" });
        return;
      }

      if (tabSingle) tabSingle.click();
      urlInput.value = targetUrl;
      updateClearButton();
      clearStatus();
      document.querySelector("#scanner").scrollIntoView({ behavior: "smooth", block: "center" });
      window.setTimeout(() => urlInput.focus({ preventScroll: true }), 350);
    };

    row.addEventListener("click", (event) => {
      if (!event.target.closest("button")) inspectOrReload();
    });

    const actionBtn = row.querySelector(".row-action");
    if (actionBtn) {
      actionBtn.addEventListener("click", inspectOrReload);
    }
  }

  function applyHistoryFilter() {
    if (!historyFilter) return;
    const showingAll = historyFilter.dataset.showAll === "true";
    const allRows = [...document.querySelectorAll(".history-row")];
    allRows.forEach((row, index) => {
      row.classList.toggle("is-hidden", !showingAll && index > 2);
    });
  }

  function addHistoryRow(parsedUrl, data, tagLabel = "LIVE") {
    if (!historyBody) return;

    const isPhishing = data.prediction === 0 || data.risk_score >= 35;
    const formattedScore = String(data.risk_score).padStart(2, "0");
    const timeLabel = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

    const row = document.createElement("tr");
    row.className = "history-row";
    row.dataset.url = data.url;
    row.dataset.score = String(data.risk_score);
    row.dataset.safe = String(!isPhishing);

    row.innerHTML = `
      <td>
        <span class="table-link-icon ${isPhishing ? "warning" : ""}" aria-hidden="true">↗</span>
        <span class="domain-cell"><strong>${escapeHtml(parsedUrl.hostname)}</strong><small>${escapeHtml(data.url)}</small></span>
      </td>
      <td>Today, ${timeLabel}</td>
      <td><span class="risk-badge ${isPhishing ? "high" : "safe"}"><i></i> ${data.label} · ${data.risk_level} <em>${tagLabel}</em></span></td>
      <td><span class="score-value">${formattedScore}</span><span class="score-outof">/100</span></td>
      <td><button class="row-action" type="button" aria-label="Inspect ${escapeHtml(parsedUrl.hostname)}">↗</button></td>
    `;

    attachRowListener(row);
    historyBody.prepend(row);
    applyHistoryFilter();
    updateDashboardMetrics();
  }

  // --- Backend API Request (/predict) ---
  async function analyzeUrl(parsedUrl) {
    status.textContent = `Analyzing ${parsedUrl.hostname}...`;
    submitButton.disabled = true;

    try {
      const response = await fetch("/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: parsedUrl.href }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Unable to analyze URL.");
      }

      scanResultCache.set(data.url, data);
      renderPredictionResult(data);
      addHistoryRow(parsedUrl, data, "LIVE");
      updateTelemetryCharts(data);
      status.textContent = `Scan complete for ${parsedUrl.hostname}: ${data.label} (${data.confidence}% confidence).`;
      document.querySelector("#result-heading").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (err) {
      inputWrap.classList.add("invalid");
      status.textContent = err.message;
    } finally {
      submitButton.disabled = false;
    }
  }

  // --- Feature 4: One-Click Sample Threat Chips ---
  document.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const sampleUrl = chip.dataset.sample;
      if (!sampleUrl) return;
      urlInput.value = sampleUrl;
      updateClearButton();
      clearStatus();
      const parsed = parseWebAddress(sampleUrl);
      if (parsed) analyzeUrl(parsed);
    });
  });

  // --- Feature 5: Toggle 18 Features & Download Threat Card PNG ---
  if (toggleFeaturesBtn && rawFeaturesDrawer) {
    toggleFeaturesBtn.addEventListener("click", () => {
      const isHidden = rawFeaturesDrawer.hidden;
      rawFeaturesDrawer.hidden = !isHidden;
      toggleFeaturesBtn.setAttribute("aria-expanded", String(isHidden));
      toggleFeaturesBtn.querySelector("span").textContent = isHidden
        ? "Hide 18 Raw Features"
        : "View 18 Raw Features";
    });
  }

  if (downloadCardBtn) {
    downloadCardBtn.addEventListener("click", async () => {
      const cardEl = document.getElementById("threat-card-export");
      if (!cardEl || typeof html2canvas === "undefined") return;

      const originalLabel = downloadCardBtn.querySelector("span").textContent;
      downloadCardBtn.querySelector("span").textContent = "Generating PNG...";
      downloadCardBtn.disabled = true;

      try {
        const canvas = await html2canvas(cardEl, {
          backgroundColor: "#ffffff",
          scale: 2,
          useCORS: true,
        });
        const link = document.createElement("a");
        link.download = `ThreatReport_RFv3_${Date.now()}.png`;
        link.href = canvas.toDataURL("image/png");
        link.click();
      } finally {
        downloadCardBtn.querySelector("span").textContent = originalLabel;
        downloadCardBtn.disabled = false;
      }
    });
  }

  // --- Feature 2: Bulk Scanner Mode, File Upload & CSV Export ---
  if (tabSingle && tabBulk && singleScanPane && bulkScanPane) {
    tabSingle.addEventListener("click", () => {
      tabSingle.classList.add("active");
      tabSingle.setAttribute("aria-selected", "true");
      tabBulk.classList.remove("active");
      tabBulk.setAttribute("aria-selected", "false");
      singleScanPane.hidden = false;
      bulkScanPane.hidden = true;
    });

    tabBulk.addEventListener("click", () => {
      tabBulk.classList.add("active");
      tabBulk.setAttribute("aria-selected", "true");
      tabSingle.classList.remove("active");
      tabSingle.setAttribute("aria-selected", "false");
      bulkScanPane.hidden = false;
      singleScanPane.hidden = true;
    });
  }

  function getQueuedBulkUrls() {
    if (!bulkUrlInput) return [];
    return bulkUrlInput.value
      .split(/\r?\n/)
      .map((line) => line.split(",")[0].trim().replace(/^["']|["']$/g, ""))
      .map((raw) => parseWebAddress(raw)?.href || "")
      .filter(Boolean)
      .slice(0, 50);
  }

  if (bulkUrlInput && bulkCountLabel) {
    bulkUrlInput.addEventListener("input", () => {
      const count = getQueuedBulkUrls().length;
      bulkCountLabel.textContent = `${count} valid URL${count === 1 ? "" : "s"} queued (max 50)`;
    });
  }

  if (bulkFileInput && bulkUrlInput) {
    bulkFileInput.addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (e) => {
        const lines = String(e.target.result || "")
          .split(/\r?\n/)
          .map((l) => l.split(",")[0].trim().replace(/^["']|["']$/g, ""))
          .filter((l) => l && l.toLowerCase() !== "url");
        bulkUrlInput.value = lines.slice(0, 50).join("\n");
        bulkUrlInput.dispatchEvent(new Event("input"));
      };
      reader.readAsText(file);
    });
  }

  if (runBulkBtn) {
    runBulkBtn.addEventListener("click", async () => {
      const urls = getQueuedBulkUrls();
      if (urls.length === 0) {
        bulkStatus.style.color = "var(--red)";
        bulkStatus.textContent = "Paste or upload at least 1 valid URL (e.g., https://example.com).";
        return;
      }

      runBulkBtn.disabled = true;
      bulkStatus.style.color = "var(--blue)";
      bulkStatus.textContent = `Running Random Forest v3 batch scan on ${urls.length} URLs...`;

      try {
        const response = await fetch("/predict-batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ urls }),
        });

        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error || "Batch scan failed.");

        lastBatchResults = payload.results || [];
        let batchSafe = 0;
        let batchPhish = 0;

        lastBatchResults.forEach((item) => {
          scanResultCache.set(item.url, item);
          if (item.prediction === 0) batchPhish++;
          else batchSafe++;

          const parsed = parseWebAddress(item.url);
          if (parsed) addHistoryRow(parsed, item, "BATCH");
          updateTelemetryCharts(item);
        });

        // Expand Scan History so every batch URL's verdict is immediately visible
        if (historyFilter) {
          historyFilter.dataset.showAll = "true";
          applyHistoryFilter();
          historyFilter.innerHTML = 'Show less <span aria-hidden="true">↗</span>';
        }

        // Render Batch Summary in the Risk Assessment panel instead of a single URL
        if (lastBatchResults.length > 0) {
          renderBatchSummary(lastBatchResults);
        }

        if (exportCsvBtn) exportCsvBtn.hidden = lastBatchResults.length === 0;
        bulkStatus.style.color = "var(--blue-strong)";
        bulkStatus.innerHTML = `Batch complete (${lastBatchResults.length} URLs): <strong>${batchSafe} Legitimate</strong> · <strong>${batchPhish} Phishing</strong>. Click any row below to inspect its anatomy.`;
        document.querySelector("#history").scrollIntoView({ behavior: "smooth", block: "nearest" });
      } catch (err) {
        bulkStatus.style.color = "var(--red)";
        bulkStatus.textContent = err.message;
      } finally {
        runBulkBtn.disabled = false;
      }
    });
  }

  if (exportCsvBtn) {
    exportCsvBtn.addEventListener("click", () => {
      if (!lastBatchResults.length) return;
      const headers = [
        "Timestamp",
        "ModelVersion",
        "URL",
        "Label",
        "RiskLevel",
        "RiskScore",
        "Confidence",
        "IsHTTPS",
        "NoOfSubDomain",
        "HasObfuscation",
        "IsDomainIP",
        "URLLength",
      ];
      const rows = lastBatchResults.map((r) => [
        `"${r.timestamp || ""}"`,
        `"${r.model_version || "RF-v3"}"`,
        `"${String(r.url).replace(/"/g, '""')}"`,
        r.label,
        `"${r.risk_level}"`,
        r.risk_score,
        r.confidence,
        r.features?.IsHTTPS ?? "",
        r.features?.NoOfSubDomain ?? "",
        r.features?.HasObfuscation ?? "",
        r.features?.IsDomainIP ?? "",
        r.features?.URLLength ?? "",
      ]);

      const csv = [headers.join(","), ...rows.map((row) => row.join(","))].join("\n");
      const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `Threat_Intel_Batch_Report_${Date.now()}.csv`;
      link.click();
      URL.revokeObjectURL(url);
    });
  }

  // --- Core Event Bindings ---
  urlInput.addEventListener("input", () => {
    updateClearButton();
    clearStatus();
  });

  clearButton.addEventListener("click", () => {
    urlInput.value = "";
    updateClearButton();
    clearStatus();
    urlInput.focus();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const url = parseWebAddress(urlInput.value.trim());

    if (!url) {
      showInvalidAddress();
      return;
    }

    clearStatus();
    analyzeUrl(url);
  });

  if (historyFilter) {
    historyFilter.addEventListener("click", () => {
      const showingAll = historyFilter.dataset.showAll === "true";
      historyFilter.dataset.showAll = String(!showingAll);
      applyHistoryFilter();
      historyFilter.innerHTML = !showingAll
        ? 'Show less <span aria-hidden="true">↗</span>'
        : 'Show all <span aria-hidden="true">↗</span>';
    });
  }

  // Initialize baseline history rows, KPIs & Charts on load
  document.querySelectorAll(".history-row").forEach(attachRowListener);
  updateDashboardMetrics();
  initTelemetryCharts();
}

/* ==========================================================================
3. DOCUMENTARY LIGHTBOX MODAL (about.html)
   ========================================================================== */
const lightbox = document.getElementById("doc-lightbox");

if (lightbox) {
  const lightboxImg = document.getElementById("lightbox-img");
  const lightboxCaption = document.getElementById("lightbox-caption");
  const lightboxClose = document.getElementById("lightbox-close");

  document.querySelectorAll(".doc-card").forEach((card) => {
    card.addEventListener("click", () => {
      const img = card.querySelector("img");
      const title = card.querySelector("figcaption strong")?.textContent || img.alt;
      lightboxImg.src = img.src;
      lightboxImg.alt = img.alt;
      lightboxCaption.textContent = title;
      lightbox.hidden = false;
    });
  });

  const closeLightbox = () => {
    lightbox.hidden = true;
    lightboxImg.src = "";
  };

  lightboxClose.addEventListener("click", closeLightbox);
  lightbox.addEventListener("click", (event) => {
    if (event.target === lightbox) closeLightbox();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !lightbox.hidden) closeLightbox();
  });
}