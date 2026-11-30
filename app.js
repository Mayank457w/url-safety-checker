(function () {
  "use strict";

  const HISTORY_KEY = "shieldcheck_scan_history_v1";
  const MAX_HISTORY = 12;
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 66; // r = 66 -> ~414.69

  const scanForm = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const clearBtn = document.getElementById("clearBtn");
  const resultsSection = document.getElementById("resultsSection");
  const gaugeProgress = document.getElementById("gaugeProgress");
  const scoreNumber = document.getElementById("scoreNumber");
  const verdictBadge = document.getElementById("verdictBadge");
  const threatCategory = document.getElementById("threatCategory");
  const threatSummary = document.getElementById("threatSummary");
  const riskCount = document.getElementById("riskCount");
  const warnCount = document.getElementById("warnCount");
  const passCount = document.getElementById("passCount");
  const dnsResult = document.getElementById("dnsResult");
  const dohStatusBadge = document.getElementById("dohStatusBadge");
  const analyzedUrlDisplay = document.getElementById("analyzedUrlDisplay");
  const anatomyGrid = document.getElementById("anatomyGrid");
  const signalsList = document.getElementById("signalsList");
  const historyList = document.getElementById("historyList");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const copyReportBtn = document.getElementById("copyReportBtn");

  let lastReport = null;

  function scoreColor(score) {
    if (score >= 8) return "var(--safe)";
    if (score >= 5) return "var(--warn)";
    if (score >= 3) return "var(--high)";
    return "var(--critical)";
  }

  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  }

  function saveHistory(items) {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)));
    } catch {
      // Ignore storage quota errors
    }
  }

  function addToHistory(result) {
    const items = loadHistory().filter((item) => item.url !== result.rawUrl);
    items.unshift({
      url: result.rawUrl,
      score: result.score,
      verdict: result.verdict,
      verdictClass: result.verdictClass,
      category: result.threatCategory,
      timestamp: Date.now()
    });
    saveHistory(items);
    renderHistory();
  }

  function renderHistory() {
    const items = loadHistory();
    historyList.textContent = "";

    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No URLs scanned yet. Enter a URL above to begin.";
      historyList.appendChild(empty);
      return;
    }

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "history-item";
      row.title = "Click to re-scan this URL";

      const urlSpan = document.createElement("span");
      urlSpan.className = "history-url";
      urlSpan.textContent = item.url;

      const meta = document.createElement("div");
      meta.className = "history-meta";

      const scoreSpan = document.createElement("span");
      scoreSpan.className = "history-score";
      scoreSpan.style.color = scoreColor(item.score);
      scoreSpan.textContent = `${item.score}/10`;

      const badge = document.createElement("span");
      badge.className = `verdict-badge ${item.verdictClass}`;
      badge.textContent = item.verdict;

      meta.appendChild(scoreSpan);
      meta.appendChild(badge);
      row.appendChild(urlSpan);
      row.appendChild(meta);

      row.addEventListener("click", () => {
        urlInput.value = item.url;
        clearBtn.hidden = false;
        runScan(item.url);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });

      historyList.appendChild(row);
    }
  }

  function renderAnatomy(anatomy) {
    anatomyGrid.textContent = "";
    const fields = [
      ["Protocol", anatomy.protocol],
      ["Hostname", anatomy.hostname],
      ["Subdomain", anatomy.subdomain],
      ["Registered Domain", anatomy.registeredDomain],
      ["TLD", anatomy.tld],
      ["Port", anatomy.port],
      ["Path", anatomy.path],
      ["Query Params", String(anatomy.queryCount)]
    ];

    for (const [label, value] of fields) {
      const box = document.createElement("div");
      box.className = "anatomy-item";

      const k = document.createElement("div");
      k.className = "anatomy-key";
      k.textContent = label;

      const v = document.createElement("div");
      v.className = "anatomy-val";
      v.textContent = value;

      box.appendChild(k);
      box.appendChild(v);
      anatomyGrid.appendChild(box);
    }
  }

  function renderSignals(signals) {
    signalsList.textContent = "";
    // Show risks first, then warnings, then passed checks
    const order = { risk: 0, warn: 1, pass: 2 };
    const sorted = [...signals].sort((a, b) => order[a.level] - order[b.level]);

    for (const sig of sorted) {
      const li = document.createElement("li");
      li.className = `signal-item signal-${sig.level}`;

      const dot = document.createElement("span");
      dot.className = "signal-dot";

      const body = document.createElement("div");
      const title = document.createElement("div");
      title.className = "signal-title";
      title.textContent = sig.title;

      if (sig.points > 0) {
        const impact = document.createElement("span");
        impact.className = "signal-impact";
        impact.textContent = `-${sig.points.toFixed(1)} pts`;
        title.appendChild(impact);
      }

      const desc = document.createElement("p");
      desc.className = "signal-desc";
      desc.textContent = sig.desc;

      body.appendChild(title);
      body.appendChild(desc);
      li.appendChild(dot);
      li.appendChild(body);
      signalsList.appendChild(li);
    }
  }

  async function lookupDns(hostname) {
    if (!hostname) {
      dnsResult.textContent = "Skipped (URL uses an IP literal or inline scheme).";
      return;
    }

    dnsResult.textContent = `Querying DNS for ${hostname}...`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);

    try {
      const resp = await fetch(
        `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
        { signal: controller.signal }
      );
      clearTimeout(timer);

      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      dohStatusBadge.textContent = "DNS Check: Online";

      if (data.Status === 3) {
        dnsResult.textContent = `NXDOMAIN — Domain '${hostname}' does not exist in public DNS (common for expired or fake phishing links).`;
      } else if (Array.isArray(data.Answer) && data.Answer.length > 0) {
        const ips = data.Answer.filter((a) => a.type === 1).map((a) => a.data);
        dnsResult.textContent = ips.length
          ? `Resolved A records: ${ips.join(", ")}`
          : `DNS Status ${data.Status} (no A records returned).`;
      } else {
        dnsResult.textContent = `No A records returned (DNS Status ${data.Status}).`;
      }
    } catch {
      clearTimeout(timer);
      dohStatusBadge.textContent = "DNS Check: Offline";
      dnsResult.textContent = "Live DNS lookup unavailable (offline or blocked). Local heuristic score shown above.";
    }
  }

  function renderResults(result) {
    lastReport = result;
    resultsSection.hidden = false;

    const color = scoreColor(result.score);
    scoreNumber.textContent = String(result.score);
    scoreNumber.style.color = color;

    const offset = GAUGE_CIRCUMFERENCE * (1 - result.score / 10);
    gaugeProgress.style.stroke = color;
    gaugeProgress.style.strokeDashoffset = String(offset);

    verdictBadge.className = `verdict-badge ${result.verdictClass}`;
    verdictBadge.textContent = result.verdict;

    threatCategory.textContent = result.threatCategory;
    threatCategory.style.color = color;
    threatSummary.textContent = result.threatSummary;

    riskCount.textContent = String(result.counts.risk);
    warnCount.textContent = String(result.counts.warn);
    passCount.textContent = String(result.counts.pass);

    analyzedUrlDisplay.textContent = result.normalizedUrl;
    renderAnatomy(result.anatomy);
    renderSignals(result.signals);
    lookupDns(result.dnsHost);
  }

  function runScan(rawUrl) {
    const result = window.ShieldAnalyzer.analyzeUrl(rawUrl);
    if (!result.valid) {
      alert(result.error);
      return;
    }
    renderResults(result);
    addToHistory(result);
  }

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(urlInput.value);
  });

  urlInput.addEventListener("input", () => {
    clearBtn.hidden = urlInput.value.length === 0;
  });

  clearBtn.addEventListener("click", () => {
    urlInput.value = "";
    clearBtn.hidden = true;
    urlInput.focus();
  });

  document.querySelectorAll(".preset-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-url") || "";
      urlInput.value = target;
      clearBtn.hidden = false;
      runScan(target);
    });
  });

  clearHistoryBtn.addEventListener("click", () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  copyReportBtn.addEventListener("click", async () => {
    if (!lastReport) return;
    const lines = [
      `ShieldCheck URL Safety Report`,
      `URL: ${lastReport.normalizedUrl}`,
      `Safety Score: ${lastReport.score}/10 (${lastReport.verdict})`,
      `Classification: ${lastReport.threatCategory}`,
      `Summary: ${lastReport.threatSummary}`,
      ``,
      `Signals:`,
      ...lastReport.signals.map(
        (s) => `- [${s.level.toUpperCase()}] ${s.title}${s.points ? ` (-${s.points} pts)` : ""}: ${s.desc}`
      )
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      const orig = copyReportBtn.textContent;
      copyReportBtn.textContent = "Copied!";
      setTimeout(() => {
        copyReportBtn.textContent = orig;
      }, 1500);
    } catch {
      alert("Could not copy to clipboard.");
    }
  });

  renderHistory();
})();
