(() => {
  "use strict";

  const SAMPLES = {
    phishing: `From: PayPal Security Center <alerts@paypa1-verify.xyz>
Reply-To: collector@mail-drop.ru
To: user@example.com
Subject: URGENT: Unauthorized access detected - Account locked

Dear Customer,

We detected unauthorized access on your account. Your account will be permanently closed within 24 hours unless you verify your account immediately.

Sign in to confirm your identity:
http://185.220.101.44/paypal-verify

Attachment: Account_Resolution_Form.pdf.exe`,
    legit: `From: Dana Cohen <dana.cohen@upwind.io>
To: Cloud Engineering <cloud-eng@upwind.io>
Subject: Weekly Architecture Sync Notes

Hi team,

Thanks for joining today's review. The updated CloudWatch observability checklist is live at:
https://docs.upwind.io/engineering/observability

See you at tomorrow's standup!
Dana`,
  };

  // DOM References
  const tabs = document.querySelectorAll(".tab");
  const panels = document.querySelectorAll(".tab-panel");
  const uploadForm = document.getElementById("upload-form");
  const fileInput = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  const dropzoneTitle = document.getElementById("dropzone-title");
  const uploadBtn = document.getElementById("upload-btn");
  const clearFileBtn = document.getElementById("clear-file-btn");

  const pasteForm = document.getElementById("paste-form");
  const pasteFilename = document.getElementById("paste-filename");
  const pasteTextarea = document.getElementById("paste-textarea");
  const pasteBtn = document.getElementById("paste-btn");
  const clearPasteBtn = document.getElementById("clear-paste-btn");

  const errorBanner = document.getElementById("error-banner");
  const resultEmpty = document.getElementById("result-empty");
  const resultContent = document.getElementById("result-content");

  const healthPill = document.getElementById("health-pill");
  const instancePill = document.getElementById("instance-pill");
  const dbPill = document.getElementById("db-pill");

  let selectedFile = null;

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }

  function showError(message) {
    errorBanner.textContent = message;
    errorBanner.hidden = false;
  }

  function clearError() {
    errorBanner.hidden = true;
    errorBanner.textContent = "";
  }

  function formatUtc(iso) {
    if (!iso) return "—";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toISOString().replace("T", " ").slice(0, 19);
  }

  function verdictColor(verdict) {
    const v = (verdict || "").toLowerCase();
    if (v === "high") return "var(--high)";
    if (v === "medium") return "var(--medium)";
    return "var(--low)";
  }

  function verdictClass(verdict) {
    const v = (verdict || "").toLowerCase();
    if (v === "high") return "verdict-high";
    if (v === "medium") return "verdict-medium";
    return "verdict-low";
  }

  // Tab switching
  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      tabs.forEach((t) => {
        const isActive = t.dataset.tab === target;
        t.classList.toggle("active", isActive);
        t.setAttribute("aria-selected", String(isActive));
      });
      panels.forEach((p) => {
        p.classList.toggle("active", p.dataset.panel === target);
      });
      clearError();
    });
  });

  // Sample loader buttons
  document.querySelectorAll(".btn-chip[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.sample;
      pasteTextarea.value = SAMPLES[key] || "";
      pasteFilename.value =
        key === "phishing" ? "sample_paypal_phish.eml" : "sample_legit_email.txt";
      clearError();
    });
  });

  // File selection & Drag-and-Drop
  function setFile(file) {
    clearError();
    selectedFile = file || null;
    if (selectedFile) {
      dropzoneTitle.textContent = `Selected: ${selectedFile.name} (${(
        selectedFile.size / 1024
      ).toFixed(1)} KB)`;
      uploadBtn.disabled = false;
      clearFileBtn.hidden = false;
    } else {
      dropzoneTitle.innerHTML =
        "Drop a <code>.eml</code> or <code>.txt</code> email file here";
      uploadBtn.disabled = true;
      clearFileBtn.hidden = true;
      fileInput.value = "";
    }
  }

  fileInput.addEventListener("change", (e) => {
    setFile(e.target.files[0]);
  });

  clearFileBtn.addEventListener("click", () => setFile(null));

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setFile(e.dataTransfer.files[0]);
    }
  });

  clearPasteBtn.addEventListener("click", () => {
    pasteTextarea.value = "";
    pasteFilename.value = "pasted_email.txt";
    clearError();
  });

  // Render Scan Result
  function renderResult(data) {
    resultEmpty.hidden = true;
    resultContent.hidden = false;

    const color = verdictColor(data.verdict);
    document.getElementById("result-meta").textContent = `Scan #${data.id} • ${formatUtc(
      data.created_at
    )} UTC`;
    document.getElementById("score-value").textContent = data.risk_score;
    document.getElementById("score-circle").style.borderColor = color;

    const badge = document.getElementById("verdict-badge");
    badge.textContent = `${data.verdict.toUpperCase()} RISK`;
    badge.className = `verdict-badge ${verdictClass(data.verdict)}`;

    document.getElementById("result-served-by").textContent = `Served by: ${
      data.served_by || "local"
    }`;
    document.getElementById("result-summary").textContent = data.summary;

    const fill = document.getElementById("progress-fill");
    fill.style.width = `${Math.max(4, Math.min(100, data.risk_score))}%`;
    fill.style.backgroundColor = color;

    document.getElementById("meta-filename").textContent = data.filename || "—";
    document.getElementById("meta-sender").textContent = data.sender || "—";
    document.getElementById("meta-subject").textContent = data.subject || "—";

    const indicators = data.indicators || [];
    document.getElementById("indicator-count").textContent = String(indicators.length);
    const indList = document.getElementById("indicator-list");
    if (indicators.length === 0) {
      indList.innerHTML = `<li class="indicator-item sev-low"><div class="ind-header"><span>No phishing indicators detected</span><span class="ind-pts">+0 pts</span></div><p class="ind-detail">All sender, link, wording, and attachment checks passed cleanly.</p></li>`;
    } else {
      indList.innerHTML = indicators
        .map(
          (ind) => `
          <li class="indicator-item sev-${escapeHtml(ind.severity)}">
            <div class="ind-header">
              <span>[${escapeHtml(ind.category).toUpperCase()}] ${escapeHtml(ind.title)}</span>
              <span class="ind-pts">+${escapeHtml(ind.points)} pts</span>
            </div>
            <p class="ind-detail">${escapeHtml(ind.detail)}</p>
          </li>`
        )
        .join("");
    }

    const urls = data.extracted_urls || [];
    document.getElementById("url-count").textContent = String(urls.length);
    document.getElementById("url-list").innerHTML =
      urls.length > 0
        ? urls.map((u) => `<li>${escapeHtml(u)}</li>`).join("")
        : `<li>None</li>`;

    const atts = data.detected_attachments || [];
    document.getElementById("att-count").textContent = String(atts.length);
    document.getElementById("att-list").innerHTML =
      atts.length > 0
        ? atts.map((a) => `<li>${escapeHtml(a)}</li>`).join("")
        : `<li>None</li>`;
  }

  // Submit File Upload
  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!selectedFile) return;
    clearError();
    uploadBtn.disabled = true;
    uploadBtn.textContent = "Analyzing…";

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);
      const res = await fetch("/api/scan", { method: "POST", body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to analyze file.");
      renderResult(data);
      await loadHistory();
      await loadHealth();
    } catch (err) {
      showError(err.message);
    } finally {
      uploadBtn.disabled = !selectedFile;
      uploadBtn.textContent = "Analyze Email File";
    }
  });

  // Submit Pasted Email
  pasteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const rawText = pasteTextarea.value.trim();
    if (!rawText) {
      showError("Please paste email content before scanning.");
      return;
    }
    clearError();
    pasteBtn.disabled = true;
    pasteBtn.textContent = "Analyzing…";

    try {
      const res = await fetch("/api/scan/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          raw_text: rawText,
          filename: pasteFilename.value.trim() || "pasted_email.txt",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Failed to analyze email.");
      renderResult(data);
      await loadHistory();
      await loadHealth();
    } catch (err) {
      showError(err.message);
    } finally {
      pasteBtn.disabled = false;
      pasteBtn.textContent = "Analyze Pasted Email";
    }
  });

  // History Table
  async function loadHistory() {
    const tbody = document.getElementById("history-tbody");
    try {
      const res = await fetch("/api/history?limit=50");
      if (!res.ok) throw new Error("Could not load history.");
      const data = await res.json();

      document.getElementById("stat-total").textContent = data.stats.total;
      document.getElementById("stat-high").textContent = data.stats.high;
      document.getElementById("stat-med").textContent = data.stats.medium;
      document.getElementById("stat-low").textContent = data.stats.low;

      if (!data.items || data.items.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" class="table-empty">No scans recorded yet.</td></tr>`;
        return;
      }

      tbody.innerHTML = data.items
        .map(
          (item) => `
          <tr>
            <td>${escapeHtml(formatUtc(item.created_at))}</td>
            <td>${escapeHtml(item.filename)}</td>
            <td>${escapeHtml(item.sender)}</td>
            <td><strong>${escapeHtml(item.risk_score)}</strong>/100</td>
            <td><span class="verdict-badge ${verdictClass(item.verdict)}">${escapeHtml(
            item.verdict
          )}</span></td>
            <td>${escapeHtml(item.indicator_count)}</td>
            <td><code>${escapeHtml(item.served_by)}</code></td>
            <td>
              <div class="row-actions">
                <button class="btn btn-ghost btn-sm" data-inspect="${item.id}">Inspect</button>
                <button class="btn btn-danger-ghost btn-sm" data-delete="${item.id}">Delete</button>
              </div>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-inspect]").forEach((btn) => {
        btn.addEventListener("click", () => inspectScan(btn.dataset.inspect));
      });
      tbody.querySelectorAll("[data-delete]").forEach((btn) => {
        btn.addEventListener("click", () => deleteScan(btn.dataset.delete));
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="table-empty">${escapeHtml(
        err.message
      )}</td></tr>`;
    }
  }

  async function inspectScan(id) {
    clearError();
    try {
      const res = await fetch(`/api/history/${id}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Could not load scan.");
      renderResult(data);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      showError(err.message);
    }
  }

  async function deleteScan(id) {
    clearError();
    try {
      const res = await fetch(`/api/history/${id}`, { method: "DELETE" });
      if (!res.ok) throw new Error("Failed to delete scan.");
      await loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }

  async function loadHealth() {
    try {
      const res = await fetch("/health");
      const data = await res.json();
      if (res.ok && data.status === "ok") {
        healthPill.textContent = "Status: Healthy";
        healthPill.className = "pill pill-healthy";
      } else {
        healthPill.textContent = "Status: Unhealthy";
        healthPill.className = "pill pill-unhealthy";
      }
      instancePill.textContent = `Instance: ${data.instance || "local"}`;
      dbPill.textContent = `DB: ${data.db_dialect || "unknown"}`;
    } catch {
      healthPill.textContent = "Status: Offline";
      healthPill.className = "pill pill-unhealthy";
    }
  }

  document.getElementById("refresh-history-btn").addEventListener("click", () => {
    loadHistory();
    loadHealth();
  });

  // Initial load
  loadHealth();
  loadHistory();
})();
