// Interactive AnchorGuard Security Workbench controller.
// Shared singleton imported by both index.html and site-actions.js so manual UI and
// Open Agentic Web site actions stay in exact sync.

export class Workbench {
  static instance = null;

  constructor() {
    this.rules = [];
    this.samples = [];
    this.activeSampleId = "vault-cpi";
    this.activeFile = "programs/vault/src/lib.rs";
    this.lastReport = null;
    this.lastSarif = null;
    this.activeView = "findings";
    this.highlightedLine = null;
    this.readyPromise = null;
  }

  async init() {
    this.bindElements();
    this.bindEvents();
    await this.loadCatalogs();
    if (this.samples.length > 0) {
      await this.loadSample(this.samples[0].id, true);
    }
  }

  bindElements() {
    this.sampleTabsEl = document.querySelector("#sample-tabs");
    this.activeFileEl = document.querySelector("#active-file");
    this.editorEl = document.querySelector("#source-editor");
    this.gutterEl = document.querySelector("#line-gutter");
    this.scanLatencyEl = document.querySelector("#scan-latency");
    this.findingBadgeEl = document.querySelector("#finding-badge");
    this.summaryStripEl = document.querySelector("#summary-strip");
    this.viewFindingsEl = document.querySelector("#view-findings");
    this.viewDiffEl = document.querySelector("#view-diff");
    this.viewSarifEl = document.querySelector("#view-sarif");
    this.sarifOutputEl = document.querySelector("#sarif-output");
    this.rulesGridEl = document.querySelector("#rules-grid");
    this.tabFindingsEl = document.querySelector("#tab-findings");
    this.tabDiffEl = document.querySelector("#tab-diff");
    this.tabSarifEl = document.querySelector("#tab-sarif");
  }

  bindEvents() {
    document.querySelector("#btn-scan")?.addEventListener("click", () => {
      this.scanCurrent();
    });
    document.querySelector("#btn-diff")?.addEventListener("click", () => {
      this.setView("diff");
    });
    document.querySelector("#btn-sarif")?.addEventListener("click", () => {
      this.exportSarif();
    });
    document.querySelector("#btn-apply-patch")?.addEventListener("click", () => {
      this.promptApplyBuiltInPatch();
    });

    this.tabFindingsEl?.addEventListener("click", () => this.setView("findings"));
    this.tabDiffEl?.addEventListener("click", () => this.setView("diff"));
    this.tabSarifEl?.addEventListener("click", () => this.setView("sarif"));

    this.editorEl?.addEventListener("input", () => {
      this.activeFile = this.editorSample()?.file_name ?? "pasted.rs";
      if (this.activeFileEl) this.activeFileEl.textContent = this.activeFile;
      if (this.scanLatencyEl) this.scanLatencyEl.textContent = "Edited since the last scan";
      this.renderGutter();
      this.updatePatchButton();
    });
    this.editorEl?.addEventListener("scroll", () => {
      if (this.gutterEl && this.editorEl) {
        this.gutterEl.scrollTop = this.editorEl.scrollTop;
      }
    });
  }

  async loadCatalogs() {
    const [rulesRes, samplesRes] = await Promise.all([
      fetch("./api/rules"),
      fetch("./api/samples"),
    ]);
    if (rulesRes.ok) {
      const data = await rulesRes.json();
      this.rules = data.rules || [];
      this.renderRules();
    }
    if (samplesRes.ok) {
      const data = await samplesRes.json();
      this.samples = data.samples || [];
      this.renderSampleTabs();
    }
  }

  renderSampleTabs() {
    if (!this.sampleTabsEl) return;
    this.sampleTabsEl.textContent = "";
    for (const sample of this.samples) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tab-btn";
      btn.setAttribute("role", "tab");
      btn.dataset.sampleId = sample.id;
      btn.setAttribute("aria-selected", String(sample.id === this.activeSampleId));
      btn.textContent = sample.name;
      btn.title = sample.subtitle;
      btn.addEventListener("click", () => {
        this.loadSample(sample.id, true);
      });
      this.sampleTabsEl.append(btn);
    }
  }

  async loadSample(sampleId, autoScan = true) {
    const sample = this.samples.find((s) => s.id === sampleId);
    if (!sample) {
      return { ok: false, reason: `Unknown sample '${sampleId}'.` };
    }
    this.activeSampleId = sample.id;
    this.activeFile = sample.file_name;
    this.highlightedLine = null;
    if (this.editorEl) this.editorEl.value = sample.source;
    if (this.activeFileEl) this.activeFileEl.textContent = sample.file_name;
    this.renderSampleTabs();
    this.renderGutter();
    this.renderDiff();
    let report = null;
    if (autoScan) {
      report = await this.scanSampleGet(sample.id);
    }
    return {
      ok: true,
      sampleId: sample.id,
      name: sample.name,
      fileName: sample.file_name,
      summary: report ? report.summary : null,
      findingsCount: report ? report.findings.length : 0,
    };
  }

  async scanSampleGet(sampleId) {
    const t0 = performance.now();
    const res = await fetch(`./api/scan?sample=${encodeURIComponent(sampleId)}`);
    if (!res.ok) return null;
    const report = await res.json();
    const elapsed = (performance.now() - t0).toFixed(1);
    this.applyReport(report, elapsed);
    return report;
  }

  // Source goes in a POST body: a query string ends up in proxy and access logs.
  postScan(source, fileName, format = "json") {
    return fetch("./api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source, file_name: fileName, format }),
    });
  }

  async scanCustom(source, fileName) {
    const t0 = performance.now();
    const res = await this.postScan(source, fileName);
    if (!res.ok) return null;
    const report = await res.json();
    this.applyReport(report, (performance.now() - t0).toFixed(1));
    return report;
  }

  // The built-in patch only makes sense while the editor holds that sample.
  editorSample() {
    const sample = this.samples.find((s) => s.id === this.activeSampleId);
    const code = this.editorEl ? this.editorEl.value : "";
    return sample && (code === sample.source || code === sample.patched_source) ? sample : null;
  }

  updatePatchButton() {
    const btn = document.querySelector("#btn-apply-patch");
    if (btn) btn.disabled = !this.editorSample();
  }

  async scanCurrent() {
    const source = this.editorEl ? this.editorEl.value : "";
    if (!source.trim()) {
      return this.scanFailed("Editor is empty. Paste Rust source or pick a sample.");
    }
    if (this.scanLatencyEl) this.scanLatencyEl.classList.remove("scan-error");
    const t0 = performance.now();
    const res = await this.postScan(source, this.activeFile).catch(() => null);
    if (!res) return this.scanFailed("Could not reach the scan server. Check your connection and scan again.");
    if (!res.ok) {
      return this.scanFailed(`Scan failed (HTTP ${res.status}). Check the source size and scan again.`);
    }
    const report = await res.json();
    const elapsed = (performance.now() - t0).toFixed(1);
    this.applyReport(report, elapsed);
    return { ok: true, report };
  }

  scanFailed(reason) {
    if (this.scanLatencyEl) {
      this.scanLatencyEl.textContent = reason;
      this.scanLatencyEl.classList.add("scan-error");
    }
    return { ok: false, reason };
  }

  applyReport(report, elapsedMs) {
    this.lastReport = report;
    this.lastSarif = null;
    if (this.scanLatencyEl) {
      this.scanLatencyEl.classList.remove("scan-error");
      this.scanLatencyEl.textContent = `${report.rules_evaluated} rules, ${elapsedMs} ms round trip`;
    }
    this.renderSummary(report);
    this.renderFindings(report);
    this.renderGutter();
    this.renderDiff();
    if (this.activeView === "sarif") {
      this.refreshSarifPreview();
    }
  }

  renderGutter() {
    if (!this.gutterEl || !this.editorEl) return;
    const lines = this.editorEl.value.split("\n").length;
    const findingLines = new Set(
      (this.lastReport?.findings || []).map((f) => f.line)
    );
    const frag = document.createDocumentFragment();
    for (let i = 1; i <= lines; i += 1) {
      const span = document.createElement("span");
      span.className = "gutter-line";
      if (findingLines.has(i)) span.classList.add("has-finding");
      if (this.highlightedLine === i) span.classList.add("active-line");
      span.textContent = String(i);
      frag.append(span);
    }
    this.gutterEl.textContent = "";
    this.gutterEl.append(frag);
  }

  renderSummary(report) {
    const s = report.summary;
    if (report.parse_errors?.length) {
      if (this.findingBadgeEl) {
        this.findingBadgeEl.textContent = "Not scanned: parse error";
        this.findingBadgeEl.className = "sev-pill sev-critical";
      }
      if (this.summaryStripEl) this.summaryStripEl.textContent = "";
      return;
    }
    if (this.findingBadgeEl) {
      this.findingBadgeEl.textContent = `${s.total} finding${s.total === 1 ? "" : "s"}`;
      this.findingBadgeEl.className = "sev-pill " + (
        s.critical > 0 ? "sev-critical"
          : s.high > 0 ? "sev-high"
          : s.medium > 0 ? "sev-medium"
          : s.low > 0 ? "sev-low"
          : "sev-clean"
      );
    }
    if (!this.summaryStripEl) return;
    this.summaryStripEl.textContent = "";
    const pills = [
      ["Critical", s.critical, "sev-critical"],
      ["High", s.high, "sev-high"],
      ...(s.medium > 0 ? [["Medium", s.medium, "sev-medium"]] : []),
      ...(s.low > 0 ? [["Low", s.low, "sev-low"]] : []),
    ];
    for (const [label, count, cls] of pills) {
      const el = document.createElement("span");
      el.className = `sev-pill ${cls}`;
      el.textContent = `${label}: ${count}`;
      this.summaryStripEl.append(el);
    }
  }

  renderFindings(report) {
    if (!this.viewFindingsEl) return;
    this.viewFindingsEl.textContent = "";

    if (report.parse_errors?.length) {
      for (const err of report.parse_errors) {
        const card = document.createElement("div");
        card.className = "finding-item";
        const title = document.createElement("p");
        title.className = "finding-title";
        title.textContent = `Could not parse ${err.file}`;
        const msg = document.createElement("p");
        msg.className = "finding-msg";
        msg.textContent = err.message;
        card.append(title, msg);
        this.viewFindingsEl.append(card);
      }
      return;
    }

    if (!report.findings.length) {
      const clean = document.createElement("div");
      clean.className = "clean-state";
      const h = document.createElement("h3");
      h.textContent = "No findings";
      const p = document.createElement("p");
      p.textContent = "None of the 12 patterns matched this file. That is not proof the program is safe: see the limits below the corpus table.";
      clean.append(h, p);
      this.viewFindingsEl.append(clean);
      return;
    }

    for (const f of report.findings) {
      const item = document.createElement("article");
      item.className = "finding-item";
      item.tabIndex = 0;

      const top = document.createElement("div");
      top.className = "finding-top";

      const sev = document.createElement("span");
      sev.className = `sev-pill sev-${f.severity}`;
      sev.textContent = `${f.rule_id} ${f.severity}`;

      const cwe = document.createElement("span");
      cwe.className = "meta-pill";
      cwe.textContent = `${f.cwe} · ${f.anchor_class}`;

      const loc = document.createElement("span");
      loc.className = "finding-loc";
      loc.textContent = `${f.file.split("/").pop()}:${f.line}:${f.column}`;
      loc.title = f.file;

      top.append(sev, cwe, loc);

      const title = document.createElement("h3");
      title.className = "finding-title";
      title.textContent = f.title;

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      appendInlineCode(msg, f.message);

      item.append(top, title, msg);

      if (f.snippet) {
        const pre = document.createElement("pre");
        pre.className = "code-block";
        pre.textContent = f.snippet.trim();
        item.append(pre);
      }

      const fix = document.createElement("div");
      fix.className = "finding-fix";
      appendInlineCode(fix, f.remediation);
      if (f.patch_hint) {
        const hintPre = document.createElement("pre");
        hintPre.className = "code-block";
        hintPre.textContent = f.patch_hint;
        fix.append(hintPre);
      }
      item.append(fix);

      item.addEventListener("click", () => this.focusLine(f.line, item));
      item.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          this.focusLine(f.line, item);
        }
      });

      this.viewFindingsEl.append(item);
    }
  }

  focusLine(lineNumber, cardEl) {
    this.highlightedLine = lineNumber;
    this.renderGutter();
    document.querySelectorAll(".finding-item.selected").forEach((el) => el.classList.remove("selected"));
    cardEl?.classList.add("selected");
    if (this.editorEl) {
      const lineHeight = parseFloat(getComputedStyle(this.editorEl).lineHeight) || 20;
      this.editorEl.scrollTop = Math.max(0, (lineNumber - 4) * lineHeight);
      if (this.gutterEl) this.gutterEl.scrollTop = this.editorEl.scrollTop;
    }
  }

  renderDiff() {
    if (!this.viewDiffEl) return;
    this.viewDiffEl.textContent = "";
    this.updatePatchButton();
    const sample = this.editorSample();
    if (!sample) {
      const none = document.createElement("div");
      none.className = "clean-state";
      const h = document.createElement("h3");
      h.textContent = "No ready-made patch for this code";
      const p = document.createElement("p");
      p.textContent = "Full patches exist for the four samples. For your own code, use the fix shown under each finding.";
      none.append(h, p);
      this.viewDiffEl.append(none);
      return;
    }

    const diffLines = computeLineDiff(this.editorEl.value, sample.patched_source);
    const pre = document.createElement("div");
    pre.className = "diff-view";
    if (!diffLines.some((d) => d.kind !== "ctx")) {
      const done = document.createElement("div");
      done.className = "clean-state";
      const h = document.createElement("h3");
      h.textContent = "Editor matches the patched sample";
      const p = document.createElement("p");
      p.textContent = "Nothing left to change against the built-in patched version.";
      done.append(h, p);
      this.viewDiffEl.append(done);
      return;
    }
    for (const d of diffLines) {
      const span = document.createElement("span");
      span.className = `diff-line diff-${d.kind}`;
      const prefix = d.kind === "add" ? "+ " : d.kind === "del" ? "- " : "  ";
      span.textContent = prefix + d.text;
      pre.append(span);
    }
    this.viewDiffEl.append(pre);
  }

  async refreshSarifPreview() {
    this.lastSarif = null;
    const source = this.editorEl ? this.editorEl.value : "";
    const res = await this.postScan(source, this.activeFile, "sarif").catch(() => null);
    if (!res?.ok) {
      if (this.sarifOutputEl) this.sarifOutputEl.textContent = "";
      this.scanFailed("SARIF export failed. Scan again.");
      return;
    }
    this.lastSarif = await res.json();
    if (this.sarifOutputEl) {
      this.sarifOutputEl.textContent = JSON.stringify(this.lastSarif, null, 2);
    }
  }

  async exportSarif() {
    this.setView("sarif");
    await this.refreshSarifPreview();
    if (!this.lastSarif) return;
    const blob = new Blob([JSON.stringify(this.lastSarif, null, 2)], {
      type: "application/sarif+json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `anchorguard-${this.editorSample()?.id ?? "scan"}.sarif.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  setView(view) {
    this.activeView = view;
    this.tabFindingsEl?.setAttribute("aria-selected", String(view === "findings"));
    this.tabDiffEl?.setAttribute("aria-selected", String(view === "diff"));
    this.tabSarifEl?.setAttribute("aria-selected", String(view === "sarif"));
    this.viewFindingsEl?.classList.toggle("hidden", view !== "findings");
    this.viewDiffEl?.classList.toggle("hidden", view !== "diff");
    this.viewSarifEl?.classList.toggle("hidden", view !== "sarif");
    if (view === "diff") this.renderDiff();
    if (view === "sarif") this.refreshSarifPreview();
  }

  renderRules() {
    if (!this.rulesGridEl) return;
    this.rulesGridEl.textContent = "";
    for (const r of this.rules) {
      const card = document.createElement("article");
      card.className = "rule-card";

      const head = document.createElement("div");
      head.className = "rule-card-head";
      const id = document.createElement("span");
      id.className = "rule-id";
      id.textContent = `${r.id} · ${r.cwe}`;
      const sev = document.createElement("span");
      sev.className = `sev-pill sev-${r.severity}`;
      sev.textContent = r.severity;
      head.append(id, sev);

      const h3 = document.createElement("h3");
      h3.textContent = r.title;

      const p = document.createElement("p");
      appendInlineCode(p, r.summary);

      const details = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Show vulnerable and safe code";
      const vulnPre = document.createElement("pre");
      vulnPre.className = "code-block";
      vulnPre.textContent = `// Vulnerable\n${r.vulnerable_example}`;
      const safePre = document.createElement("pre");
      safePre.className = "code-block";
      safePre.textContent = `// Safe\n${r.safe_example}`;
      details.append(summary, vulnPre, safePre);

      card.append(head, h3, p, details);
      this.rulesGridEl.append(card);
    }
  }

  promptApplyBuiltInPatch() {
    const sample = this.editorSample();
    if (!sample) return;
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    const h = document.createElement("h2");
    h.textContent = `Replace the editor with the patched ${sample.name} sample?`;
    h.tabIndex = -1;
    const p = document.createElement("p");
    p.textContent = "Your current editor contents are overwritten and the patched sample is scanned.";
    const actions = document.createElement("div");
    actions.className = "dialog-actions";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "assistant-decline";
    cancel.textContent = "Keep current code";
    cancel.addEventListener("click", () => dialog.close("cancel"));
    const ok = document.createElement("button");
    ok.type = "button";
    ok.textContent = "Replace code";
    ok.addEventListener("click", () => dialog.close("confirm"));
    dialog.addEventListener("close", async () => {
      const confirmed = dialog.returnValue === "confirm";
      dialog.remove();
      if (confirmed) {
        await this.applyPatch({
          sampleId: sample.id,
          ruleId: sample.rules_targeted[0] || "AG001",
          summary: `Applied built-in safe patch for ${sample.name}`,
          patchedSource: sample.patched_source,
        });
      }
    });
    actions.append(cancel, ok);
    dialog.append(h, p, actions);
    document.body.append(dialog);
    dialog.showModal();
  }

  async applyPatch({ sampleId, ruleId, summary, patchedSource }) {
    let nextCode = typeof patchedSource === "string" && patchedSource.trim().length > 0
      ? patchedSource
      : null;
    if (!nextCode && sampleId) {
      const sample = this.samples.find((s) => s.id === sampleId);
      if (sample) nextCode = sample.patched_source;
    }
    if (!nextCode) {
      return { ok: false, reason: "No patchedSource or valid sampleId provided." };
    }
    if (this.editorEl) {
      this.editorEl.value = nextCode;
    }
    this.highlightedLine = null;
    this.renderGutter();
    this.renderDiff();
    const res = await this.scanCurrent();
    const scanned = res.ok && !res.report.parse_errors?.length;
    return {
      ok: true,
      applied: true,
      rescanned: scanned,
      ...(scanned ? {} : { rescanError: res.reason ?? "The patched source does not parse." }),
      ruleId: ruleId || "AG001",
      summary: summary || "Patch applied to editor buffer.",
      fileName: this.activeFile,
      remainingFindings: scanned ? res.report.summary.total : null,
    };
  }

  readState() {
    const source = this.editorEl ? this.editorEl.value : "";
    return {
      ok: true,
      tool: "AnchorGuard",
      version: "0.3.0",
      activeSampleId: this.activeSampleId,
      activeFile: this.activeFile,
      sourceLineCount: source ? source.split("\n").length : 0,
      availableSamples: this.samples.map((s) => ({
        id: s.id,
        name: s.name,
        fileName: s.file_name,
        rulesTargeted: s.rules_targeted,
      })),
      ruleCount: this.rules.length,
      latestSummary: this.lastReport ? this.lastReport.summary : null,
      latestFindings: (this.lastReport?.findings || []).map((f) => ({
        ruleId: f.rule_id,
        severity: f.severity,
        line: f.line,
        column: f.column,
        title: f.title,
      })),
    };
  }
}

// Rule text uses backticks for code.
function appendInlineCode(el, text) {
  text.split("`").forEach((part, i) => {
    if (i % 2 === 0) {
      el.append(part);
      return;
    }
    const code = document.createElement("code");
    code.textContent = part;
    el.append(code);
  });
}

function computeLineDiff(oldText, newText) {
  const a = oldText.split("\n");
  const b = newText.split("\n");
  const n = a.length;
  const m = b.length;
  // LCS dynamic programming for clean line-by-line diff
  const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j]
        ? dp[i + 1][j + 1] + 1
        : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const out = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ kind: "ctx", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: "del", text: a[i] });
      i += 1;
    } else {
      out.push({ kind: "add", text: b[j] });
      j += 1;
    }
  }
  while (i < n) {
    out.push({ kind: "del", text: a[i] });
    i += 1;
  }
  while (j < m) {
    out.push({ kind: "add", text: b[j] });
    j += 1;
  }
  return out;
}

if (typeof window !== "undefined") {
  Workbench.instance = new Workbench();
  Workbench.instance.readyPromise = Workbench.instance.init();
}
