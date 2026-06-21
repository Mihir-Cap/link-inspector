const form = document.getElementById("inspect-form");
const urlInput = document.getElementById("url-input");
const inspectBtn = document.getElementById("inspect-btn");
const statusBox = document.getElementById("status");
const resultArea = document.getElementById("result-area");

const verdictBadge = document.getElementById("verdict-badge");
const verdictTitle = document.getElementById("verdict-title");
const verdictNote = document.getElementById("verdict-note");
const riskScore = document.getElementById("risk-score");

const inputUrl = document.getElementById("input-url");
const finalUrl = document.getElementById("final-url");
const initialDomain = document.getElementById("initial-domain");
const finalDomain = document.getElementById("final-domain");
const redirectCount = document.getElementById("redirect-count");

const metaTitle = document.getElementById("meta-title");
const metaDescription = document.getElementById("meta-description");
const ogTitle = document.getElementById("og-title");
const ogDescription = document.getElementById("og-description");
const canonicalUrl = document.getElementById("canonical-url");

const checksList = document.getElementById("checks-list");
const contentPreview = document.getElementById("content-preview");
const redirectChain = document.getElementById("redirect-chain");
const securityHeaders = document.getElementById("security-headers");

const previewImageWrap = document.getElementById("preview-image-wrap");
const previewImage = document.getElementById("preview-image");

function setStatus(message, kind = "info") {
  statusBox.textContent = message;
  statusBox.classList.remove("hidden");
  statusBox.style.borderColor =
    kind === "error" ? "#fca5a5" : kind === "success" ? "#86efac" : "#e5e7eb";
  statusBox.style.background =
    kind === "error" ? "#fef2f2" : kind === "success" ? "#f0fdf4" : "#f9fafb";
}

function clearStatus() {
  statusBox.classList.add("hidden");
  statusBox.textContent = "";
}

function setBadge(level) {
  verdictBadge.className = "badge";
  if (level === "low") verdictBadge.classList.add("safe");
  else if (level === "medium") verdictBadge.classList.add("warn");
  else verdictBadge.classList.add("unsafe");
}

function renderChecks(container, checks) {
  container.innerHTML = "";
  checks.forEach((check) => {
    const item = document.createElement("div");
    item.className = "check-item";

    const top = document.createElement("div");
    top.className = "check-top";

    const left = document.createElement("div");
    left.className = "check-left";

    const mark = document.createElement("div");
    mark.className = `mark ${check.ok ? "ok" : "bad"}`;
    mark.textContent = check.ok ? "✓" : "✕";

    const title = document.createElement("strong");
    title.textContent = check.name;

    left.appendChild(mark);
    left.appendChild(title);

    top.appendChild(left);

    const detail = document.createElement("div");
    detail.className = "detail";
    detail.textContent = check.detail || "";

    item.appendChild(top);
    item.appendChild(detail);
    container.appendChild(item);
  });
}

function renderRedirectChain(chain) {
  redirectChain.innerHTML = "";
  if (!chain || chain.length === 0) {
    redirectChain.innerHTML = `<div class="detail">No redirect chain available.</div>`;
    return;
  }

  chain.forEach((step, idx) => {
    const item = document.createElement("div");
    item.className = "check-item";

    const top = document.createElement("div");
    top.className = "check-top";

    const left = document.createElement("div");
    left.className = "check-left";

    const mark = document.createElement("div");
    mark.className = "mark ok";
    mark.textContent = idx + 1;

    const title = document.createElement("strong");
    title.textContent = `${step.status} • ${step.host}`;

    left.appendChild(mark);
    left.appendChild(title);

    const code = document.createElement("code");
    code.textContent = step.url;

    top.appendChild(left);
    item.appendChild(top);
    item.appendChild(code);
    redirectChain.appendChild(item);
  });
}

function renderSecurityHeaders(headers) {
  securityHeaders.innerHTML = "";
  const rows = Object.entries(headers || {});
  if (rows.length === 0) {
    securityHeaders.innerHTML = `<div class="detail">No security-header data.</div>`;
    return;
  }

  rows.forEach(([name, present]) => {
    const item = document.createElement("div");
    item.className = "check-item";

    const top = document.createElement("div");
    top.className = "check-top";

    const left = document.createElement("div");
    left.className = "check-left";

    const mark = document.createElement("div");
    mark.className = `mark ${present ? "ok" : "bad"}`;
    mark.textContent = present ? "✓" : "✕";

    const title = document.createElement("strong");
    title.textContent = name.toUpperCase().replaceAll("_", " ");

    left.appendChild(mark);
    left.appendChild(title);

    const detail = document.createElement("div");
    detail.className = "detail";
    detail.textContent = present ? "Present." : "Missing.";

    top.appendChild(left);
    item.appendChild(top);
    item.appendChild(detail);
    securityHeaders.appendChild(item);
  });
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = urlInput.value.trim();

  if (!url) {
    setStatus("Please paste a link first.", "error");
    return;
  }

  clearStatus();
  inspectBtn.disabled = true;
  inspectBtn.textContent = "Inspecting…";
  setStatus("Inspecting the link securely from the server…", "info");

  try {
    const res = await fetch("/api/inspect", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();

    if (!data.ok) {
      throw new Error(data.error || "Inspection failed.");
    }

    const result = data.result;
    const risk = result.risk;

    resultArea.classList.remove("hidden");
    setBadge(risk.level);
    verdictBadge.textContent = risk.verdict;
    verdictTitle.textContent = risk.safe_to_open
      ? "Safe to open: Likely yes"
      : `Safe to open: ${risk.verdict}`;
    verdictNote.textContent =
      "This is a heuristic verdict. No website can guarantee perfect malware detection.";

    riskScore.textContent = risk.score;

    inputUrl.textContent = result.input_url || "—";
    finalUrl.textContent = result.final_url || "—";
    initialDomain.textContent = result.domain?.initial_base_domain || "—";
    finalDomain.textContent = result.domain?.final_base_domain || "—";
    redirectCount.textContent = (result.redirect_chain || []).length;

    metaTitle.textContent = result.metadata?.title || "—";
    metaDescription.textContent = result.metadata?.description || "—";
    ogTitle.textContent = result.metadata?.og_title || "—";
    ogDescription.textContent = result.metadata?.og_description || "—";
    canonicalUrl.textContent = result.metadata?.canonical || "—";

    contentPreview.textContent = result.metadata?.content_preview || "—";
    renderChecks(checksList, result.checks || []);
    renderRedirectChain(result.redirect_chain || []);
    renderSecurityHeaders(result.security_headers || {});

    if (result.metadata?.og_image) {
      previewImageWrap.classList.remove("hidden");
      previewImage.src = result.metadata.og_image;
    } else {
      previewImageWrap.classList.add("hidden");
      previewImage.removeAttribute("src");
    }

    setStatus("Inspection completed.", "success");
  } catch (err) {
    resultArea.classList.add("hidden");
    setStatus(err.message || "Something went wrong.", "error");
  } finally {
    inspectBtn.disabled = false;
    inspectBtn.textContent = "Inspect";
  }
});
