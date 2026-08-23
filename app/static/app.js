const state = {
  batchId: null,
  analysisId: null,
  conversationId: null,
  output: "",
};

const supportedExtensions = new Set(["pdf", "docx", "csv", "txt"]);

const uploadForm = document.querySelector("#upload-form");
const fileInput = document.querySelector("#files");
const fileSelection = document.querySelector("#file-selection");
const uploadButton = document.querySelector("#upload-button");
const clearButton = document.querySelector("#clear-button");
const fileList = document.querySelector("#file-list");
const statusLine = document.querySelector("#status");
const combinedOutput = document.querySelector("#combined-output");
const copyOutputButton = document.querySelector("#copy-output");
const downloadOutputButton = document.querySelector("#download-output");
const analyzeButton = document.querySelector("#analyze-button");
const analysisResult = document.querySelector("#analysis-result");
const messages = document.querySelector("#messages");
const chatForm = document.querySelector("#chat-form");
const questionInput = document.querySelector("#question");
const sendButton = document.querySelector("#send-button");

function setStatus(message, isError = false) {
  statusLine.textContent = message;
  statusLine.classList.toggle("error", isError);
}

function setBusy(button, busy, busyText, idleText) {
  button.disabled = busy;
  button.textContent = busy ? busyText : idleText;
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(errorText(payload));
  }
  return payload;
}

function errorText(payload) {
  if (typeof payload.detail === "string") return payload.detail;
  if (Array.isArray(payload.detail) && payload.detail[0] && payload.detail[0].msg) {
    return payload.detail[0].msg;
  }
  return "Request failed safely.";
}

function selectedFiles() {
  const files = Array.from(fileInput.files || []);
  const seen = new Set();
  return files.filter((file) => {
    const extension = file.name.split(".").pop().toLowerCase();
    const key = `${file.webkitRelativePath || file.name}:${file.size}:${file.lastModified}`;
    if (!supportedExtensions.has(extension) || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function renderSelectedFiles() {
  fileList.replaceChildren();
  const files = selectedFiles();
  fileSelection.textContent = files.length
    ? `${files.length} file${files.length === 1 ? "" : "s"} selected`
    : "No files selected";
  for (const file of files) {
    const item = document.createElement("li");
    item.textContent = `${file.webkitRelativePath || file.name} (${formatBytes(file.size)})`;
    fileList.append(item);
  }
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

async function uploadFiles(event) {
  event.preventDefault();
  const files = selectedFiles();
  if (!files.length) {
    setStatus("Choose at least one supported file.", true);
    return;
  }

  const form = new FormData();
  for (const file of files) form.append("files", file, file.name);

  setBusy(uploadButton, true, "Scrubbing...", "Upload and scrub");
  setStatus("Uploading and scrubbing...");
  try {
    const batch = await api("/api/v1/batches", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: form,
    });
    state.batchId = batch.id;
    renderStoredFiles(batch.files);

    const output = await api(`/api/v1/batches/${batch.id}/output`);
    state.output = output.output;
    combinedOutput.textContent = output.output;
    copyOutputButton.disabled = false;
    downloadOutputButton.disabled = false;
    analyzeButton.disabled = false;
    setStatus("Scrubbing complete.");
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    setBusy(uploadButton, false, "Scrubbing...", "Upload and scrub");
  }
}

function renderStoredFiles(files) {
  fileList.replaceChildren();
  fileSelection.textContent = `${files.length} file${files.length === 1 ? "" : "s"} scrubbed`;
  for (const file of files) {
    const item = document.createElement("li");
    item.textContent = `${file.safe_name}: ${file.redaction_count} placeholder(s), ${file.char_count} chars`;
    fileList.append(item);
  }
}

async function analyze() {
  if (!state.batchId) return;
  setBusy(analyzeButton, true, "Analyzing...", "Analyze with Groq");
  setStatus("Analyzing with server-side Groq key...");
  try {
    const analysis = await api(`/api/v1/batches/${state.batchId}/analyses`, {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
    });
    state.analysisId = analysis.id;
    renderAnalysis(analysis.result);

    const conversation = await api("/api/v1/conversations", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": crypto.randomUUID(),
      },
      body: JSON.stringify({ batch_id: state.batchId, analysis_id: analysis.id }),
    });
    state.conversationId = conversation.id;
    questionInput.disabled = false;
    sendButton.disabled = false;
    messages.replaceChildren();
    setStatus("Analysis ready. You can ask questions.");
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    setBusy(analyzeButton, false, "Analyzing...", "Analyze with Groq");
  }
}

function renderAnalysis(result) {
  analysisResult.hidden = false;
  analysisResult.replaceChildren();

  analysisResult.append(summaryBox("Overview", result.overview || "not available"));
  analysisResult.append(summaryBox("Currency", result.currency || "unknown"));
  analysisResult.append(summaryBox("Transactions", String(result.transaction_count || 0)));

  const totals = [];
  for (const [currency, value] of Object.entries(result.currency_totals || {})) {
    totals.push(`${currency}: spending ${value.spending_total}, income ${value.income_total}`);
  }
  analysisResult.append(summaryBox("Totals", totals.join("\n") || "not available"));

  const merchants = (result.merchant_summaries || [])
    .slice(0, 8)
    .map((item) => `${item.merchant}: ${item.currency} ${item.total_spending}`)
    .join("\n");
  analysisResult.append(summaryBox("Merchants", merchants || "not available"));

  const evidence = (result.evidence || [])
    .slice(0, 8)
    .map((item) => `${item.id}: ${item.text}`)
    .join("\n");
  analysisResult.append(summaryBox("Evidence", evidence || "not available"));
}

function summaryBox(title, content) {
  const box = document.createElement("div");
  box.className = "summary-box";
  const heading = document.createElement("strong");
  heading.textContent = title;
  const body = document.createElement("div");
  body.textContent = content;
  box.append(heading, body);
  return box;
}

async function sendQuestion(event) {
  event.preventDefault();
  const question = questionInput.value.trim();
  if (!question || !state.conversationId) return;

  addMessage("user", question, []);
  setBusy(sendButton, true, "Sending...", "Send");
  questionInput.disabled = true;
  setStatus("Asking grounded chat...");
  try {
    const response = await api(`/api/v1/conversations/${state.conversationId}/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": crypto.randomUUID(),
      },
      body: JSON.stringify({ content: question }),
    });
    addMessage("assistant", response.assistant.content, response.citations || [], response.refusal);
    questionInput.value = "";
    setStatus(response.refusal ? "Refused safely." : "Answered with grounded context.");
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    questionInput.disabled = false;
    setBusy(sendButton, false, "Sending...", "Send");
    questionInput.focus();
  }
}

function addMessage(role, content, citations, refusal = false) {
  const empty = messages.querySelector(".empty-state, .muted");
  if (empty) messages.replaceChildren();
  const item = document.createElement("article");
  item.className = `message ${role}`;
  const body = document.createElement("div");
  body.textContent = content;
  item.append(body);
  if (refusal) item.append(citation("refusal"));
  for (const id of citations) item.append(citation(id));
  messages.append(item);
}

function citation(text) {
  const item = document.createElement("span");
  item.className = "citation";
  item.textContent = text;
  return item;
}

async function copyOutput() {
  await navigator.clipboard.writeText(state.output);
  setStatus("Copied scrubbed output.");
}

function downloadOutput() {
  const blob = new Blob([state.output], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "scrubbed_output.txt";
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function clearAll() {
  state.batchId = null;
  state.analysisId = null;
  state.conversationId = null;
  state.output = "";
  fileInput.value = "";
  fileSelection.textContent = "No files selected";
  fileList.replaceChildren();
  analysisResult.replaceChildren();
  analysisResult.hidden = true;
  messages.replaceChildren();
  const hint = document.createElement("p");
  hint.className = "empty-state";
  hint.textContent = "Your analysis and chat will appear here.";
  messages.append(hint);
  combinedOutput.textContent = "Upload files to see combined scrubbed text.";
  copyOutputButton.disabled = true;
  downloadOutputButton.disabled = true;
  analyzeButton.disabled = true;
  questionInput.disabled = true;
  sendButton.disabled = true;
  setStatus("Ready to upload.");
}

async function checkReadiness() {
  try {
    const response = await fetch("/health/ready");
    if (!response.ok) {
      setStatus("Service is not ready. Check the PostgreSQL connection.", true);
    }
  } catch {
    setStatus("Service is unavailable. Check that the server is running.", true);
  }
}

fileInput.addEventListener("change", renderSelectedFiles);
uploadForm.addEventListener("submit", uploadFiles);
clearButton.addEventListener("click", clearAll);
copyOutputButton.addEventListener("click", copyOutput);
downloadOutputButton.addEventListener("click", downloadOutput);
analyzeButton.addEventListener("click", analyze);
chatForm.addEventListener("submit", sendQuestion);
checkReadiness();
