"use strict";

const form = document.getElementById("submit-form");
const sampleInput = document.getElementById("sample");
const dropZone = document.getElementById("drop-zone");
const progress = document.getElementById("progress");
const consent = document.getElementById("cape-consent");
const cleanupDialog = document.getElementById("cleanup-dialog");
const start = document.getElementById("start-analysis");
const maxSize = 100 * 1024 * 1024;
const modes = [...form.querySelectorAll('input[name="mode"]')];
const selectedMode = () => modes.find(mode => mode.checked)?.value;
const needsCape = () => ["cape", "full"].includes(selectedMode());

function syncMode() {
    consent.value = "";
    document.getElementById("cape-notice").hidden = !needsCape();
}
modes.forEach(mode => mode.addEventListener("change", syncMode));
syncMode();

function checkFile() {
    const file = sampleInput.files[0];
    sampleInput.setCustomValidity("");
    if (!file) {
        document.getElementById("file-name").textContent = "Drag and drop your sample here";
        return false;
    }
    if (!file.size || file.size > maxSize) {
        const message = file.size ? "Maximum sample size exceeded (100 MB)." : "The selected file is empty.";
        progress.textContent = message;
        sampleInput.setCustomValidity(message);
        return false;
    }
    document.getElementById("file-name").textContent = file.name;
    progress.textContent = "";
    return true;
}
sampleInput.addEventListener("change", () => {
    consent.value = "";
    checkFile();
});

for (const eventName of ["dragover", "dragenter"]) {
    dropZone.addEventListener(eventName, event => {
        event.preventDefault();
        dropZone.classList.add("dragging");
    });
}
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", event => {
    event.preventDefault();
    dropZone.classList.remove("dragging");
    const files = event.dataTransfer.files;
    if (files.length !== 1) {
        progress.textContent = "Select exactly one sample per submission.";
        return;
    }
    sampleInput.files = files;
    consent.value = "";
    checkFile();
});
document.getElementById("cleanup-cancel").addEventListener("click", () => {
    consent.value = "";
    cleanupDialog.close();
});
cleanupDialog.addEventListener("cancel", () => { consent.value = ""; });
document.getElementById("cleanup-accept").addEventListener("click", () => {
    consent.value = "accepted";
    cleanupDialog.close();
    form.requestSubmit();
});
form.addEventListener("submit", event => {
    if (!checkFile()) {
        event.preventDefault();
        sampleInput.reportValidity();
        return;
    }
    if (needsCape() && consent.value !== "accepted") {
        event.preventDefault();
        cleanupDialog.showModal();
        return;
    }
    start.disabled = true;
    progress.textContent = needsCape()
        ? "Submitting. Authorize CAPE when this job starts."
        : "Submitting sample to the analysis queue…";
});

const queue = document.getElementById("queue-dialog");
document.getElementById("open-queue").addEventListener("click", () => queue.showModal());
document.getElementById("close-queue").addEventListener("click", () => queue.close());
if (queue.dataset.open === "yes") queue.showModal();

const deleteForm = document.getElementById("delete-form");
const deletionDialog = document.getElementById("delete-dialog");
const choices = [...document.querySelectorAll(".sample-choice")];
const selectButton = document.getElementById("select-mode");
const deleteMany = document.getElementById("delete-many");
let selecting = false;
let deletionTargets = [];
if (selectButton) {
    selectButton.addEventListener("click", () => {
        selecting = !selecting;
        choices.forEach(choice => {
            choice.hidden = !selecting;
            choice.checked = false;
        });
        deleteMany.hidden = !selecting;
        selectButton.textContent = selecting ? "Cancel selection" : "Select";
    });
}
function askDelete(values) {
    deletionTargets = [...new Set(values)];
    if (!deletionTargets.length) return;
    if (queue.open) queue.close();
    document.getElementById("delete-message").textContent = `Delete ${deletionTargets.length} sample(s)?`;
    deletionDialog.showModal();
}
document.querySelectorAll(".delete-one").forEach(button => {
    button.addEventListener("click", () => askDelete([button.dataset.hash]));
});
if (deleteMany) {
    deleteMany.addEventListener("click", () => askDelete(choices.filter(c => c.checked).map(c => c.value)));
}
document.getElementById("delete-cancel").addEventListener("click", () => deletionDialog.close());
document.getElementById("delete-confirm").addEventListener("click", () => {
    deleteForm.querySelectorAll('input[name="sha256"]').forEach(input => input.remove());
    deletionTargets.forEach(hash => {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = "sha256";
        input.value = hash;
        deleteForm.appendChild(input);
    });
    document.getElementById("delete-confirm").disabled = true;
    deleteForm.requestSubmit();
});

document.querySelectorAll(".hash-copy").forEach(button => {
    button.addEventListener("click", async () => {
        const label = button.querySelector(".copy-label");
        try {
            await navigator.clipboard.writeText(button.dataset.hash);
            label.textContent = "Copied";
            setTimeout(() => { label.textContent = "⧉"; }, 1200);
        } catch {
            window.prompt("Copy SHA-256:", button.dataset.hash);
        }
    });
});

document.querySelectorAll('.queue-cancel-form').forEach(form => form.addEventListener('submit', event => {
  if (!window.confirm('Cancel this analysis? Any saved reports and verified archives will remain.')) event.preventDefault();
}));
document.querySelectorAll('.queue-remove-form').forEach(form => form.addEventListener('submit', event => {
  if (!window.confirm('Remove this queue entry and its remaining upload? Stored sample reports will remain.')) event.preventDefault();
}));


// The server atomically verifies that the queue is idle and seals it before
// acknowledging a shutdown. Do not rely on the dashboard's stale job count.
const shutdownDialog = document.getElementById("shutdown-dialog");
const shutdownForm = document.getElementById("shutdown-form");
const shutdownCancel = document.getElementById("shutdown-cancel");
const shutdownConfirm = document.getElementById("shutdown-confirm");
const shutdownFeedback = document.getElementById("shutdown-feedback");
let shutdownInProgress = false;

function showShutdownFeedback(message, error = false) {
    shutdownFeedback.textContent = message;
    shutdownFeedback.classList.toggle("error", error);
    shutdownFeedback.hidden = false;
}

document.getElementById("open-shutdown").addEventListener("click", () => {
    shutdownFeedback.hidden = true;
    shutdownFeedback.textContent = "";
    shutdownDialog.showModal();
});
shutdownCancel.addEventListener("click", () => {
    if (!shutdownInProgress) shutdownDialog.close();
});
shutdownDialog.addEventListener("cancel", event => {
    if (shutdownInProgress) event.preventDefault();
});

shutdownForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (shutdownInProgress) return;
    shutdownInProgress = true;
    shutdownConfirm.disabled = true;
    shutdownCancel.disabled = true;
    showShutdownFeedback("Requesting shutdown…");

    try {
        const response = await fetch(shutdownForm.action, {
            method: "POST",
            body: new URLSearchParams(new FormData(shutdownForm)),
            credentials: "same-origin",
            cache: "no-store",
            redirect: "error"
        });
        const result = await response.json().catch(() => ({}));
        if (response.status === 202 && result.status === "shutting_down") {
            document.getElementById("shutdown-title").textContent = "Shutdown requested";
            showShutdownFeedback(result.message || "VenomStrike is closing safely. You can close this tab.");
            // Keep the modal open: the page is no longer an operational dashboard.
            shutdownConfirm.hidden = true;
            shutdownCancel.hidden = true;
            return;
        }
        showShutdownFeedback(result.message || "Shutdown was not accepted. Refresh the dashboard and try again.", true);
    } catch {
        showShutdownFeedback("Could not confirm shutdown. Check whether VenomStrike is still running before retrying.", true);
    }

    shutdownInProgress = false;
    shutdownConfirm.disabled = false;
    shutdownCancel.disabled = false;
});

// Live analysis progress: read a lightweight status snapshot, never reload
// while the user is editing a form or confirming a different operation.
const analysisCard = document.getElementById("analysis-progress-card");
const analysisRing = document.getElementById("analysis-progress-ring");
const analysisFill = document.getElementById("analysis-progress-fill");
const analysisValue = document.getElementById("analysis-progress-value");
const analysisStage = document.getElementById("analysis-progress-stage");
const analysisFilename = document.getElementById("analysis-progress-filename");
const analysisMode = document.getElementById("analysis-progress-mode");
const analysisWaiting = document.getElementById("analysis-progress-waiting");
const modeLabels = {
    static: "Static only", speakeasy: "Static + Native Emulation", emulation: "Static + Native Emulation",
    cape: "Static + CAPE", full: "Full analysis"
};
const initialRevision = analysisCard.dataset.revision;
const searchForm = document.querySelector(".search-form");
const initialSearch = new URLSearchParams(new FormData(searchForm)).toString();
const searchEdited = () => new URLSearchParams(new FormData(searchForm)).toString() !== initialSearch;
let terminalUpdate = null;
let refreshAfter = 0;
let refreshPending = false;
let refreshing = false;
function setText(element, value) {
    if (element.textContent !== value) element.textContent = value;
}
function renderAnalysisProgress(snapshot) {
    const job = snapshot.job;
    setText(document.getElementById("queue-count"), `Queue (${snapshot.active_count})`);
    document.getElementById("queue-active-dot").hidden = !snapshot.active_count;
    analysisCard.hidden = !job && !refreshPending;
    if (job) {
        const percent = Math.max(0, Math.min(99, Number(job.progress) || 0));
        analysisRing.setAttribute("aria-valuenow", String(percent));
        analysisFill.setAttribute("stroke-dashoffset", String(100 - percent));
        setText(analysisValue, `${percent}%`);
        setText(analysisFilename, job.filename);
        setText(analysisMode, modeLabels[job.mode] || job.mode);
        const stage = job.status === "cancelling" ? "Cancelling · waiting for cleanup"
            : job.status === "pending" ? (snapshot.blocked ? "Queue blocked · cleanup not confirmed" : "Waiting to start")
            : job.stage || "Preparing sample";
        setText(analysisStage, stage);
        const waiting = snapshot.pending_count - (job.status === "pending" ? 1 : 0);
        setText(analysisWaiting, waiting ? `${waiting} additional sample(s) waiting` : "");
    } else if (refreshPending) {
        if (terminalUpdate) {
            const percent = terminalUpdate.progress;
            analysisRing.setAttribute("aria-valuenow", String(percent));
            analysisFill.setAttribute("stroke-dashoffset", String(100 - percent));
            setText(analysisValue, `${percent}%`);
            setText(analysisFilename, terminalUpdate.filename);
            setText(analysisMode, "");
            setText(analysisStage, terminalUpdate.status === "partial"
                ? "Finished with warnings" : "Analysis " + terminalUpdate.status);
        } else setText(analysisStage, "Analysis state updated");
    }
    if (refreshPending) {
        setText(analysisWaiting, canRefreshDashboard() ? "Refreshing dashboard…"
            : "Dashboard update pending until you finish the current interaction.");
    }
}
function canRefreshDashboard() {
    return !sampleInput.files.length && !start.disabled && !selecting && !searchEdited()
        && !shutdownInProgress && !cleanupDialog.open && !deletionDialog.open
        && !shutdownDialog.open && !searchForm.contains(document.activeElement);
}
function refreshDashboard() {
    if (!refreshPending || refreshing || Date.now() < refreshAfter || !canRefreshDashboard()) return false;
    refreshing = true;
    const url = new URL(window.location.href);
    // Keep filters and pagination. Keep the queue open only if the user
    // explicitly has it open; submitting never opens the queue.
    if (queue.open) {
        if (!url.searchParams.has("job")) url.searchParams.set("job", "queue");
    } else url.searchParams.delete("job");
    if (terminalUpdate) {
        const status = terminalUpdate.status === "partial" ? "finished with warnings" : terminalUpdate.status;
        url.searchParams.set("message", `${terminalUpdate.filename}: analysis ${status}.`);
    } else url.searchParams.delete("message");
    if (url.href === window.location.href) window.location.reload();
    else window.location.replace(url.href);
    return true;
}
async function pollAnalysisProgress() {
    if (refreshing) return;
    if (!shutdownInProgress) {
        try {
            const response = await fetch(analysisCard.dataset.url, {
                credentials: "same-origin", cache: "no-store",
                headers: {"X-CSRF-Token": form.elements.csrf_token.value},
                signal: AbortSignal.timeout(10000)
            });
            if (!response.ok) throw new Error("Status unavailable");
            const snapshot = await response.json();
            if (snapshot.revision !== initialRevision && !refreshPending) {
                refreshPending = true;
                const latest = snapshot.last_terminal;
                if (latest && latest.seq > Number(analysisCard.dataset.lastTerminalSeq)) terminalUpdate = latest;
                // Let the completed ring reach 100% before navigating.
                refreshAfter = Date.now() + (terminalUpdate && !snapshot.job ? 600 : 0);
            }
            renderAnalysisProgress(snapshot);
            if (refreshDashboard()) return;
        } catch {
            if (!analysisCard.hidden) setText(analysisWaiting, "Status unavailable · retrying automatically.");
        }
    }
    setTimeout(pollAnalysisProgress, 2000);
}
pollAnalysisProgress();
