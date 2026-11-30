/**
 * SAFEZONE - Core Security Suite Scripts
 * Real-time API bindings, theme toggling, stats synchronization, toasts, and UI handlers.
 */

// Initialize Theme on load
(function initTheme() {
    const savedTheme = localStorage.getItem("safezone_theme") || "dark";
    document.documentElement.setAttribute("data-theme", savedTheme);
})();

function toggleTheme() {
    const currentTheme = document.documentElement.getAttribute("data-theme") || "dark";
    const newTheme = currentTheme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", newTheme);
    localStorage.setItem("safezone_theme", newTheme);

    const themeBtn = document.getElementById("themeToggleBtn");
    if (themeBtn) {
        themeBtn.textContent = newTheme === "dark" ? "🌙" : "☀️";
    }
    showToast(`Switched to ${newTheme.toUpperCase()} mode`, "info");
}

// Global Toast Notification System
function showToast(message, type = "info") {
    let container = document.getElementById("toastContainer");
    if (!container) {
        container = document.createElement("div");
        container.id = "toastContainer";
        container.className = "toast-container";
        document.body.appendChild(container);
    }

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    
    let icon = "ℹ️";
    if (type === "success") icon = "✅";
    if (type === "error" || type === "danger") icon = "🛑";
    if (type === "warning") icon = "⚠️";

    toast.innerHTML = `<span>${icon}</span> <span>${message}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = "0";
        toast.style.transform = "translateX(50px)";
        toast.style.transition = "all 0.3s ease";
        setTimeout(() => toast.remove(), 300);
    }, 3800);
}

// Global Quick Scan from Header / Hero Bar
function triggerQuickScan(event) {
    if (event) event.preventDefault();
    const input = document.getElementById("quickScanInput");
    if (!input || !input.value.trim()) {
        showToast("Please enter a link, phone number, or text to scan", "warning");
        return;
    }

    const value = input.value.trim();
    if (value.startsWith("http://") || value.startsWith("https://") || value.includes(".com") || value.includes(".org") || value.includes(".in")) {
        window.location.href = `/check-link?url=${encodeURIComponent(value)}`;
    } else {
        window.location.href = `/check-message?msg=${encodeURIComponent(value)}`;
    }
}

// Fetch and Update Dashboard Stats from backend
async function refreshDashboardStats() {
    try {
        const response = await fetch("/api/stats");
        if (!response.ok) return;
        const data = await response.json();

        // Update counts
        const elTotal = document.getElementById("statTotalScans");
        const elHigh = document.getElementById("statHighRisk");
        const elSafe = document.getElementById("statSafeChecks");
        const elAvg = document.getElementById("statAvgScore");

        if (elTotal) elTotal.textContent = data.total_scans ?? 0;
        if (elHigh) elHigh.textContent = data.high_risk ?? 0;
        if (elSafe) elSafe.textContent = data.safe_checks ?? 0;
        if (elAvg) elAvg.textContent = `${data.average_risk_score ?? 42}/100`;

        // Update Overview Card Gauge
        const elScoreBar = document.getElementById("overviewScoreBar");
        const elScoreVal = document.getElementById("overviewScoreValue");
        const elScoreBadge = document.getElementById("overviewRiskBadge");

        if (elScoreVal) elScoreVal.textContent = data.average_risk_score ?? 42;
        if (elScoreBar) elScoreBar.style.width = `${Math.min(100, data.average_risk_score ?? 42)}%`;

        if (elScoreBadge) {
            const avg = data.average_risk_score ?? 42;
            if (avg >= 65) {
                elScoreBadge.className = "risk-badge danger";
                elScoreBadge.textContent = "HIGH RISK";
            } else if (avg >= 30) {
                elScoreBadge.className = "risk-badge warning";
                elScoreBadge.textContent = "MODERATE MONITOR";
            } else {
                elScoreBadge.className = "risk-badge safe";
                elScoreBadge.textContent = "NORMAL DEFENSE";
            }
        }

        // Render Recent Activity table
        const recentContainer = document.getElementById("recentActivityList");
        if (recentContainer && data.recent_scans && data.recent_scans.length > 0) {
            recentContainer.innerHTML = data.recent_scans.map(scan => `
                <div class="activity-item">
                    <div class="activity-info">
                        <h4>${escapeHtml(scan.input_data.substring(0, 70))}${scan.input_data.length > 70 ? '...' : ''}</h4>
                        <div class="activity-meta">
                            <span class="activity-type-pill">${escapeHtml(scan.scan_type)}</span>
                            <span>${escapeHtml(scan.threat_category || 'General')}</span>
                            <span>🕒 ${escapeHtml(scan.created_at)}</span>
                        </div>
                    </div>
                    <div>
                        <span class="risk-badge ${scan.badge_class}">${escapeHtml(scan.risk_level)}</span>
                    </div>
                </div>
            `).join("");
        }
    } catch (err) {
        console.error("Error refreshing stats:", err);
    }
}

// Utility: HTML Escaping
function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Utility: Copy to Clipboard
function copyText(text, btnElement) {
    navigator.clipboard.writeText(text).then(() => {
        showToast("Copied to clipboard!", "success");
        if (btnElement) {
            const original = btnElement.innerHTML;
            btnElement.innerHTML = "✅ Copied";
            setTimeout(() => { btnElement.innerHTML = original; }, 2000);
        }
    }).catch(err => {
        showToast("Failed to copy", "error");
    });
}

// Print / Export Cyber Incident Report
function printIncidentReport() {
    window.print();
}

// On document load
document.addEventListener("DOMContentLoaded", () => {
    // Set theme icon
    const currentTheme = document.documentElement.getAttribute("data-theme") || "dark";
    const themeBtn = document.getElementById("themeToggleBtn");
    if (themeBtn) {
        themeBtn.textContent = currentTheme === "dark" ? "🌙" : "☀️";
    }

    // Refresh stats if on dashboard
    if (document.getElementById("statTotalScans")) {
        refreshDashboardStats();
    }
});