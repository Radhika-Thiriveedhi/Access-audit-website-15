/* Table column sorting, live quick search, and User Access Dossier inspection */

(function () {
  "use strict";

  // Client-side sortable tables
  document.querySelectorAll("table[data-sortable='true']").forEach(function (table) {
    const tbody = table.querySelector("tbody");
    if (!tbody) return;

    table.querySelectorAll("thead th[data-sort]").forEach(function (th, colIndex) {
      let ascending = true;
      th.title = "Click to sort";
      th.addEventListener("click", function () {
        const sortType = th.getAttribute("data-sort") || "text";
        const rows = Array.from(tbody.querySelectorAll("tr"));

        rows.sort(function (rowA, rowB) {
          const cellA = rowA.children[colIndex];
          const cellB = rowB.children[colIndex];
          const valA = (cellA ? cellA.getAttribute("data-val") || cellA.textContent : "").trim();
          const valB = (cellB ? cellB.getAttribute("data-val") || cellB.textContent : "").trim();

          if (sortType === "number") {
            const numA = parseFloat(valA) || 0;
            const numB = parseFloat(valB) || 0;
            return ascending ? numA - numB : numB - numA;
          }
          return ascending
            ? valA.localeCompare(valB, undefined, { numeric: true })
            : valB.localeCompare(valA, undefined, { numeric: true });
        });

        ascending = !ascending;
        rows.forEach(function (r) {
          tbody.appendChild(r);
        });
      });
    });
  });

  // Live instant table filter for permission matrix / quick filters
  document.querySelectorAll("[data-table-filter]").forEach(function (input) {
    const targetId = input.getAttribute("data-table-filter");
    const table = document.getElementById(targetId);
    if (!table || !table.tBodies.length) return;

    input.addEventListener("input", function () {
      const q = input.value.trim().toLowerCase();
      Array.from(table.tBodies[0].rows).forEach(function (row) {
        const txt = row.textContent.toLowerCase();
        row.style.display = !q || txt.indexOf(q) !== -1 ? "" : "none";
      });
    });
  });

  // User Access Dossier modal fetch
  const dossierModalEl = document.getElementById("aaUserDossierModal");
  const dossierBody = document.getElementById("aaUserDossierBody");
  const dossierTitle = document.getElementById("aaUserDossierTitle");

  function escHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  document.querySelectorAll(".aa-inspect-user-btn").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const auditId = btn.getAttribute("data-audit-id");
      const userId = btn.getAttribute("data-user-id");
      if (!auditId || !userId || !dossierBody) return;

      if (dossierTitle) dossierTitle.textContent = "Identity Access Dossier — " + userId;
      const loadingDiv = document.createElement("div");
      loadingDiv.className = "py-4 text-center text-muted";
      loadingDiv.textContent = "Loading access dossier...";
      dossierBody.replaceChildren(loadingDiv);

      if (window.bootstrap && dossierModalEl) {
        window.bootstrap.Modal.getOrCreateInstance(dossierModalEl).show();
      } else if (dossierModalEl) {
        dossierModalEl.classList.add("show");
        dossierModalEl.style.display = "block";
        dossierModalEl.style.backgroundColor = "rgba(28, 27, 24, 0.5)";
        dossierModalEl.querySelectorAll('[data-bs-dismiss="modal"]').forEach(function (closeBtn) {
          closeBtn.onclick = function () {
            dossierModalEl.classList.remove("show");
            dossierModalEl.style.display = "none";
          };
        });
      }

      try {
        const resp = await fetch("/api/audit/" + encodeURIComponent(auditId) + "/users/" + encodeURIComponent(userId));
        if (!resp.ok) throw new Error("Unable to load user dossier");
        const u = await resp.json();

        const rolesHtml = (u.assigned_roles || [])
          .map(function (r) {
            return '<span class="aa-chip">' + escHtml(r.role_name) + " (" + escHtml(r.role_id) + ")</span>";
          })
          .join("") || '<span class="text-muted">No roles assigned</span>';

        const permsHtml = (u.effective_permissions || [])
          .map(function (p) {
            const isGap = (u.least_privilege_gap || []).indexOf(p) !== -1;
            return '<span class="aa-perm-tag ' + (isGap ? "excess-gap" : "") + '">' + escHtml(p) + "</span>";
          })
          .join("") || '<span class="text-muted">None</span>';

        const scoreRows = (u.score_breakdown || [])
          .map(function (b) {
            return (
              '<li class="d-flex justify-content-between py-1 border-bottom">' +
              "<span><strong>" + escHtml(b.finding_code) + "</strong> · " + escHtml(b.label) + "</span>" +
              '<span class="font-mono">+' + escHtml(b.points) + "</span></li>"
            );
          })
          .join("") || '<li class="text-muted py-1">No risk drivers recorded.</li>';

        const findingsHtml = (u.findings || [])
          .map(function (f) {
            return (
              '<div class="aa-evidence-box mb-2">' +
              '<div class="d-flex justify-content-between align-items-center mb-1">' +
              "<strong>" + escHtml(f.finding_code) + " · " + escHtml(f.title) + "</strong>" +
              '<span class="aa-pill">' + escHtml(f.severity) + "</span></div>" +
              '<div class="mb-1">' + escHtml(f.description) + "</div>" +
              '<div class="small"><strong>Action:</strong> ' + escHtml(f.recommended_action) + "</div>" +
              "</div>"
            );
          })
          .join("") || '<div class="text-muted small">Clean baseline — zero findings triggered.</div>';

        dossierBody.innerHTML =
          '<div class="row g-3 mb-3">' +
          '<div class="col-md-6"><div class="small text-muted">Identity</div><div class="fw-semibold">' +
          escHtml(u.name) + ' <span class="font-mono text-muted">(' + escHtml(u.user_id) + ")</span></div>" +
          '<div class="small text-muted mt-1">' + escHtml(u.email || "No email") + "</div></div>" +
          '<div class="col-md-3"><div class="small text-muted">Department / Role</div><div class="fw-semibold">' +
          escHtml(u.department) + '</div><div class="small text-muted">' + escHtml(u.job_title || "—") + "</div></div>" +
          '<div class="col-md-3"><div class="small text-muted">Risk Posture</div><div class="fw-semibold font-mono">' +
          escHtml(u.risk_score) + " / 100 (" + escHtml(u.risk_level) + ')</div><div class="small text-muted">Status: ' +
          escHtml(u.status) + "</div></div></div>" +
          '<div class="mb-3"><div class="aa-eyebrow mb-1">Assigned Roles</div>' + rolesHtml + "</div>" +
          '<div class="mb-3"><div class="aa-eyebrow mb-1">Effective Permissions (highlighted = beyond dept baseline)</div>' + permsHtml + "</div>" +
          '<div class="mb-3"><div class="aa-eyebrow mb-1">Risk Score Breakdown</div><ul class="list-unstyled mb-0 small">' + scoreRows + "</ul></div>" +
          '<div><div class="aa-eyebrow mb-2">Triggered Findings &amp; Remediation</div>' + findingsHtml + "</div>";
      } catch (err) {
        const errEl = document.createElement("div");
        errEl.className = "aa-alert aa-alert-danger";
        errEl.textContent = err.message;
        dossierBody.replaceChildren(errEl);
      }
    });
  });
})();
