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

        function el(tag, cls, text) {
          const node = document.createElement(tag);
          if (cls) node.className = cls;
          if (text !== undefined && text !== null) node.textContent = String(text);
          return node;
        }
        function makeSection(title, children, cls) {
          const box = el("div", cls || "mb-3");
          box.appendChild(el("div", "aa-eyebrow mb-1", title));
          children.forEach(function (ch) { box.appendChild(ch); });
          return box;
        }

        const headerRow = el("div", "row g-3 mb-3");
        const colId = el("div", "col-md-6");
        colId.appendChild(el("div", "small text-muted", "Identity"));
        const nameLine = el("div", "fw-semibold", u.name + " ");
        nameLine.appendChild(el("span", "font-mono text-muted", "(" + u.user_id + ")"));
        colId.appendChild(nameLine);
        colId.appendChild(el("div", "small text-muted mt-1", u.email || "No email"));

        const colDept = el("div", "col-md-3");
        colDept.appendChild(el("div", "small text-muted", "Department / Role"));
        colDept.appendChild(el("div", "fw-semibold", u.department));
        colDept.appendChild(el("div", "small text-muted", u.job_title || "—"));

        const colRisk = el("div", "col-md-3");
        colRisk.appendChild(el("div", "small text-muted", "Risk Posture"));
        colRisk.appendChild(el("div", "fw-semibold font-mono", u.risk_score + " / 100 (" + u.risk_level + ")"));
        colRisk.appendChild(el("div", "small text-muted", "Status: " + u.status));
        headerRow.appendChild(colId);
        headerRow.appendChild(colDept);
        headerRow.appendChild(colRisk);

        const roleEls = (u.assigned_roles || []).length
          ? u.assigned_roles.map(function (r) { return el("span", "aa-chip", r.role_name + " (" + r.role_id + ")"); })
          : [el("span", "text-muted", "No roles assigned")];
        const permEls = (u.effective_permissions || []).length
          ? u.effective_permissions.map(function (p) {
              const isGap = (u.least_privilege_gap || []).indexOf(p) !== -1;
              return el("span", "aa-perm-tag " + (isGap ? "excess-gap" : ""), p);
            })
          : [el("span", "text-muted", "None")];

        const scoreUl = el("ul", "list-unstyled mb-0 small");
        if ((u.score_breakdown || []).length) {
          u.score_breakdown.forEach(function (b) {
            const li = el("li", "d-flex justify-content-between py-1 border-bottom");
            const left = el("span");
            left.appendChild(el("strong", "", b.finding_code));
            left.appendChild(document.createTextNode(" · " + b.label));
            li.appendChild(left);
            li.appendChild(el("span", "font-mono", "+" + b.points));
            scoreUl.appendChild(li);
          });
        } else {
          scoreUl.appendChild(el("li", "text-muted py-1", "No risk drivers recorded."));
        }

        const findingEls = (u.findings || []).length
          ? u.findings.map(function (f) {
              const box = el("div", "aa-evidence-box mb-2");
              const top = el("div", "d-flex justify-content-between align-items-center mb-1");
              top.appendChild(el("strong", "", f.finding_code + " · " + f.title));
              top.appendChild(el("span", "aa-pill", f.severity));
              const act = el("div", "small");
              act.appendChild(el("strong", "", "Action: "));
              act.appendChild(document.createTextNode(f.recommended_action));
              box.appendChild(top);
              box.appendChild(el("div", "mb-1", f.description));
              box.appendChild(act);
              return box;
            })
          : [el("div", "text-muted small", "Clean baseline — zero findings triggered.")];

        dossierBody.replaceChildren(
          headerRow,
          makeSection("Assigned Roles", roleEls),
          makeSection("Effective Permissions (highlighted = beyond dept baseline)", permEls),
          makeSection("Risk Score Breakdown", [scoreUl]),
          makeSection("Triggered Findings & Remediation", findingEls, "")
        );
      } catch (err) {
        const errEl = document.createElement("div");
        errEl.className = "aa-alert aa-alert-danger";
        errEl.textContent = err.message;
        dossierBody.replaceChildren(errEl);
      }
    });
  });
})();
