/* AccessAudit global shell interactions, CSRF helper, and inline finding review updates */

(function () {
  "use strict";

  // Mobile sidebar drawer toggle
  const toggleBtn = document.getElementById("aaSidebarToggle");
  const sidebar = document.getElementById("aaSidebar");
  const backdrop = document.getElementById("aaDrawerBackdrop");

  function closeDrawer() {
    if (sidebar) sidebar.classList.remove("open");
    if (backdrop) backdrop.classList.remove("open");
  }

  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
      if (backdrop) backdrop.classList.toggle("open");
    });
  }

  if (backdrop) {
    backdrop.addEventListener("click", closeDrawer);
  }

  // Audit selector dropdown navigation
  const auditSwitcher = document.getElementById("aaAuditSwitcher");
  if (auditSwitcher) {
    auditSwitcher.addEventListener("change", function () {
      const selectedId = this.value;
      if (!selectedId) return;
      const url = new URL(window.location.href);
      url.searchParams.set("audit_id", selectedId);
      window.location.href = url.toString();
    });
  }

  // Inline AJAX finding decision update
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  document.querySelectorAll(".aa-review-form").forEach(function (form) {
    form.addEventListener("submit", async function (evt) {
      if (!window.fetch) return;
      evt.preventDefault();

      const submitBtn = form.querySelector("button[type='submit']");
      const statusSel = form.querySelector("select[name='review_status']");
      const noteInput = form.querySelector("input[name='reviewer_note']");
      const badgeTargetId = form.getAttribute("data-badge-target");
      const feedbackEl = form.querySelector(".aa-save-feedback");

      if (submitBtn) submitBtn.disabled = true;

      try {
        const resp = await fetch(form.action, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          body: JSON.stringify({
            review_status: statusSel ? statusSel.value : "Pending Review",
            reviewer_note: noteInput ? noteInput.value : "",
          }),
        });
        if (!resp.ok) throw new Error("Save failed");
        const data = await resp.json();
        if (data.ok && data.finding && badgeTargetId) {
          const badge = document.getElementById(badgeTargetId);
          if (badge) {
            badge.textContent = data.finding.review_status;
            badge.className = "aa-pill " + reviewClassFor(data.finding.review_status);
          }
        }
        if (feedbackEl) {
          feedbackEl.textContent = "Saved";
          feedbackEl.classList.remove("d-none");
          setTimeout(function () {
            feedbackEl.classList.add("d-none");
          }, 2200);
        }
      } catch (_err) {
        form.submit(); // Fallback to standard POST
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  });

  function reviewClassFor(status) {
    switch (status) {
      case "Revoke Recommended":
        return "badge-review-revoke";
      case "Confirmed Exception":
        return "badge-review-exception";
      case "Mitigated":
        return "badge-review-mitigated";
      default:
        return "badge-review-pending";
    }
  }

  // Lightweight fallback for tabs & collapses if Bootstrap CDN is offline
  if (typeof window.bootstrap === "undefined") {
    document.querySelectorAll('[data-bs-toggle="tab"]').forEach(function (tabBtn) {
      tabBtn.addEventListener("click", function (e) {
        e.preventDefault();
        const targetSel = tabBtn.getAttribute("data-bs-target");
        const nav = tabBtn.closest(".nav-tabs");
        if (nav) {
          nav.querySelectorAll(".nav-link").forEach(function (b) {
            b.classList.remove("active");
          });
        }
        tabBtn.classList.add("active");
        const pane = targetSel ? document.querySelector(targetSel) : null;
        if (pane && pane.parentElement) {
          Array.from(pane.parentElement.children).forEach(function (p) {
            p.classList.remove("show", "active");
          });
          pane.classList.add("show", "active");
        }
      });
    });

    document.querySelectorAll('[data-bs-toggle="collapse"]').forEach(function (btn) {
      btn.addEventListener("click", function () {
        const sel = btn.getAttribute("data-bs-target");
        const target = sel ? document.querySelector(sel) : null;
        if (target) target.classList.toggle("show");
      });
    });
  }
})();
