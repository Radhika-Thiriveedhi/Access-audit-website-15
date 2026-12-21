/* Dashboard chart bootstrapping */

(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    const dataScript = document.getElementById("aaDashboardData");
    if (!dataScript || !window.AccessAuditCharts) return;

    let payload = {};
    try {
      payload = JSON.parse(dataScript.textContent || "{}");
    } catch (_err) {
      return;
    }

    const distEl = document.getElementById("aaRiskDonutChart");
    if (distEl && payload.risk_distribution) {
      window.AccessAuditCharts.renderRiskDonut(distEl, payload.risk_distribution);
    }

    const deptEl = document.getElementById("aaDeptRiskChart");
    if (deptEl && Array.isArray(payload.departments)) {
      const items = payload.departments.map(function (d) {
        return {
          label: d.department,
          value: d.avg_risk_score,
          hint: d.high_risk_count + " high-risk / " + d.user_count + " users",
        };
      });
      window.AccessAuditCharts.renderHorizontalBars(deptEl, items, {
        maxValue: 100,
        unit: " pts",
        colorFn: function (val) {
          if (val >= 65) return "#9E2A2B";
          if (val >= 40) return "#C2410C";
          if (val >= 20) return "#B45309";
          return "#1B4D3E";
        },
      });
    }

    const catEl = document.getElementById("aaCategoryBarsChart");
    if (catEl && payload.category_counts) {
      const labels = {
        excessive_access: "Excessive Access",
        inactive_account: "Inactive / Dormant",
        sod_conflict: "SoD Conflicts",
        duplicate_role: "Duplicate Roles",
        least_privilege_bloat: "Least-Privilege Drift",
        department_outlier: "Dept Outliers",
      };
      const items = Object.keys(payload.category_counts).map(function (k) {
        return {
          label: labels[k] || k,
          value: payload.category_counts[k],
          hint: "Findings flagged",
        };
      });
      window.AccessAuditCharts.renderHorizontalBars(catEl, items, {
        colorFn: function () {
          return "#1B4D3E";
        },
      });
    }
  });
})();
