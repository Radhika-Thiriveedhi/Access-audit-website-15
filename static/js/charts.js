/* Custom non-blue SVG charts & interactive User -> Role -> Permission Relationship Graph */

(function (global) {
  "use strict";

  const NS = "http://www.w3.org/2000/svg";
  const PALETTE = {
    Critical: "#9E2A2B",
    High: "#C2410C",
    Medium: "#B45309",
    Low: "#2D6A4F",
    Pine: "#1B4D3E",
    Umber: "#6B5B4E",
    Stone: "#DCD7CC",
    Ink: "#1C1B18",
    Muted: "#6E685E",
  };

  function svgEl(tag, attrs, text) {
    const el = document.createElementNS(NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        el.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function setNoticeText(container, msg, extraClass) {
    const notice = document.createElement("div");
    notice.className = extraClass || "text-muted small py-4 text-center";
    notice.textContent = msg;
    container.replaceChildren(notice);
  }

  function renderHorizontalBars(container, items, opts) {
    container.replaceChildren();
    if (!items || !items.length) {
      setNoticeText(container, "No chart data available.");
      return;
    }

    const options = opts || {};
    const maxVal = options.maxValue || Math.max.apply(null, items.map(function (i) { return i.value; }).concat([1]));
    const unit = options.unit || "";
    const rowH = 34;
    const padTop = 10;
    const padLeft = 148;
    const padRight = 56;
    const width = Math.max(420, container.clientWidth || 520);
    const height = padTop + items.length * rowH + 14;
    const barMaxW = Math.max(100, width - padLeft - padRight);

    const svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      width: "100%",
      height: height,
      role: "img",
    });

    items.forEach(function (item, idx) {
      const y = padTop + idx * rowH;
      const barW = Math.max(2, (item.value / maxVal) * barMaxW);
      const fill = options.colorFn ? options.colorFn(item.value, item) : PALETTE.Pine;

      const labelText = item.label.length > 20 ? item.label.slice(0, 19) + "…" : item.label;
      svg.appendChild(
        svgEl(
          "text",
          { x: padLeft - 10, y: y + 17, "text-anchor": "end", fill: PALETTE.Ink, "font-size": "12", "font-weight": "500" },
          labelText
        )
      );

      svg.appendChild(
        svgEl("rect", {
          x: padLeft,
          y: y + 5,
          width: barMaxW,
          height: 16,
          rx: 4,
          fill: "#EDEAE2",
        })
      );

      const bar = svgEl("rect", {
        x: padLeft,
        y: y + 5,
        width: barW,
        height: 16,
        rx: 4,
        fill: fill,
      });
      if (item.hint) {
        const title = svgEl("title", {}, item.label + ": " + item.value + unit + " (" + item.hint + ")");
        bar.appendChild(title);
      }
      svg.appendChild(bar);

      svg.appendChild(
        svgEl(
          "text",
          {
            x: padLeft + barMaxW + 8,
            y: y + 17,
            fill: PALETTE.Ink,
            "font-size": "12",
            "font-family": "IBM Plex Mono, monospace",
            "font-weight": "600",
          },
          String(item.value) + unit
        )
      );
    });

    container.appendChild(svg);
  }

  function renderRiskDonut(container, distribution) {
    container.replaceChildren();
    const tiers = ["Critical", "High", "Medium", "Low"];
    const total = tiers.reduce(function (acc, t) {
      return acc + (distribution[t] || 0);
    }, 0);

    if (!total) {
      setNoticeText(container, "No identity records available.");
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "d-flex flex-wrap align-items-center justify-content-center gap-4 w-100";

    const size = 196;
    const cx = size / 2;
    const cy = size / 2;
    const r = 68;
    const circ = 2 * Math.PI * r;
    const svg = svgEl("svg", { width: size, height: size, viewBox: "0 0 " + size + " " + size });

    let offset = 0;
    tiers.forEach(function (tier) {
      const val = distribution[tier] || 0;
      if (!val) return;
      const segLen = (val / total) * circ;
      const circle = svgEl("circle", {
        cx: cx,
        cy: cy,
        r: r,
        fill: "transparent",
        stroke: PALETTE[tier],
        "stroke-width": 24,
        "stroke-dasharray": segLen + " " + circ,
        "stroke-dashoffset": -offset,
        transform: "rotate(-90 " + cx + " " + cy + ")",
      });
      circle.appendChild(svgEl("title", {}, tier + ": " + val + " user(s)"));
      svg.appendChild(circle);
      offset += segLen;
    });

    svg.appendChild(
      svgEl(
        "text",
        { x: cx, y: cy - 3, "text-anchor": "middle", fill: PALETTE.Ink, "font-size": "24", "font-weight": "700", "font-family": "IBM Plex Mono, monospace" },
        String(total)
      )
    );
    svg.appendChild(
      svgEl("text", { x: cx, y: cy + 16, "text-anchor": "middle", fill: PALETTE.Muted, "font-size": "11" }, "Identities")
    );

    const legend = document.createElement("div");
    legend.style.minWidth = "155px";
    tiers.forEach(function (tier) {
      const val = distribution[tier] || 0;
      const pct = Math.round((val / total) * 100);
      const row = document.createElement("div");
      row.className = "d-flex align-items-center justify-content-between py-1 border-bottom small";
      const leftWrap = document.createElement("span");
      const swatch = document.createElement("span");
      swatch.className = "aa-legend-swatch";
      swatch.style.background = PALETTE[tier];
      leftWrap.appendChild(swatch);
      leftWrap.appendChild(document.createTextNode(tier));
      const rightStrong = document.createElement("strong");
      rightStrong.className = "font-mono";
      rightStrong.textContent = val + " (" + pct + "%)";
      row.replaceChildren(leftWrap, rightStrong);
      legend.appendChild(row);
    });

    wrap.appendChild(svg);
    wrap.appendChild(legend);
    container.appendChild(wrap);
  }

  function appendSegments(target, parts) {
    const frag = document.createDocumentFragment();
    parts.forEach(function (part) {
      if (part.bold) {
        const el = document.createElement("strong");
        el.textContent = part.text;
        frag.appendChild(el);
      } else {
        frag.appendChild(document.createTextNode(part.text));
      }
    });
    target.replaceChildren(frag);
  }

  function renderAccessGraph(container, graphData, detailBox) {
    container.replaceChildren();
    const nodes = graphData.nodes || [];
    const edges = graphData.edges || [];

    const users = nodes.filter(function (n) { return n.type === "user"; }).slice(0, 24);
    const roles = nodes.filter(function (n) { return n.type === "role"; });
    const perms = nodes.filter(function (n) { return n.type === "permission"; });

    if (!users.length) {
      setNoticeText(container, "No matching users or edges for the selected filter.", "text-muted small py-5 text-center");
      return;
    }

    const maxRows = Math.max(users.length, roles.length, perms.length, 6);
    const rowGap = 32;
    const height = Math.max(430, maxRows * rowGap + 56);
    const width = Math.max(820, container.clientWidth || 860);
    const colX = { user: 24, role: Math.round(width * 0.4), permission: Math.round(width * 0.74) };
    const boxW = 195;
    const boxH = 24;

    const svg = svgEl("svg", { width: width, height: height, viewBox: "0 0 " + width + " " + height });

    // Column headings
    svg.appendChild(svgEl("text", { x: colX.user, y: 22, fill: PALETTE.Muted, "font-size": "11", "font-weight": "700" }, "IDENTITIES (" + users.length + ")"));
    svg.appendChild(svgEl("text", { x: colX.role, y: 22, fill: PALETTE.Muted, "font-size": "11", "font-weight": "700" }, "ROLES (" + roles.length + ")"));
    svg.appendChild(svgEl("text", { x: colX.permission, y: 22, fill: PALETTE.Muted, "font-size": "11", "font-weight": "700" }, "PERMISSIONS (" + perms.length + ")"));

    const pos = {};
    function assignCoords(list, colKey) {
      const usableH = height - 48;
      const step = list.length > 1 ? Math.min(34, usableH / list.length) : 34;
      list.forEach(function (n, idx) {
        pos[n.id] = { x: colX[colKey], y: 38 + idx * step, node: n };
      });
    }
    assignCoords(users, "user");
    assignCoords(roles, "role");
    assignCoords(perms, "permission");

    const edgeEls = [];
    const nodeEls = {};

    // Draw curved edges first
    edges.forEach(function (e) {
      const s = pos[e.source];
      const t = pos[e.target];
      if (!s || !t) return;
      const x1 = s.x + boxW;
      const y1 = s.y + boxH / 2;
      const x2 = t.x;
      const y2 = t.y + boxH / 2;
      const mx = (x1 + x2) / 2;
      const d = "M " + x1 + " " + y1 + " C " + mx + " " + y1 + ", " + mx + " " + y2 + ", " + x2 + " " + y2;
      const path = svgEl("path", {
        d: d,
        fill: "none",
        stroke: e.risky ? "#C2410C" : "#C6BFB1",
        "stroke-width": e.risky ? 1.5 : 1.1,
        "stroke-opacity": e.risky ? 0.65 : 0.55,
      });
      svg.appendChild(path);
      edgeEls.push({ el: path, source: e.source, target: e.target, risky: e.risky });
    });

    function nodeColors(n) {
      if (n.type === "user") {
        if (n.risk_level === "Critical") return { bg: "#FCECEC", border: "#9E2A2B", text: "#7B1E20" };
        if (n.risk_level === "High") return { bg: "#FDF1EA", border: "#C2410C", text: "#8A2C0A" };
        if (n.risk_level === "Medium") return { bg: "#FDF6E3", border: "#B45309", text: "#7C3508" };
        return { bg: "#EBF5EE", border: "#2D6A4F", text: "#17462F" };
      }
      if (n.type === "role") {
        return n.is_privileged
          ? { bg: "#FDF1EA", border: "#C2410C", text: "#1C1B18" }
          : { bg: "#FFFFFF", border: "#A8A092", text: "#1C1B18" };
      }
      if (n.sensitivity === "Critical" || n.sensitivity === "High") {
        return { bg: "#FDF6E3", border: "#B45309", text: "#1C1B18" };
      }
      return { bg: "#FAF8F4", border: "#C6BFB1", text: "#1C1B18" };
    }

    function selectNode(selectedId) {
      const connected = new Set([selectedId]);
      // Expand one hop in both directions, plus second hop for user -> role -> perm
      edges.forEach(function (e) {
        if (e.source === selectedId) connected.add(e.target);
        if (e.target === selectedId) connected.add(e.source);
      });
      edges.forEach(function (e) {
        if (connected.has(e.source) && pos[selectedId].node.type === "user") connected.add(e.target);
        if (connected.has(e.target) && pos[selectedId].node.type === "permission") connected.add(e.source);
      });

      edgeEls.forEach(function (item) {
        const active = connected.has(item.source) && connected.has(item.target);
        item.el.setAttribute("stroke", active ? PALETTE.Pine : "#E2DDD2");
        item.el.setAttribute("stroke-width", active ? 2.2 : 0.8);
        item.el.setAttribute("stroke-opacity", active ? 0.95 : 0.25);
      });

      Object.keys(nodeEls).forEach(function (nid) {
        nodeEls[nid].setAttribute("opacity", connected.has(nid) ? "1" : "0.28");
      });

      if (detailBox && pos[selectedId]) {
        const n = pos[selectedId].node;
        if (n.type === "user") {
          appendSegments(detailBox, [
            { text: n.label, bold: true },
            { text: " (" + n.raw_id + ") · Dept: " },
            { text: n.department, bold: true },
            { text: " · Status: " },
            { text: n.status, bold: true },
            { text: " · Risk: " },
            { text: n.risk_score + " (" + n.risk_level + ")", bold: true },
          ]);
        } else if (n.type === "role") {
          appendSegments(detailBox, [
            { text: "Role " },
            { text: n.label, bold: true },
            { text: " (" + n.raw_id + ") · Privilege Tier: " },
            { text: n.privilege_level, bold: true },
            { text: " · Assigned Users: " },
            { text: String(n.assigned_user_count), bold: true },
          ]);
        } else {
          appendSegments(detailBox, [
            { text: "Permission " },
            { text: n.label, bold: true },
            { text: " · Category: " },
            { text: n.category, bold: true },
            { text: " · Sensitivity: " },
            { text: n.sensitivity, bold: true },
            { text: " · Held by " },
            { text: String(n.user_count), bold: true },
            { text: " user(s)" },
          ]);
        }
      }
    }

    Object.keys(pos).forEach(function (nid) {
      const p = pos[nid];
      const n = p.node;
      const c = nodeColors(n);
      const g = svgEl("g", { style: "cursor:pointer;" });
      g.appendChild(
        svgEl("rect", {
          x: p.x,
          y: p.y,
          width: boxW,
          height: boxH,
          rx: 5,
          fill: c.bg,
          stroke: c.border,
          "stroke-width": 1.2,
        })
      );
      const caption =
        n.type === "user"
          ? n.raw_id + " · " + n.label
          : n.type === "role"
          ? n.label
          : n.label;
      const shortCap = caption.length > 23 ? caption.slice(0, 22) + "…" : caption;
      g.appendChild(
        svgEl(
          "text",
          { x: p.x + 8, y: p.y + 15.5, fill: c.text, "font-size": "11.2", "font-weight": "500" },
          shortCap
        )
      );
      g.addEventListener("click", function () {
        selectNode(nid);
      });
      svg.appendChild(g);
      nodeEls[nid] = g;
    });

    container.appendChild(svg);
  }

  global.AccessAuditCharts = {
    renderHorizontalBars: renderHorizontalBars,
    renderRiskDonut: renderRiskDonut,
    renderAccessGraph: renderAccessGraph,
  };
})(window);
