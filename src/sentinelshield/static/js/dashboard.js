(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var REFRESH_MS = 3000;
  var timerId = null;

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeCell(text, className, isCode) {
    var td = document.createElement("td");
    if (className) {
      td.className = className;
    }
    if (isCode) {
      var code = document.createElement("code");
      code.textContent = text;
      td.appendChild(code);
    } else {
      td.textContent = text;
    }
    return td;
  }

  function makePillCell(text, pillClass) {
    var td = document.createElement("td");
    var span = document.createElement("span");
    span.className = "pill " + pillClass;
    span.textContent = text;
    td.appendChild(span);
    return td;
  }

  function createSvgEl(tag, attrs) {
    var el = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs).forEach(function (k) {
      el.setAttribute(k, String(attrs[k]));
    });
    return el;
  }

  function renderCategoryChart(categoryCounts) {
    var container = document.getElementById("category-chart");
    if (!container) {
      return;
    }
    clearNode(container);

    var entries = Object.keys(categoryCounts || {}).map(function (k) {
      return [k, Number(categoryCounts[k] || 0)];
    }).filter(function (pair) {
      return pair[1] > 0;
    }).sort(function (a, b) {
      return b[1] - a[1];
    });

    if (entries.length === 0) {
      var empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No attack categories recorded in the active window.";
      container.appendChild(empty);
      return;
    }

    var maxVal = entries.reduce(function (m, pair) {
      return Math.max(m, pair[1]);
    }, 1);
    var width = 540;
    var rowHeight = 32;
    var height = Math.max(120, entries.length * rowHeight + 24);
    var labelWidth = 175;
    var barMaxWidth = 290;

    var svg = createSvgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      class: "chart-svg",
      role: "img",
      "aria-label": "Attack category distribution chart"
    });

    entries.forEach(function (pair, idx) {
      var cat = pair[0];
      var val = pair[1];
      var y = 14 + idx * rowHeight;
      var barW = Math.max(4, Math.round((val / maxVal) * barMaxWidth));
      var color = cat === "RATE_LIMIT" || cat === "BRUTE_FORCE" || cat === "AUTOMATED_SCANNING"
        ? "#f59e0b"
        : "#ef4444";

      var label = createSvgEl("text", {
        x: 6,
        y: y + 16,
        fill: "#e2e8f0",
        "font-size": 12
      });
      label.textContent = cat;
      svg.appendChild(label);

      svg.appendChild(createSvgEl("rect", {
        x: labelWidth,
        y: y + 3,
        width: barMaxWidth,
        height: 18,
        rx: 4,
        fill: "#0b1220"
      }));

      svg.appendChild(createSvgEl("rect", {
        x: labelWidth,
        y: y + 3,
        width: barW,
        height: 18,
        rx: 4,
        fill: color
      }));

      var valText = createSvgEl("text", {
        x: labelWidth + barMaxWidth + 10,
        y: y + 16,
        fill: "#f8fafc",
        "font-size": 12,
        "font-weight": "bold"
      });
      valText.textContent = String(val);
      svg.appendChild(valText);
    });

    container.appendChild(svg);
  }

  function renderTrendChart(trafficTrend) {
    var container = document.getElementById("trend-chart");
    if (!container) {
      return;
    }
    clearNode(container);

    var series = Array.isArray(trafficTrend) ? trafficTrend : [];
    if (series.length === 0) {
      var empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No traffic trend buckets recorded yet.";
      container.appendChild(empty);
      return;
    }

    var width = 540;
    var height = 210;
    var padLeft = 40;
    var padRight = 18;
    var padTop = 20;
    var padBottom = 38;
    var plotW = width - padLeft - padRight;
    var plotH = height - padTop - padBottom;

    var maxTotal = series.reduce(function (m, b) {
      return Math.max(m, Number(b.total || 0));
    }, 1);

    var svg = createSvgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      class: "chart-svg",
      role: "img",
      "aria-label": "Traffic and block trend chart"
    });

    svg.appendChild(createSvgEl("line", {
      x1: padLeft,
      y1: padTop + plotH,
      x2: width - padRight,
      y2: padTop + plotH,
      stroke: "#334155",
      "stroke-width": 1
    }));

    var slotW = plotW / Math.max(series.length, 1);
    var barW = Math.max(8, Math.min(36, slotW * 0.55));

    series.forEach(function (bucket, idx) {
      var total = Number(bucket.total || 0);
      var allowed = Number(bucket.allowed || 0);
      var blocked = Number(bucket.blocked || 0);
      var malicious = Number(bucket.malicious || 0);
      var cx = padLeft + idx * slotW + (slotW - barW) / 2;

      var allowedH = Math.round((allowed / maxTotal) * plotH);
      var blockedH = Math.round((blocked / maxTotal) * plotH);

      if (allowedH > 0) {
        svg.appendChild(createSvgEl("rect", {
          x: cx,
          y: padTop + plotH - allowedH - blockedH,
          width: barW,
          height: allowedH,
          fill: "#22c55e"
        }));
      }
      if (blockedH > 0) {
        svg.appendChild(createSvgEl("rect", {
          x: cx,
          y: padTop + plotH - blockedH,
          width: barW,
          height: blockedH,
          fill: malicious > 0 ? "#ef4444" : "#f59e0b"
        }));
      }

      var labelStr = String(bucket.bucket || "").slice(11, 16) || String(idx + 1);
      var lbl = createSvgEl("text", {
        x: cx + barW / 2,
        y: height - 14,
        fill: "#94a3b8",
        "font-size": 10,
        "text-anchor": "middle"
      });
      lbl.textContent = labelStr;
      svg.appendChild(lbl);

      var title = createSvgEl("title", {});
      title.textContent = bucket.bucket + ": total=" + total + ", allowed=" + allowed + ", blocked=" + blocked + ", malicious=" + malicious;
      svg.appendChild(title);
    });

    var legend = createSvgEl("text", {
      x: padLeft,
      y: 13,
      fill: "#94a3b8",
      "font-size": 11
    });
    legend.textContent = "Green: allowed | Red: blocked/malicious (max=" + maxTotal + ")";
    svg.appendChild(legend);

    container.appendChild(svg);
  }

  function renderSurfaceCounts(surfaceCounts) {
    var container = document.getElementById("surface-chart");
    if (!container) {
      return;
    }
    clearNode(container);

    var keys = Object.keys(surfaceCounts || {});
    if (keys.length === 0) {
      var empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "No inspection surface matches recorded yet.";
      container.appendChild(empty);
      return;
    }

    keys.forEach(function (surface) {
      var span = document.createElement("span");
      span.className = "pill pill-neutral";
      span.textContent = surface + ": " + String(surfaceCounts[surface]);
      container.appendChild(span);
    });
  }

  function renderKpis(stats) {
    var map = {
      "kpi-total-requests": stats.total_requests,
      "kpi-allowed-requests": stats.allowed_requests,
      "kpi-blocked-requests": stats.blocked_requests,
      "kpi-malicious-requests": stats.malicious_requests,
      "kpi-suspicious-requests": stats.suspicious_requests,
      "kpi-flagged-ips": stats.flagged_ips_count,
      "kpi-active-alerts": stats.active_alerts_count
    };
    Object.keys(map).forEach(function (id) {
      var el = document.getElementById(id);
      if (el) {
        el.textContent = String(map[id] != null ? map[id] : 0);
      }
    });
    renderCategoryChart(stats.category_counts || {});
    renderTrendChart(stats.traffic_trend || []);
    renderSurfaceCounts(stats.surface_counts || {});
  }

  function renderFlaggedIps(items) {
    var tbody = document.getElementById("flagged-ips-tbody");
    if (!tbody) {
      return;
    }
    clearNode(tbody);

    if (!items || items.length === 0) {
      var trEmpty = document.createElement("tr");
      var tdEmpty = document.createElement("td");
      tdEmpty.colSpan = 6;
      tdEmpty.className = "empty-state";
      tdEmpty.textContent = "No flagged IPs currently active.";
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    items.forEach(function (ip) {
      var tr = document.createElement("tr");
      tr.appendChild(makeCell(String(ip.source_ip || ""), "", true));
      tr.appendChild(makePillCell(String(ip.status || ""), "pill-block"));
      tr.appendChild(makeCell(String(ip.violation_count != null ? ip.violation_count : 0)));
      tr.appendChild(makeCell(String(ip.total_requests != null ? ip.total_requests : 0)));
      tr.appendChild(makeCell(Array.isArray(ip.reasons) ? ip.reasons.join(", ") : ""));
      tr.appendChild(makeCell(ip.expires_at ? String(ip.expires_at) : "permanent"));
      tbody.appendChild(tr);
    });
  }

  function renderAlerts(items) {
    var tbody = document.getElementById("alerts-tbody");
    if (!tbody) {
      return;
    }
    clearNode(tbody);

    if (!items || items.length === 0) {
      var trEmpty = document.createElement("tr");
      var tdEmpty = document.createElement("td");
      tdEmpty.colSpan = 6;
      tdEmpty.className = "empty-state";
      tdEmpty.textContent = "No security alerts emitted yet.";
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    items.forEach(function (al) {
      var tr = document.createElement("tr");
      tr.appendChild(makeCell(String(al.timestamp || "")));
      var sevClass = al.severity === "critical" || al.severity === "high" ? "pill-block" : "pill-warn";
      tr.appendChild(makePillCell(String(al.severity || ""), sevClass));
      tr.appendChild(makeCell(String(al.category || "")));
      tr.appendChild(makeCell(String(al.decision || "")));
      tr.appendChild(makeCell(String(al.source_ip || ""), "", true));
      tr.appendChild(makeCell(String(al.message || "")));
      tbody.appendChild(tr);
    });
  }

  function renderEvents(items) {
    var tbody = document.getElementById("events-tbody");
    if (!tbody) {
      return;
    }
    clearNode(tbody);

    if (!items || items.length === 0) {
      var trEmpty = document.createElement("tr");
      var tdEmpty = document.createElement("td");
      tdEmpty.colSpan = 9;
      tdEmpty.className = "empty-state";
      tdEmpty.textContent = "No security events recorded yet.";
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }

    items.forEach(function (ev) {
      var tr = document.createElement("tr");
      tr.appendChild(makeCell(String(ev.timestamp || "")));
      tr.appendChild(makeCell(String(ev.source_ip || ""), "", true));
      tr.appendChild(makeCell(String(ev.method || "") + " " + String(ev.path || ""), "", true));
      tr.appendChild(makeCell(String(ev.classification || "")));
      tr.appendChild(makeCell(String(ev.detection_category || "")));
      tr.appendChild(makeCell(String(ev.matched_surface || "")));
      var decClass = ev.decision === "block" ? "pill-block" : "pill-allow";
      tr.appendChild(makePillCell(String(ev.decision || ""), decClass));
      tr.appendChild(makeCell(String(ev.status_code != null ? ev.status_code : "")));
      tr.appendChild(makeCell(String(ev.evidence || "-"), "evidence-cell"));
      tbody.appendChild(tr);
    });
  }

  async function refreshAll() {
    var decisionSel = document.getElementById("filter-decision");
    var categorySel = document.getElementById("filter-category");
    var eventParams = new URLSearchParams({ limit: "100" });
    if (decisionSel && decisionSel.value) {
      eventParams.set("decision", decisionSel.value);
    }
    if (categorySel && categorySel.value) {
      eventParams.set("category", categorySel.value);
    }

    try {
      var responses = await Promise.all([
        fetch("/api/stats"),
        fetch("/api/events?" + eventParams.toString()),
        fetch("/api/alerts?limit=50"),
        fetch("/api/flagged-ips")
      ]);

      if (responses[0].ok) {
        renderKpis(await responses[0].json());
      }
      if (responses[1].ok) {
        var eventsData = await responses[1].json();
        renderEvents(eventsData.events || []);
      }
      if (responses[2].ok) {
        var alertsData = await responses[2].json();
        renderAlerts(alertsData.alerts || []);
      }
      if (responses[3].ok) {
        var flaggedData = await responses[3].json();
        renderFlaggedIps(flaggedData.flagged_ips || []);
      }

      var updatedEl = document.getElementById("last-updated");
      if (updatedEl) {
        updatedEl.textContent = "Updated: " + new Date().toLocaleTimeString();
      }
    } catch (_err) {
      // Preserve existing dashboard state if a background poll fails transiently.
    }
  }

  function startPolling() {
    if (timerId !== null) {
      clearInterval(timerId);
    }
    timerId = setInterval(refreshAll, REFRESH_MS);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var toggle = document.getElementById("auto-refresh-toggle");
    var refreshBtn = document.getElementById("refresh-now-btn");
    var decisionSel = document.getElementById("filter-decision");
    var categorySel = document.getElementById("filter-category");

    if (refreshBtn) {
      refreshBtn.addEventListener("click", refreshAll);
    }
    if (decisionSel) {
      decisionSel.addEventListener("change", refreshAll);
    }
    if (categorySel) {
      categorySel.addEventListener("change", refreshAll);
    }
    if (toggle) {
      toggle.addEventListener("change", function () {
        if (toggle.checked) {
          startPolling();
        } else if (timerId !== null) {
          clearInterval(timerId);
          timerId = null;
        }
      });
    }

    refreshAll();
    startPolling();
  });
})();
