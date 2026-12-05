/* Static dashboard. Loads window.NTA_DATA from data.js — no localhost server. */

(function () {
  const data = window.NTA_DATA || { stats: {}, sessions: [], alerts: [], flows: [] };
  const page = document.body.dataset.page;
  const root = document.getElementById("app");

  const nav = document.querySelector("nav");
  if (nav) {
    nav.querySelectorAll("a[data-nav]").forEach((link) => {
      if (link.dataset.nav === page) link.classList.add("active");
    });
  }

  function fmtTs(ts) {
    if (ts === null || ts === undefined || ts === "") return "—";
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return "—";
    const pad = (n, w = 2) => String(n).padStart(w, "0");
    return (
      d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) +
      " " + pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds()) +
      "." + pad(d.getUTCMilliseconds(), 3) + " UTC"
    );
  }

  function fmtBytes(num) {
    const n = Number(num) || 0;
    if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + " MB";
    if (n >= 1_000) return (n / 1_000).toFixed(1) + " KB";
    return Math.trunc(n) + " B";
  }

  function fmtNum(value, digits) {
    const n = Number(value);
    if (!Number.isFinite(n)) return "—";
    return n.toFixed(digits);
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([key, value]) => {
        if (value === null || value === undefined || value === false) return;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else node.setAttribute(key, value);
      });
    }
    (children || []).forEach((child) => {
      if (child === null || child === undefined) return;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    });
    return node;
  }

  function badge(kind, value) {
    return el("span", { class: "badge " + kind + "-" + value, text: value || "—" });
  }

  function endpoint(ip, port) {
    if (port === null || port === undefined) return String(ip ?? "");
    return String(ip ?? "") + ":" + port;
  }

  function empty(message) {
    return el("p", { class: "muted", text: message });
  }

  function table(headers, rows) {
    const thead = el("thead", null, [
      el("tr", null, headers.map((h) => el("th", { text: h }))),
    ]);
    const tbody = el("tbody", null, rows);
    return el("table", null, [thead, tbody]);
  }

  function metric(label, valueNode) {
    return el("div", { class: "card" }, [
      el("div", { class: "metric-label", text: label }),
      el("div", { class: "metric-value" }, [valueNode]),
    ]);
  }

  function renderOverview() {
    const stats = data.stats || {};
    const alerts = (data.alerts || []).slice(0, 10);
    const sessions = (data.sessions || []).slice(0, 5);

    const alertRows = alerts.map((a) =>
      el("tr", null, [
        el("td", { class: "mono", text: "#" + a.id }),
        el("td", { class: "mono", text: a.rule_id }),
        el("td", null, [badge("status", a.status)]),
        el("td", null, [badge("sev", a.severity)]),
        el("td", { class: "mono", text: a.src_ip }),
        el("td", { class: "mono", text: fmtNum(a.observed_value, 1) + " / " + fmtNum(a.limit_value, 1) }),
        el("td", { text: a.summary }),
        el("td", null, [el("a", { href: "alert.html?id=" + a.id, text: "Inspect" })]),
      ])
    );

    const sourceRows = (stats.top_sources || []).map((s) =>
      el("tr", null, [
        el("td", { class: "mono", text: s.ip }),
        el("td", { text: s.packets }),
        el("td", { text: fmtBytes(s.bytes) }),
      ])
    );

    const sessionRows = sessions.map((sess) =>
      el("tr", null, [
        el("td", { class: "mono", text: "#" + sess.id }),
        el("td", { text: sess.mode }),
        el("td", { class: "mono", text: sess.source }),
        el("td", null, [badge("status", sess.status)]),
        el("td", { text: sess.packets_processed }),
        el("td", {
          class: "mono",
          text: sess.gap_seconds === null || sess.gap_seconds === undefined
            ? "—"
            : fmtNum(sess.gap_seconds, 2),
        }),
      ])
    );

    root.append(
      el("h1", { text: "Overview" }),
      el("div", { class: "grid" }, [
        metric("Total Alerts (Open)", el("span", null, [
          document.createTextNode(String(stats.total_alerts ?? 0) + " "),
          el("span", { class: "muted", text: "(" + (stats.open_alerts ?? 0) + ")" }),
        ])),
        metric("Tracked Flows", document.createTextNode(String(stats.total_flows ?? 0))),
        metric("Total Packets", document.createTextNode(String(stats.total_packets ?? 0))),
        metric("Total Volume", document.createTextNode(fmtBytes(stats.total_bytes))),
      ]),
      el("div", { class: "card" }, [
        el("h2", { text: "Recent Explainable Alerts" }),
        alertRows.length
          ? table(
              ["ID", "Rule", "Status", "Severity", "Source IP", "Observed / Limit", "Summary", "Details"],
              alertRows
            )
          : empty("No alerts recorded yet."),
      ]),
      el("div", { class: "grid wide-grid" }, [
        el("div", { class: "card" }, [
          el("h2", { text: "Top Source Hosts" }),
          sourceRows.length
            ? table(["IP Address", "Packets", "Bytes"], sourceRows)
            : empty("No traffic recorded yet."),
        ]),
        el("div", { class: "card" }, [
          el("h2", { text: "Capture Sessions & Recovery" }),
          sessionRows.length
            ? table(["ID", "Mode", "Source", "Status", "Packets", "Gap (s)"], sessionRows)
            : empty("No capture sessions recorded yet."),
        ]),
      ])
    );
  }

  function select(id, label, options, selected) {
    const box = el("select", { id: id, name: id });
    options.forEach(([value, text]) => {
      const opt = el("option", { value: value, text: text });
      if (value === selected) opt.selected = true;
      box.append(opt);
    });
    return el("div", null, [el("label", { for: id, text: label }), box]);
  }

  function renderAlerts() {
    const params = new URLSearchParams(location.search);
    const ruleId = params.get("rule_id") || "";
    const status = params.get("status") || "";
    const srcIp = params.get("src_ip") || "";

    let alerts = data.alerts || [];
    if (ruleId) alerts = alerts.filter((a) => a.rule_id === ruleId);
    if (status) alerts = alerts.filter((a) => a.status === status);
    if (srcIp) alerts = alerts.filter((a) => a.src_ip === srcIp);

    const rows = alerts.map((a) =>
      el("tr", null, [
        el("td", { class: "mono" }, [el("a", { href: "alert.html?id=" + a.id, text: "#" + a.id })]),
        el("td", { class: "mono", text: a.rule_id }),
        el("td", null, [badge("status", a.status)]),
        el("td", null, [badge("sev", a.severity)]),
        el("td", { class: "mono", text: a.src_ip }),
        el("td", { class: "mono", text: a.dst_ip || "multiple" }),
        el("td", { class: "mono", text: fmtNum(a.observed_value, 1) + " / " + fmtNum(a.limit_value, 1) }),
        el("td", { class: "mono", text: a.total_packets }),
        el("td", { class: "mono", text: a.distinct_ports + "p / " + a.distinct_hosts + "h" }),
        el("td", null, [el("a", { href: "alert.html?id=" + a.id, text: a.summary })]),
      ])
    );

    const form = el("form", { method: "get", class: "filters", action: "alerts.html" }, [
      select("rule_id", "Rule", [["", "All"], ["D1", "D1"], ["D2", "D2"], ["D3", "D3"]], ruleId),
      select("status", "Status", [["", "All"], ["OPEN", "OPEN"], ["CLOSED", "CLOSED"]], status),
      el("div", null, [
        el("label", { for: "src_ip", text: "Source IP" }),
        el("input", { id: "src_ip", name: "src_ip", value: srcIp, placeholder: "e.g. 10.0.1.66" }),
      ]),
      el("div", null, [el("button", { type: "submit", text: "Filter" })]),
    ]);

    root.append(
      el("h1", { text: "Alerts" }),
      el("div", { class: "card" }, [
        form,
        rows.length
          ? table(
              ["ID", "Rule", "Status", "Severity", "Source IP", "Targets", "Observed / Limit", "Counted Pkts", "Ports / Hosts", "Summary"],
              rows
            )
          : empty("No alerts match the current filters."),
      ])
    );
  }

  function renderFlows() {
    const params = new URLSearchParams(location.search);
    const protocol = params.get("protocol") || "";
    const ip = params.get("ip") || "";
    const state = params.get("state") || "";

    let flows = data.flows || [];
    if (protocol) flows = flows.filter((f) => f.protocol === protocol);
    if (ip) flows = flows.filter((f) => f.initiator_ip === ip || f.responder_ip === ip);
    if (state) flows = flows.filter((f) => f.state === state);

    const rows = flows.map((f) => {
      const duration = Number(f.duration) || 0;
      const rate = duration > 0.001 ? f.packets_total / duration : f.packets_total;
      const proto = el("td", null, [el("strong", { text: f.protocol })]);
      if (f.service) {
        proto.append(document.createTextNode(" "));
        proto.append(badge("status", "RUNNING"));
        proto.lastChild.textContent = f.service;
      }
      return el("tr", null, [
        proto,
        el("td", { class: "mono", text: endpoint(f.initiator_ip, f.initiator_port) }),
        el("td", { class: "mono", text: endpoint(f.responder_ip, f.responder_port) }),
        el("td", { class: "mono", text: f.state }),
        el("td", { class: "mono", text: f.packets_total + " (" + f.packets_forward + "/" + f.packets_reverse + ")" }),
        el("td", { text: fmtBytes(f.bytes_total) }),
        el("td", { class: "mono", text: fmtNum(duration, 3) }),
        el("td", { class: "mono", text: fmtNum(rate, 1) }),
      ]);
    });

    const form = el("form", { method: "get", class: "filters", action: "flows.html" }, [
      select("protocol", "Protocol", [["", "All"], ["TCP", "TCP"], ["UDP", "UDP"], ["ICMP", "ICMP"], ["OTHER", "OTHER"]], protocol),
      el("div", null, [
        el("label", { for: "ip", text: "Host IP" }),
        el("input", { id: "ip", name: "ip", value: ip, placeholder: "e.g. 10.0.1.66" }),
      ]),
      select("state", "TCP State", [
        ["", "All"],
        ["SYN_SENT", "SYN_SENT"],
        ["ESTABLISHED", "ESTABLISHED"],
        ["RESET", "RESET"],
        ["CLOSED", "CLOSED"],
        ["OTHER", "OTHER"],
        ["n/a", "n/a"],
      ], state),
      el("div", null, [el("button", { type: "submit", text: "Filter" })]),
    ]);

    root.append(
      el("h1", { text: "Network Flows" }),
      el("div", { class: "card" }, [
        form,
        rows.length
          ? table(
              ["Protocol / Service", "Initiator", "Responder", "State", "Packets (Fwd/Rev)", "Bytes", "Duration (s)", "Rate (pkt/s)"],
              rows
            )
          : empty("No flows match the current filters."),
      ])
    );
  }

  function renderAlert() {
    const id = Number(new URLSearchParams(location.search).get("id"));
    const alert = (data.alerts || []).find((a) => Number(a.id) === id);
    root.append(el("p", null, [el("a", { href: "alerts.html", text: "← Back to Alerts" })]));
    if (!alert) {
      root.append(el("h1", { text: "Alert not found" }), empty("No alert with that id is in this snapshot."));
      return;
    }

    const packets = alert.evidence_packets || [];
    const packetRows = packets.map((pkt) =>
      el("tr", null, [
        el("td", { class: "mono", text: pkt.seq + 1 }),
        el("td", { class: "mono", text: fmtTs(pkt.timestamp) }),
        el("td", { text: pkt.protocol }),
        el("td", { class: "mono", text: endpoint(pkt.src_ip, pkt.src_port) }),
        el("td", { class: "mono", text: endpoint(pkt.dst_ip, pkt.dst_port) }),
        el("td", { class: "mono", text: pkt.tcp_flags || "—" }),
        el("td", { class: "mono", text: pkt.size }),
      ])
    );

    root.append(
      el("h1", { text: "Alert #" + alert.id + " · " + alert.rule_id + " (" + alert.alert_type + ")" }),
      el("div", { class: "card" }, [
        el("h2", { text: "Explanation" }),
        el("p", { class: "explanation", text: alert.explanation }),
        el("p", { class: "muted" }, [
          document.createTextNode("Status: "),
          badge("status", alert.status),
          document.createTextNode("  |  Severity: "),
          badge("sev", alert.severity),
          document.createTextNode("  |  Source: "),
          el("span", { class: "mono", text: alert.src_ip }),
          document.createTextNode("  |  Target: "),
          el("span", { class: "mono", text: alert.dst_ip || "multiple" }),
        ]),
      ]),
      el("div", { class: "grid" }, [
        metric("Observed Value", document.createTextNode(fmtNum(alert.observed_value, 1))),
        metric("Configured Limit", document.createTextNode(fmtNum(alert.limit_value, 1))),
        metric("Total Counted Packets", document.createTextNode(String(alert.total_packets))),
        metric("Distinct Ports / Hosts", document.createTextNode(alert.distinct_ports + " / " + alert.distinct_hosts)),
      ]),
      el("div", { class: "card" }, [
        el("h2", { text: "Timestamps" }),
        el("table", null, [
          el("tbody", null, [
            el("tr", null, [el("th", { text: "First Trigger (Packet Time)" }), el("td", { class: "mono", text: fmtTs(alert.timestamp) })]),
            el("tr", null, [el("th", { text: "Latest Event (Packet Time)" }), el("td", { class: "mono", text: fmtTs(alert.end_time) })]),
            el("tr", null, [el("th", { text: "Recorded (Wall Clock)" }), el("td", { class: "mono", text: fmtTs(alert.write_time) })]),
          ]),
        ]),
      ]),
      el("div", { class: "card" }, [
        el("h2", { text: "Packet Evidence (First " + packets.length + " Counted Packets)" }),
        packetRows.length
          ? table(["#", "Packet Time", "Protocol", "Source", "Destination", "TCP Flags", "Size (B)"], packetRows)
          : empty("No packet evidence rows stored for this alert."),
      ])
    );
  }

  const pages = {
    overview: renderOverview,
    alerts: renderAlerts,
    flows: renderFlows,
    alert: renderAlert,
  };

  if (!window.NTA_DATA) {
    root.append(empty("No snapshot loaded. Run python -m dashboard.publish to write dashboard/data.js, then reload."));
    return;
  }
  (pages[page] || renderOverview)();
})();
