"use strict";

/*
 * NetWatch capture intelligence deck.
 *
 * Replaces the old filesystem browser with whole-session packet insights
 * published by NetWatch in %APPDATA%\NetWatch\netops\live.json:
 *   - capture KPIs (frames, bytes, duration, rate)
 *   - protocol mix by bytes
 *   - busiest TCP/UDP flows and their owning process
 *   - protocol-level signals (DNS, TLS Client Hello, HTTP, resets, etc.)
 */

const ncFs = require("fs");
const ncPath = require("path");
const ncRemote = require("@electron/remote");

class NetOpsCapture {
    constructor(opts) {
        opts = opts || {};
        this.container = document.getElementById(opts.container || "netops_capture");
        if (!this.container) return;

        this.userData = ncRemote.app.getPath("userData");
        this.stateFile = ncPath.join(this.userData, "netops", "live.json");
        this.state = null;
        this.online = false;
        this.offlineKey = "";
        this.lastRenderKey = "";
        this.lastGoodReadAt = 0;
        this.staleMs = 4500;
        this.pollMs = 420;

        this._buildSkeleton();
        this._safeRefresh = () => {
            try { this.refresh(); }
            catch (err) { console.error("NetOpsCapture refresh error", err); }
        };
        this.bodyEl.addEventListener("click", event => {
            try {
                const row = event.target.closest(".nc-flow-row[data-nc-ip]");
                if (!row) return;
                const ip = row.getAttribute("data-nc-ip");
                if (ip && window.netops && typeof window.netops._selectIp === "function") {
                    window.netops._selectIp(ip, true);
                }
            } catch (clickError) { console.error("NetOpsCapture flow select error", clickError); }
        });
        window.addEventListener("netwatch-selection-changed", () => {
            this.lastRenderKey = "";
            this._safeRefresh();
        });
        this._safeRefresh();
        this.timer = setInterval(this._safeRefresh, this.pollMs);
        setTimeout(() => this.container.classList.add("nc-ready"), 120);
    }

    _esc(value) {
        return String(value == null ? "" : value).replace(/[&<>"']/g, ch => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
        }[ch]));
    }

    _num(value, fallback) {
        const n = Number(value);
        return Number.isFinite(n) ? n : (fallback || 0);
    }

    _fmtInt(value) {
        return String(Math.round(this._num(value))).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    }

    _fmtNum(value, digits) {
        const n = this._num(value);
        return n.toLocaleString("en-US", {
            minimumFractionDigits: digits,
            maximumFractionDigits: digits
        });
    }

    _fmtBytes(value) {
        const bytes = this._num(value);
        const abs = Math.abs(bytes);
        if (abs >= 1024 * 1024 * 1024) return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GB";
        if (abs >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + " MB";
        if (abs >= 1024) {
            const kb = bytes / 1024;
            return (kb >= 100 ? kb.toFixed(0) : kb.toFixed(1)) + " KB";
        }
        return Math.round(bytes) + " B";
    }

    _fmtRate(bytesPerSecond) {
        const rate = this._num(bytesPerSecond);
        if (rate >= 1024 * 1024 * 1024) return (rate / (1024 * 1024 * 1024)).toFixed(2) + " GB/s";
        if (rate >= 1024 * 1024) return (rate / (1024 * 1024)).toFixed(2) + " MB/s";
        if (rate >= 1024) {
            const kb = rate / 1024;
            return (kb >= 1000 ? kb.toFixed(0) : kb.toFixed(1)) + " KB/s";
        }
        return Math.round(rate) + " B/s";
    }

    _fmtDuration(value) {
        let total = Math.max(0, Math.floor(this._num(value)));
        const h = Math.floor(total / 3600);
        total -= h * 3600;
        const m = Math.floor(total / 60);
        const s = total - m * 60;
        const pad = n => (n < 10 ? "0" : "") + n;
        return pad(h) + ":" + pad(m) + ":" + pad(s);
    }

    _fmtClock(timestamp) {
        const date = new Date(this._num(timestamp));
        if (!Number.isFinite(date.getTime())) return "--:--:--";
        const pad = n => (n < 10 ? "0" : "") + n;
        return pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds());
    }

    _formatRemote(address, port) {
        const host = String(address || "");
        if (!host) return "unknown";
        const rendered = host.indexOf(":") >= 0 ? "[" + host + "]" : host;
        const p = Number(port);
        return p > 0 ? rendered + ":" + p : rendered;
    }

    _protoColor(name) {
        const p = String(name || "").toUpperCase();
        if (p === "TCP") return "#63f1ff";
        if (/TLS|SSL|QUIC|HTTPS?/.test(p)) return "#58ffb2";
        if (/^DNS$|MDNS|LLMNR|NBNS/.test(p)) return "#b69cff";
        if (/ICMP/.test(p)) return "#ffd166";
        if (p === "ARP") return "#ffa657";
        if (p === "UDP") return "#69afff";
        if (/DHCP|BOOTP/.test(p)) return "#e086ff";
        return "#8ad7e2";
    }

    _buildSkeleton() {
        this.container.innerHTML = `
            <div class="nc-shell" data-nc-state="standby">
                <header class="nc-head">
                    <div class="nc-brand">
                        <span class="nc-brand-mark">◈</span>
                        <span class="nc-brand-title">NETWATCH</span>
                        <span class="nc-brand-sep">//</span>
                        <span class="nc-brand-sub">CAPTURE INTELLIGENCE</span>
                    </div>
                    <div class="nc-head-right">
                        <span class="nc-telemetry-dot"></span>
                        <span class="nc-telemetry-text">STANDBY</span>
                        <span class="nc-telemetry-divider">◆</span>
                        <span class="nc-telemetry-meta">AWAITING NETWATCH FEED</span>
                    </div>
                </header>
                <div class="nc-body"></div>
            </div>`;
        this.shellEl = this.container.querySelector(".nc-shell");
        this.statusTextEl = this.container.querySelector(".nc-telemetry-text");
        this.metaTextEl = this.container.querySelector(".nc-telemetry-meta");
        this.bodyEl = this.container.querySelector(".nc-body");
        this._renderOffline("boot");
    }

    _readState() {
        try {
            const raw = ncFs.readFileSync(this.stateFile, "utf8");
            if (!raw) return null;
            return JSON.parse(raw.replace(/^\uFEFF/, ""));
        } catch (err) {
            if (this.state && Date.now() - this.lastGoodReadAt < 1800) return this.state;
            return null;
        }
    }

    refresh() {
        const state = this._readState();
        if (!state || state.engine !== "netwatch" || !state.active || !state.capture) {
            this._renderOffline("standby");
            return;
        }
        const age = Date.now() - this._num(state.updatedAtMs);
        if (!(age >= -1500 && age < this.staleMs)) {
            this._renderOffline(age >= this.staleMs ? "stale" : "standby");
            return;
        }

        this.lastGoodReadAt = Date.now();
        state.capture = state.capture || {};
        state.insights = state.insights || state.capture.insights || {};
        this.state = state;
        this.online = true;
        this.offlineKey = "";

        const key = [
            state.updatedAtMs, state.capture.running, state.capture.mode,
            state.capture.totalPackets, state.capture.totalBytes
        ].join("|");
        if (key !== this.lastRenderKey) {
            this.lastRenderKey = key;
            this._renderOnline(state);
        }
    }

    _renderOffline(reason) {
        const key = "offline|" + reason;
        if (this.offlineKey === key) return;
        this.offlineKey = key;
        this.online = false;
        this.state = null;
        this.lastRenderKey = "";
        const stale = reason === "stale";
        this.shellEl.setAttribute("data-nc-state", stale ? "stale" : "offline");
        this.statusTextEl.textContent = stale ? "FEED STALE" : "STANDBY";
        this.metaTextEl.textContent = stale
            ? "TELEMETRY LINK LOST · RESTART netwatch"
            : "AWAITING NETWATCH FEED";
        this.bodyEl.innerHTML = `
            <div class="nc-standby">
                <div class="nc-standby-glyph">◈</div>
                <div class="nc-standby-title">${stale ? "CAPTURE FEED STALE" : "CAPTURE STANDBY"}</div>
                <div class="nc-standby-sub">${stale
                    ? "Telemetry link lost · restart <kbd>netwatch</kbd> in the terminal above."
                    : "Run <kbd>netwatch</kbd> in the terminal above to start live packet telemetry."}</div>
                <div class="nc-standby-hint">FRAME VOLUME · TRAFFIC MIX · TOP FLOWS · PACKET SIGNALS</div>
            </div>`;
    }

    _renderOnline(state) {
        const c = state.capture || {};
        const ins = state.insights || {};
        const socket = c.mode === "socket";
        const running = c.running !== false;
        const ncState = !running ? "paused" : (socket ? "socket" : "online");
        this.shellEl.setAttribute("data-nc-state", ncState);

        if (!running) {
            this.statusTextEl.textContent = "CAPTURE PAUSED";
            this.metaTextEl.textContent = [c.interface || "—", this._fmtClock(state.updatedAtMs)].join(" · ");
        } else if (socket) {
            this.statusTextEl.textContent = "SOCKET MODE";
            this.metaTextEl.textContent = [c.interface || "—", "NO NPCAP", this._fmtClock(state.updatedAtMs)].join(" · ");
        } else {
            this.statusTextEl.textContent = "LIVE CAPTURE";
            this.metaTextEl.textContent = [
                c.interface || "—", "TSHARK " + (c.tshark || "—"), this._fmtClock(state.updatedAtMs)
            ].join(" · ");
        }

        const totalDown = this._num(c.downRate);
        const totalUp = this._num(c.upRate);
        const frameValue = socket ? "—" : this._fmtInt(c.totalPackets);
        const frameSub = socket
            ? "PACKET DECODER OFFLINE"
            : this._fmtNum(c.packetsPerSec, 1) + ' <span class="nc-k-unit">pkt/s now</span>';
        const volumeValue = socket ? "—" : this._fmtBytes(c.totalBytes);
        const volumeSub = socket
            ? "NPCAP NOT ATTACHED"
            : '<span class="nc-in">▼ ' + this._fmtBytes(c.totalInBytes) + '</span><span class="nc-out">▲ ' + this._fmtBytes(c.totalOutBytes) + '</span>';
        const sessionSub = socket
            ? this._esc(c.localIp || "local") + ' <span class="nc-k-sep">·</span> ADAPTER COUNTERS'
            : this._esc(c.localIp || "local") + ' <span class="nc-k-sep">·</span> TS ' + this._esc(c.tshark || "—");

        let html = `
            <div class="nc-kpis">
                <article class="nc-kpi nc-kpi-frames">
                    <span class="nc-k-label">CAPTURED FRAMES</span>
                    <span class="nc-k-value">${frameValue}</span>
                    <span class="nc-k-sub">${frameSub}</span>
                </article>
                <article class="nc-kpi nc-kpi-volume">
                    <span class="nc-k-label">CAPTURE VOLUME</span>
                    <span class="nc-k-value">${volumeValue}</span>
                    <span class="nc-k-sub">${volumeSub}</span>
                </article>
                <article class="nc-kpi nc-kpi-session">
                    <span class="nc-k-label">SESSION TIME</span>
                    <span class="nc-k-value">${this._fmtDuration(c.captureSeconds)}</span>
                    <span class="nc-k-sub">${sessionSub}</span>
                </article>
                <article class="nc-kpi nc-kpi-rate">
                    <span class="nc-k-label">LIVE THROUGHPUT</span>
                    <span class="nc-k-value">${this._fmtRate(totalDown + totalUp)}</span>
                    <span class="nc-k-sub"><span class="nc-in">▼ ${this._fmtRate(totalDown)}</span><span class="nc-out">▲ ${this._fmtRate(totalUp)}</span></span>
                </article>
            </div>`;

        if (socket) {
            html += `
                <div class="nc-socket-note">
                    <div class="nc-socket-glyph">◉</div>
                    <div class="nc-socket-title">SOCKET MODE · PACKET DECODER OFFLINE</div>
                    <div class="nc-socket-text">Npcap is not attached, so protocol mix, top flows and packet signals are unavailable.<br>Live adapter throughput and socket telemetry remain active.</div>
                </div>`;
        } else {
            html += `
                <div class="nc-grid">
                    <section class="nc-col nc-col-traffic">
                        <div class="nc-col-title"><span>TRAFFIC MIX</span><em>BY BYTES</em></div>
                        <div class="nc-proto-list">${this._renderProtocols(ins, c)}</div>
                    </section>
                    <section class="nc-col nc-col-flows">
                        <div class="nc-col-title"><span>TOP CONVERSATIONS</span><em>BY VOLUME</em></div>
                        <div class="nc-flow-list">${this._renderFlows(ins, c)}</div>
                    </section>
                    <section class="nc-col nc-col-signals">
                        <div class="nc-col-title"><span>PACKET SIGNALS</span><em>THIS SESSION</em></div>
                        ${this._renderSignals(ins)}
                    </section>
                </div>
                <div class="nc-readout">${this._buildReadout(c, ins)}</div>`;
        }
        this.bodyEl.innerHTML = html;
    }

    _renderProtocols(ins, c) {
        const protocols = Array.isArray(ins.protocols)
            ? ins.protocols.filter(p => p && p.name).slice()
            : [];
        if (!protocols.length) {
            return '<div class="nc-empty">NO DECODED PROTOCOLS YET<br><span>Waiting for the first captured frames.</span></div>';
        }
        protocols.sort((a, b) => {
            const delta = this._num(b.bytes) - this._num(a.bytes);
            return delta !== 0 ? delta : this._num(b.count) - this._num(a.count);
        });
        const sumBytes = protocols.reduce((sum, p) => sum + this._num(p.bytes), 0);
        const denom = Math.max(1, this._num(c.totalBytes), sumBytes);
        const top = protocols.slice(0, 8);
        return top.map(p => {
            const name = String(p.name);
            const bytes = this._num(p.bytes);
            const count = this._num(p.count);
            const pct = bytes > 0 ? Math.min(100, (bytes / denom) * 100) : 0;
            const color = this._protoColor(name);
            const width = pct > 0 ? Math.max(1.5, pct) : 0;
            const pctText = pct >= 10 ? pct.toFixed(0) : pct.toFixed(1);
            const title = name + " · " + this._fmtBytes(bytes) + " · " + this._fmtInt(count) + " frames · " + pct.toFixed(1) + "%";
            return `
                <div class="nc-proto-row" title="${this._esc(title)}">
                    <span class="nc-proto-dot" style="background:${color};box-shadow:0 0 5px ${color};"></span>
                    <span class="nc-proto-name">${this._esc(name)}</span>
                    <span class="nc-proto-bar"><i style="width:${width.toFixed(1)}%;background:${color};"></i></span>
                    <span class="nc-proto-size">${this._fmtBytes(bytes)}</span>
                    <span class="nc-proto-pct">${pctText}%</span>
                </div>`;
        }).join("");
    }

    _renderFlows(ins, c) {
        const flows = Array.isArray(ins.topFlows)
            ? ins.topFlows.filter(f => f).slice()
            : [];
        if (!flows.length) {
            return '<div class="nc-empty">NO TRANSPORT FLOWS YET<br><span>TCP and UDP conversations will appear here.</span></div>';
        }
        flows.sort((a, b) => {
            const ta = this._num(a.total, this._num(a.sent) + this._num(a.recv));
            const tb = this._num(b.total, this._num(b.sent) + this._num(b.recv));
            return tb - ta;
        });
        const top = flows.slice(0, 6);
        const maxTotal = Math.max(1, this._num(top[0].total, this._num(top[0].sent) + this._num(top[0].recv)));
        const selectedIp = String((window.netops && window.netops.selectedIp) || (c && c.selectedIp) || "").toLowerCase();
        return top.map((f, index) => {
            const total = this._num(f.total, this._num(f.sent) + this._num(f.recv));
            const proc = f.process && f.process !== "unknown" ? String(f.process) : "unresolved";
            const proto = String(f.protocol || "IP");
            const remote = this._formatRemote(f.remoteAddress, f.remotePort);
            const path = ":" + Math.round(this._num(f.localPort)) + " → " + remote;
            const width = Math.max(2, (total / maxTotal) * 100);
            const flowIp = String(f.remoteAddress || "");
            const selected = !!flowIp && selectedIp === flowIp.toLowerCase();
            const title = proc + " · " + proto + " " + path
                + " · " + this._fmtBytes(total) + " (" + this._fmtInt(f.packets) + " frames)";
            return `
                <div class="nc-flow-row${selected ? " is-selected" : ""}" title="${this._esc(title)}" data-nc-ip="${this._esc(flowIp)}" role="button" aria-label="Select endpoint ${this._esc(flowIp)}">
                    <span class="nc-flow-rank">${String(index + 1).padStart(2, "0")}</span>
                    <span class="nc-flow-main">
                        <span class="nc-flow-line">
                            <span class="nc-flow-proc">${this._esc(proc)}</span>
                            <span class="nc-flow-bytes">${this._fmtBytes(total)}</span>
                        </span>
                        <span class="nc-flow-path"><span class="nc-flow-proto">${this._esc(proto)}</span>${this._esc(path)}</span>
                        <span class="nc-flow-meter"><i style="width:${width.toFixed(1)}%"></i></span>
                    </span>
                </div>`;
        }).join("");
    }

    _renderSignals(ins) {
        const counts = ins.signalCounts || {};
        const defs = [
            { key: "dns", label: "DNS QUERIES", cls: "dns" },
            { key: "tlsHello", label: "TLS HELLOS", cls: "tls" },
            { key: "httpReq", label: "HTTP REQUESTS", cls: "http" },
            { key: "tcpReset", label: "TCP RESETS", cls: "rst" },
            { key: "tcpRetry", label: "RETRANSMITS", cls: "retry" },
            { key: "icmpErrors", label: "ICMP ERRORS", cls: "icmp" }
        ];
        const tiles = defs.map(d => {
            const count = this._num(counts[d.key]);
            return `
                <div class="nc-sig nc-sig-${d.cls}">
                    <span class="nc-sig-label">${d.label}</span>
                    <span class="nc-sig-value${count === 0 ? " is-zero" : ""}">${this._fmtInt(count)}</span>
                </div>`;
        }).join("");

        const events = Array.isArray(ins.signals) ? ins.signals.slice(-4).reverse() : [];
        let feed;
        if (!events.length) {
            feed = '<div class="nc-feed-empty">No notable events yet. DNS queries, TLS handshakes, HTTP requests, resets and retransmits appear here.</div>';
        } else {
            feed = events.map(ev => {
                const kind = String(ev && ev.kind || "EVT");
                const detail = String(ev && ev.detail || "");
                const time = String(ev && ev.time || "--:--:--").slice(0, 8);
                const cls = kind.toLowerCase().replace(/[^a-z]/g, "") || "other";
                return `
                    <div class="nc-event" title="${this._esc(kind + " · " + detail)}">
                        <span class="nc-event-time">${this._esc(time)}</span>
                        <span class="nc-event-kind nc-kind-${this._esc(cls)}">${this._esc(kind)}</span>
                        <span class="nc-event-detail">${this._esc(detail)}</span>
                    </div>`;
            }).join("");
        }
        return '<div class="nc-signal-grid">' + tiles + '</div>'
            + '<div class="nc-feed-head">RECENT HIGHLIGHTS</div><div class="nc-feed">' + feed + '</div>';
    }

    _buildReadout(c, ins) {
        const protocols = Array.isArray(ins.protocols) ? ins.protocols.slice() : [];
        const flows = Array.isArray(ins.topFlows) ? ins.topFlows.slice() : [];
        const counts = ins.signalCounts || {};
        protocols.sort((a, b) => this._num(b.bytes) - this._num(a.bytes));
        flows.sort((a, b) => this._num(b.total) - this._num(a.total));
        const parts = [];
        if (protocols.length) {
            const p = protocols[0];
            const denom = Math.max(1, this._num(c.totalBytes));
            const pct = Math.min(100, (this._num(p.bytes) / denom) * 100);
            parts.push(String(p.name) + " carries " + pct.toFixed(0) + "% of captured bytes");
        }
        if (flows.length) {
            const f = flows[0];
            const proc = f.process && f.process !== "unknown" ? String(f.process) : "unresolved";
            parts.push("busiest " + proc + " → " + this._formatRemote(f.remoteAddress, f.remotePort) + " (" + this._fmtBytes(f.total) + ")");
        }
        const reset = this._num(counts.tcpReset);
        const retry = this._num(counts.tcpRetry);
        const icmp = this._num(counts.icmpErrors);
        if (reset + retry + icmp > 0) {
            parts.push(reset + " resets / " + retry + " retransmits / " + icmp + " ICMP errors");
        }
        if (!parts.length) parts.push("Waiting for decoded traffic");
        return '<span class="nc-readout-label">QUICK READ</span><span class="nc-readout-text">'
            + this._esc(parts.join("  ·  ")) + '</span>';
    }
}

module.exports = { NetOpsCapture };
