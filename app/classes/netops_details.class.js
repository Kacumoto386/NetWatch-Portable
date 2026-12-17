"use strict";

/*
 * NetWatch IP Intelligence deck for NetWatch.
 *
 * Replaces the on-screen keyboard area with a live, clickable endpoint
 * inspector. NetWatch (Watch-Network.ps1) publishes a compact state file to
 * %APPDATA%\NetWatch\netops\live.json; this renderer-only class polls it and
 * writes the selected IP to selection.json so the terminal HUD follows clicks.
 */

const nwFs = require("fs");
const nwPath = require("path");
const nwDns = require("dns");
const nwChildProcess = require("child_process");
const nwRemote = require("@electron/remote");

class NetOpsDetails {
    constructor(opts) {
        opts = opts || {};
        this.container = document.getElementById(opts.container || "netops_panel");
        if (!this.container) return;

        this.userData = nwRemote.app.getPath("userData");
        this.stateDir = nwPath.join(this.userData, "netops");
        this.stateFile = nwPath.join(this.stateDir, "live.json");
        this.selectionFile = nwPath.join(this.stateDir, "selection.json");
        try { nwFs.mkdirSync(this.stateDir, { recursive: true }); } catch (e) {}

        this.state = null;
        this.online = false;
        this.offlineKey = "";
        this.selectedIp = null;
        this.lastSelected = null;
        this.localPending = null;
        this.lastRenderKey = "";
        this.lastGoodReadAt = 0;
        this.dnsCache = {};
        this.flash = null;
        this.pollMs = 320;
        this.staleMs = 4500;

        this._buildSkeleton();
        this._bindEvents();
        this._safeRefresh = () => {
            try { this.refresh(); }
            catch (refreshError) { console.error("NetOpsDetails refresh error", refreshError); }
        };
        this._safeRefresh();
        this.timer = setInterval(this._safeRefresh, this.pollMs);
        setTimeout(() => this.container.classList.add("nw-ready"), 120);
    }

    _esc(value) {
        return String(value == null ? "" : value).replace(/[&<>"']/g, ch => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
        }[ch]));
    }

    _buildSkeleton() {
        this.container.innerHTML = `
            <div class="nw-shell" data-nw-state="standby">
                <header class="nw-head">
                    <div class="nw-brand">
                        <span class="nw-brand-mark">◈</span>
                        <span class="nw-brand-title">NETWATCH</span>
                        <span class="nw-brand-sep">//</span>
                        <span class="nw-brand-sub">IP INTELLIGENCE DECK</span>
                    </div>
                    <div class="nw-head-right">
                        <span class="nw-telemetry-dot"></span>
                        <span class="nw-telemetry-text">STANDBY</span>
                        <span class="nw-telemetry-divider">◆</span>
                        <span class="nw-telemetry-meta">AWAITING NETWATCH FEED</span>
                    </div>
                </header>
                <div class="nw-main">
                    <aside class="nw-list-pane">
                        <div class="nw-pane-title"><span>ACTIVE ENDPOINTS</span><span class="nw-count-badge">00</span></div>
                        <div class="nw-endpoint-list"></div>
                    </aside>
                    <section class="nw-detail-pane"></section>
                </div>
            </div>`;
        this.shellEl = this.container.querySelector(".nw-shell");
        this.telemetryTextEl = this.container.querySelector(".nw-telemetry-text");
        this.telemetryMetaEl = this.container.querySelector(".nw-telemetry-meta");
        this.countEl = this.container.querySelector(".nw-count-badge");
        this.listEl = this.container.querySelector(".nw-endpoint-list");
        this.detailEl = this.container.querySelector(".nw-detail-pane");
        this._renderOffline("boot");
    }

    _bindEvents() {
        this.listEl.addEventListener("click", event => {
            try {
                const item = event.target.closest(".nw-host");
                if (!item) return;
                const ip = item.getAttribute("data-ip");
                if (ip) this._selectIp(ip, true);
            } catch (clickError) { console.error("NetOpsDetails select error", clickError); }
        });
        this.detailEl.addEventListener("click", event => {
            try {
                const button = event.target.closest('button[data-nw-action="wireshark"]');
                if (!button || !this.state) return;
                const ip = button.getAttribute("data-ip");
                if (ip) this._launchWireshark(ip);
            } catch (clickError) { console.error("NetOpsDetails Wireshark error", clickError); }
        });
    }

    _writeSelection(ip, markPending) {
        if (!ip) return;
        if (markPending) this.localPending = { ip: ip, until: Date.now() + 1600 };
        try {
            const tmp = this.selectionFile + ".ui.tmp";
            nwFs.writeFileSync(tmp, JSON.stringify({ ip: ip, source: "netops-details", updatedAtMs: Date.now() }), "utf8");
            try {
                nwFs.renameSync(tmp, this.selectionFile);
            } catch (renameError) {
                try { nwFs.copyFileSync(tmp, this.selectionFile); } catch (copyError) {}
                try { nwFs.unlinkSync(tmp); } catch (unlinkError) {}
            }
        } catch (e) {}
    }

    _selectIp(ip, userInitiated) {
        if (!ip || !this.state) return;
        if (!this.state.hosts.some(h => h.ip === ip)) return;
        this.selectedIp = ip;
        this.lastRenderKey = "";
        this._writeSelection(ip, userInitiated);
        if (userInitiated) this._setFlash("TARGET ACQUIRED · " + ip + " · terminal HUD locked");
        this._render();
        try {
            window.dispatchEvent(new CustomEvent("netwatch-selection-changed", { detail: { ip: ip } }));
        } catch (e) {}
    }

    _setFlash(message) {
        this.flash = { text: message, until: Date.now() + 4200 };
        this.lastRenderKey = "";
    }

    _readState() {
        try {
            const raw = nwFs.readFileSync(this.stateFile, "utf8");
            if (!raw || raw.charCodeAt(0) === 0xFEFF) {
                return JSON.parse(raw.replace(/^\uFEFF/, ""));
            }
            return JSON.parse(raw);
        } catch (e) {
            if (this.state && Date.now() - this.lastGoodReadAt < 1800) return this.state;
            return null;
        }
    }

    refresh() {
        if (this.flash && Date.now() > this.flash.until) {
            this.flash = null;
            this.lastRenderKey = "";
        }
        const state = this._readState();
        if (!state || state.engine !== "netwatch" || !state.active || !state.capture) {
            this._renderOffline("standby");
            return;
        }
        const age = Date.now() - Number(state.updatedAtMs || 0);
        if (!(age >= -1500 && age < this.staleMs)) {
            this._renderOffline(age >= this.staleMs ? "stale" : "standby");
            return;
        }
        this.lastGoodReadAt = Date.now();
        state.hosts = Array.isArray(state.hosts) ? state.hosts : (state.hosts ? [state.hosts] : []);
        state.connections = Array.isArray(state.connections) ? state.connections : (state.connections ? [state.connections] : []);
        state.hosts.sort((a, b) => {
            const delta = Number(b.score || 0) - Number(a.score || 0);
            return delta !== 0 ? delta : String(a.ip).localeCompare(String(b.ip));
        });
        state.hosts.forEach(h => {
            h.processes = Array.isArray(h.processes) ? h.processes : (h.processes ? [h.processes] : []);
            h.protocols = Array.isArray(h.protocols) ? h.protocols : [];
            h.ports = Array.isArray(h.ports) ? h.ports : [];
            h.spark = Array.isArray(h.spark) ? h.spark : [];
        });
        this.state = state;
        this.online = true;
        this._syncSelection();
        this._ensureDns(this.selectedIp);

        const dnsEntry = this.dnsCache[this.selectedIp];
        const flashText = this.flash ? this.flash.text : "";
        const renderKey = [
            state.updatedAtMs, this.selectedIp, dnsEntry ? dnsEntry.status + ":" + (dnsEntry.name || "") : "", flashText
        ].join("|");
        if (renderKey !== this.lastRenderKey) {
            this.lastRenderKey = renderKey;
            this._render();
        }
    }

    _syncSelection() {
        const hosts = this.state.hosts;
        const previous = this.selectedIp;
        const feedSel = String(this.state.capture.selectedIp || "");
        const feedValid = hosts.some(h => h.ip === feedSel);
        const pending = this.localPending;
        if (pending && Date.now() > pending.until) {
            this.localPending = null;
        } else if (pending && pending.ip === this.selectedIp) {
            if (feedSel === this.selectedIp) this.localPending = null;
        } else if (feedValid && feedSel !== this.selectedIp) {
            this.selectedIp = feedSel;
        }
        if (!this.selectedIp || !hosts.some(h => h.ip === this.selectedIp)) {
            this.selectedIp = feedValid ? feedSel : (hosts.length ? hosts[0].ip : null);
            if (this.selectedIp) this._writeSelection(this.selectedIp, false);
        }
        if (this.selectedIp && this.selectedIp !== previous) {
            try {
                window.dispatchEvent(new CustomEvent("netwatch-selection-changed", { detail: { ip: this.selectedIp } }));
            } catch (e) {}
        }
    }

    _ensureDns(ip) {
        if (!ip) return;
        const cached = this.dnsCache[ip];
        if (cached) {
            if (cached.status === "pending") return;
            // A successful PTR can stay cached for 10 minutes. A failed lookup
            // may just be an early-boot DNS hiccup, so retry it periodically.
            const ttl = cached.status === "ok" ? 600000 : 10000;
            if (Date.now() - cached.at < ttl) return;
        }
        this.dnsCache[ip] = { status: "pending", at: Date.now() };
        let finished = false;
        const finish = entry => {
            if (finished) return;
            finished = true;
            this.dnsCache[ip] = Object.assign({ at: Date.now() }, entry);
            if (this.selectedIp === ip) this.lastRenderKey = "";
        };
        const timer = setTimeout(() => finish({ status: "none" }), 5000);
        try {
            nwDns.reverse(ip, (err, hostnames) => {
                clearTimeout(timer);
                if (err || !hostnames || !hostnames.length) finish({ status: "none" });
                else finish({ status: "ok", name: String(hostnames[0]).replace(/\.$/, "") });
            });
        } catch (e) {
            clearTimeout(timer);
            finish({ status: "none" });
        }
    }

    _renderOffline(reason) {
        if (!this.online && this.offlineKey === reason) return;
        this.online = false;
        this.state = null;
        this.offlineKey = reason;
        this.selectedIp = null;
        this.lastSelected = null;
        this.localPending = null;
        this.lastRenderKey = "";
        this.shellEl.setAttribute("data-nw-state", "offline");
        this.telemetryTextEl.textContent = reason === "stale" ? "FEED STALE" : "STANDBY";
        this.telemetryMetaEl.textContent = reason === "stale" ? "TELEMETRY LINK LOST · RESTART netwatch" : "AWAITING NETWATCH FEED";
        this.countEl.textContent = "00";
        this.listEl.innerHTML = `
            <div class="nw-list-placeholder">
                <div class="nw-skeleton-row"></div>
                <div class="nw-skeleton-row"></div>
                <div class="nw-skeleton-row"></div>
                <div class="nw-skeleton-row"></div>
                <div class="nw-skeleton-row"></div>
                <span>◇ AWAITING TELEMETRY LINK</span>
            </div>`;
        const lead = reason === "stale" ? "FEED INTERRUPTED" : "TELEMETRY STANDBY";
        const sub = reason === "stale"
            ? "The live link expired. Run <kbd>netwatch</kbd> again in the terminal above to restore the IP intelligence deck."
            : "Run <kbd>netwatch</kbd> in the terminal above, then click any active IP here to inspect its traffic, processes, services and live sockets.";
        this.detailEl.innerHTML = `
            <div class="nw-standby">
                <div class="nw-standby-glyph">◈</div>
                <div class="nw-standby-title">${lead}</div>
                <div class="nw-standby-sub">${sub}</div>
                <div class="nw-standby-hint">SELECT ENDPOINT → TRACE PROCESS · TRAFFIC · PROTOCOLS · SERVICES</div>
            </div>`;
    }

    _fmtRate(bytesPerSec) {
        const v = Math.max(0, Number(bytesPerSec) || 0);
        if (v >= 1073741824) return (v / 1073741824).toFixed(2) + " GB/s";
        if (v >= 1048576) return (v / 1048576).toFixed(2) + " MB/s";
        if (v >= 1024) return (v / 1024).toFixed(1) + " KB/s";
        return Math.round(v) + " B/s";
    }

    _fmtRateShort(bytesPerSec) {
        const v = Math.max(0, Number(bytesPerSec) || 0);
        if (v >= 1073741824) return (v / 1073741824).toFixed(1) + "G/s";
        if (v >= 1048576) return (v / 1048576).toFixed(1) + "M/s";
        if (v >= 1024) return (v / 1024).toFixed(v >= 102400 ? 0 : 1) + "K/s";
        return Math.round(v) + "B/s";
    }

    _fmtBytes(bytes) {
        const v = Math.max(0, Number(bytes) || 0);
        if (v >= 1073741824) return (v / 1073741824).toFixed(2) + " GB";
        if (v >= 1048576) return (v / 1048576).toFixed(v >= 104857600 ? 1 : 2) + " MB";
        if (v >= 1024) return (v / 1024).toFixed(v >= 102400 ? 0 : 1) + " KB";
        return Math.round(v) + " B";
    }

    _fmtCount(n) {
        return Math.round(Number(n) || 0).toLocaleString("en-US");
    }

    _fmtAge(ms) {
        const v = Math.max(0, Number(ms) || 0);
        if (v < 1000) return Math.round(v) + "ms";
        if (v < 60000) return (v / 1000).toFixed(1) + "s";
        const sec = Math.floor(v / 1000);
        return String(Math.floor(sec / 60)).padStart(2, "0") + ":" + String(sec % 60).padStart(2, "0");
    }

    _fmtClock(ms) {
        const d = new Date(Number(ms) || Date.now());
        return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0") + ":" + String(d.getSeconds()).padStart(2, "0");
    }

    _protoColor(name) {
        const p = String(name || "").toUpperCase();
        if (p === "TCP") return "#63f1ff";
        if (/TLS|SSL|QUIC|HTTP|HTTPS/.test(p)) return "#58ffb2";
        if (/DNS|MDNS|LLMNR|NBNS/.test(p)) return "#b69cff";
        if (/ICMP/.test(p)) return "#ffd166";
        if (p === "ARP") return "#ffa657";
        if (p === "UDP") return "#6fb5ff";
        if (/DHCP|BOOTP/.test(p)) return "#e086ff";
        return "#8ed6e1";
    }

    _serviceName(port) {
        const map = {
            "20": "FTP-DATA", "21": "FTP", "22": "SSH", "23": "TELNET", "25": "SMTP", "53": "DNS",
            "67": "DHCP", "68": "DHCP", "80": "HTTP", "110": "POP3", "123": "NTP", "135": "MS-RPC",
            "137": "NETBIOS", "139": "NETBIOS", "143": "IMAP", "161": "SNMP", "389": "LDAP",
            "443": "HTTPS / TLS", "445": "SMB", "465": "SMTPS", "587": "SMTP", "636": "LDAPS",
            "853": "DNS-OVER-TLS", "993": "IMAPS", "995": "POP3S", "1433": "MSSQL", "1883": "MQTT",
            "3000": "DEV / APP", "3306": "MYSQL", "3389": "RDP", "5000": "APP / WEB", "5040": "APP",
            "5222": "XMPP", "5353": "MDNS", "5432": "POSTGRES", "6379": "REDIS", "7890": "LOCAL PROXY",
            "8080": "HTTP-ALT", "8443": "HTTPS-ALT", "9000": "APP", "27017": "MONGODB"
        };
        return map[String(port)] || "REGISTERED / DYNAMIC";
    }

    _scopeLabel(scope) {
        switch (String(scope || "").toUpperCase()) {
            case "PUBLIC": return "PUBLIC INTERNET";
            case "PRIVATE": return "PRIVATE NETWORK";
            case "CARRIER": return "CARRIER / VPN";
            default: return "LOCAL";
        }
    }

    _sparkSvg(values) {
        const w = 148, h = 25;
        const arr = new Array(30).fill(0);
        const src = (Array.isArray(values) ? values : []).slice(-30).map(v => Math.max(0, Number(v) || 0));
        const offset = 30 - src.length;
        for (let i = 0; i < src.length; i++) arr[offset + i] = src[i];
        const max = Math.max.apply(Math, arr);
        const xs = i => (i / 29 * w).toFixed(2);
        const ys = i => (h - 3 - (max > 0 ? (arr[i] / max) * (h - 8) : 0)).toFixed(2);
        let pts = [];
        for (let i = 0; i < 30; i++) pts.push(xs(i) + "," + ys(i));
        return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
            <line x1="0" y1="${h - 1}" x2="${w}" y2="${h - 1}"></line>
            <polygon points="0,${h} ${pts.join(" ")} ${w},${h}"></polygon>
            <polyline points="${pts.join(" ")}"></polyline>
        </svg>`;
    }

    _renderList() {
        const state = this.state;
        if (!state || !state.hosts.length) {
            this.listEl.innerHTML = `<div class="nw-list-placeholder"><span>◇ NO REMOTE ENDPOINTS OBSERVED YET</span></div>`;
            this.countEl.textContent = "00";
            return;
        }
        const previousScroll = this.listEl.scrollTop;
        this.countEl.textContent = String(state.hosts.length).padStart(2, "0");
        const html = state.hosts.map(host => {
            const selected = host.ip === this.selectedIp;
            const hot = Number(host.activeSockets) > 0;
            const totalRate = Number(host.downRate || 0) + Number(host.upRate || 0);
            const proc = host.processes.length ? host.processes[0] : (Number(host.packets) > 0 ? "passive observer" : "unresolved process");
            const procAll = host.processes.length ? host.processes.join(", ") : proc;
            const rateText = totalRate > 0
                ? "↓" + this._fmtRateShort(host.downRate) + " ↑" + this._fmtRateShort(host.upRate)
                : (hot ? "● LINK ACTIVE" : "○ IDLE");
            const sockText = hot ? ("● " + Number(host.activeSockets) + " SOCK" + (Number(host.activeSockets) === 1 ? "" : "S")) : ("◌ " + this._fmtCount(host.packets) + " FRAMES");
            return `<div class="nw-host${selected ? " selected" : ""}" data-ip="${this._esc(host.ip)}" title="${this._esc(host.ip + " · " + procAll)}">
                <span class="nw-host-pip${hot ? " is-hot" : ""}"></span>
                <div class="nw-host-main">
                    <span class="nw-host-ip">${this._esc(host.ip)}</span>
                    <span class="nw-host-proc">${this._esc(proc)}</span>
                </div>
                <div class="nw-host-side">
                    <span class="nw-host-rate${totalRate > 0 ? "" : " is-idle"}">${this._esc(rateText)}</span>
                    <span class="nw-host-sock${hot ? " is-hot" : ""}">${this._esc(sockText)}</span>
                </div>
            </div>`;
        }).join("");
        this.listEl.innerHTML = html;
        this.listEl.scrollTop = previousScroll;
        if (this.lastSelected !== this.selectedIp) {
            const selectedEl = this.listEl.querySelector(".nw-host.selected");
            if (selectedEl && selectedEl.scrollIntoView) selectedEl.scrollIntoView({ block: "nearest" });
            this.lastSelected = this.selectedIp;
        }
    }

    _ptrHtml(ip) {
        const entry = this.dnsCache[ip];
        let text = "resolving PTR record …";
        let style = "color:var(--nw-dim);";
        if (entry) {
            if (entry.status === "ok") { text = entry.name; style = "color:#9ee8f2;"; }
            else if (entry.status === "none") { text = "no reverse DNS record"; style = "color:var(--nw-dimmer);"; }
        }
        return `<div class="nw-ptr-line" title="${this._esc(text)}"><span class="nw-ptr-label">PTR</span><span class="nw-ptr-name" style="${style}">${this._esc(text)}</span></div>`;
    }

    _detailHtml(host) {
        const state = this.state;
        const ip = host.ip;
        const scopeClass = ["PUBLIC", "PRIVATE", "CARRIER"].includes(String(host.scope).toUpperCase()) ? String(host.scope).toLowerCase() : "local";
        const processes = host.processes || [];
        const procChips = processes.slice(0, 3).map(p => `<span class="nw-chip nw-chip-process" title="${this._esc(p)}">${this._esc(p)}</span>`).join("");
        const extraProcs = processes.length > 3 ? `<span class="nw-chip nw-chip-more">+${processes.length - 3} MORE</span>` : "";
        const procHtml = processes.length ? (procChips + extraProcs) : `<span class="nw-chip nw-chip-none">NO OS OWNER MATCH</span>`;
        const totalRate = Number(host.downRate || 0) + Number(host.upRate || 0);

        let protoHtml = "";
        const protocols = (host.protocols || []).slice(0, 3);
        const protoTotal = (host.protocols || []).reduce((sum, p) => sum + Number(p.count || 0), 0);
        if (protocols.length && protoTotal > 0) {
            protoHtml = protocols.map(p => {
                const count = Number(p.count || 0);
                const pct = protoTotal > 0 ? (count / protoTotal) * 100 : 0;
                const color = this._protoColor(p.name);
                return `<div class="nw-proto-row" title="${this._esc(p.name + " · " + this._fmtCount(count) + " frames")}">
                    <span class="nw-proto-name" style="color:${color};">${this._esc(p.name)}</span>
                    <span class="nw-bar-track"><span class="nw-bar-fill" style="width:${Math.max(2, Math.min(100, pct)).toFixed(1)}%;--nw-bar:${color};"></span></span>
                    <span class="nw-proto-count">${pct >= 10 ? Math.round(pct) : pct.toFixed(1)}%</span>
                </div>`;
            }).join("");
        } else {
            protoHtml = `<div class="nw-empty">awaiting decoded frames for protocol mix …</div>`;
        }

        let serviceHtml = "";
        const ports = (host.ports || []).slice(0, 3);
        if (ports.length) {
            serviceHtml = ports.map(p => `<div class="nw-service-row" title="${this._esc(p.port + "/" + this._serviceName(p.port))}">
                <span class="nw-service-port">:${this._esc(p.port)}</span>
                <span class="nw-service-name">${this._esc(this._serviceName(p.port))}</span>
                <span class="nw-service-count">${this._fmtCount(p.count)}×</span>
            </div>`).join("");
        } else {
            serviceHtml = `<div class="nw-empty">no port-bearing packets observed</div>`;
        }

        let bottomLeft = "";
        if (this.flash) {
            bottomLeft = `<span class="nw-last-packet nw-flash" title="${this._esc(this.flash.text)}">${this._esc(this.flash.text)}</span>`;
        } else if (host.lastPacket && host.lastPacket.Proto) {
            const pkt = host.lastPacket;
            let glyph = "◆", dirColor = "var(--nw-dim)";
            if (pkt.Dir === "IN") { glyph = "▼"; dirColor = "var(--nw-green)"; }
            else if (pkt.Dir === "OUT") { glyph = "▲"; dirColor = "var(--nw-cyan)"; }
            bottomLeft = `<span class="nw-last-packet" title="${this._esc(pkt.Time + " · " + pkt.Proto + " · " + (pkt.Info || "") + " · " + pkt.Length + " bytes")}">
                <span class="nw-last-label">LAST FRAME</span>${this._esc(pkt.Time || "--:--:--.---")} · <span class="nw-last-proto">${this._esc(pkt.Proto)}</span> · <span class="nw-last-dir" style="color:${dirColor};">${glyph}</span>${this._fmtCount(pkt.Length)}B · ${this._esc((pkt.Info || "no dissector info").slice(0, 48))}
            </span>`;
        } else {
            bottomLeft = `<span class="nw-last-packet"><span class="nw-last-label">LAST FRAME</span>no frames observed for this endpoint yet — active socket from OS connection table</span>`;
        }

        const ageFirst = Date.now() - Number(host.firstSeenMs || Date.now());
        const ageLast = Date.now() - Number(host.lastSeenMs || Date.now());
        const socketTitle = (host.states || []).join(", ");
        const activeSockets = Number(host.activeSockets) || 0;
        const socketDisplay = activeSockets > 0 ? `${activeSockets} <span class="nw-m-unit">LIVE</span>` : `0 <span class="nw-m-unit">IDLE</span>`;

        return `<div class="nw-detail-inner">
            <div class="nw-target-head">
                <div class="nw-target-id">
                    <div class="nw-target-top">
                        <span class="nw-target-kicker">◈ TARGET LOCKED</span>
                        <span class="nw-scope scope-${scopeClass}">${this._esc(this._scopeLabel(host.scope))}</span>
                    </div>
                    <div class="nw-target-ip" title="${this._esc(ip)}">${this._esc(ip)}</div>
                    ${this._ptrHtml(ip)}
                </div>
                <div class="nw-target-side">
                    <div class="nw-live-rates" title="Rolling 2-second endpoint throughput">
                        <span class="nw-live-down">▼ ${this._esc(this._fmtRate(host.downRate))}</span>
                        <span class="nw-live-up">▲ ${this._esc(this._fmtRate(host.upRate))}</span>
                    </div>
                    <div class="nw-spark" title="Endpoint traffic pulse · about 15 seconds">${this._sparkSvg(host.spark)}</div>
                </div>
            </div>
            <div class="nw-entity-row">
                <span class="nw-mini-label">OWNER PROCESS${processes.length > 1 ? "ES" : ""}</span>
                ${procHtml}
                <span class="nw-mini-label" style="margin-left:auto;color:var(--nw-dimmer);" title="First seen / last packet age">TRACE ${this._esc(this._fmtAge(ageFirst))} · LAST ${this._esc(this._fmtAge(ageLast))} AGO</span>
            </div>
            <div class="nw-metrics">
                <div class="nw-metric nw-m-recv"><span class="nw-m-label">▼ RECEIVED</span><span class="nw-m-val">${this._esc(this._fmtBytes(host.bytesRecv))}</span></div>
                <div class="nw-metric nw-m-sent"><span class="nw-m-label">▲ TRANSMITTED</span><span class="nw-m-val">${this._esc(this._fmtBytes(host.bytesSent))}</span></div>
                <div class="nw-metric nw-m-packets"><span class="nw-m-label">◆ FRAMES</span><span class="nw-m-val">${this._esc(this._fmtCount(host.packets))}</span></div>
                <div class="nw-metric nw-m-sockets" title="${this._esc(socketTitle || "no active OS sockets")}"><span class="nw-m-label">● ACTIVE SOCKETS</span><span class="nw-m-val">${socketDisplay}</span></div>
            </div>
            <div class="nw-lower">
                <div class="nw-lower-col">
                    <div class="nw-mini-title">PROTOCOL SIGNATURE</div>
                    ${protoHtml}
                </div>
                <div class="nw-lower-col right">
                    <div class="nw-mini-title">REMOTE SERVICES</div>
                    ${serviceHtml}
                </div>
            </div>
            <div class="nw-lastline">
                ${bottomLeft}
                <button type="button" class="nw-wireshark-btn" data-nw-action="wireshark" data-ip="${this._esc(ip)}" title="Launch native Wireshark capturing only traffic for ${this._esc(ip)}">WIRESHARK ↗</button>
            </div>
        </div>`;
    }

    _render() {
        const state = this.state;
        if (!state) return;
        this.shellEl.setAttribute("data-nw-state", "online");
        this.offlineKey = "";
        this.telemetryTextEl.textContent = "LIVE TELEMETRY";
        this.telemetryMetaEl.textContent = `${state.capture.interface || "IF"} · ${state.capture.localIp || "local"} · ${this._fmtClock(state.updatedAtMs)}`;
        this._renderList();
        const host = state.hosts.find(h => h.ip === this.selectedIp);
        this.detailEl.innerHTML = host ? this._detailHtml(host) : `<div class="nw-standby"><div class="nw-standby-title">NO ENDPOINT SELECTED</div></div>`;
    }

    _launchWireshark(ip) {
        const state = this.state;
        if (!state || !state.capture || !state.capture.wiresharkGui) {
            this._setFlash("WIRESHARK GUI NOT FOUND");
            this._render();
            return;
        }
        if (!/^[0-9a-fA-F:.]+$/.test(ip)) return;
        const exe = state.capture.wiresharkGui;
        const ifaceIndex = String(Number(state.capture.interfaceIndex) || 2);
        const filter = "host " + ip;
        try {
            const child = nwChildProcess.spawn(exe, ["-i", ifaceIndex, "-f", filter, "-k", "-n"], {
                detached: true,
                stdio: "ignore",
                cwd: nwPath.dirname(exe)
            });
            child.unref();
            this._setFlash(`WIRESHARK LIVE CAPTURE LAUNCHED · FILTER host ${ip}`);
            this._render();
        } catch (e) {
            this._setFlash("WIRESHARK LAUNCH FAILED · " + (e.message || "unknown error"));
            this._render();
        }
    }
}

module.exports = { NetOpsDetails };
