"use strict";

/*
 * Wireshark-style address details for the selected NetWatch endpoint.
 *
 * The terminal HUD occupies rows 0..32 of the MAIN terminal. The lower part of
 * that terminal is intentionally free, so this renderer-only deck docks there
 * and follows the active target (right-hand endpoint list, Tab/arrow keys or
 * a click on a TOP CONVERSATIONS row).
 *
 * Stats come from the live tshark capture in live.json, reverse DNS from the
 * IP deck, and GeoLite2 City/ASN lookups (the same MaxMind data Wireshark's
 * endpoint columns use).
 */

const naFs = require("fs");
const naPath = require("path");
const naRemote = require("@electron/remote");
const naMaxmind = require("maxmind");

const NWA_HUD_ROWS = 33;

class NetOpsAddressDetails {
    constructor(opts) {
        opts = opts || {};
        this.terminalEl = document.getElementById(opts.container || "terminal0");
        if (!this.terminalEl) return;

        this.userData = naRemote.app.getPath("userData");
        this.stateFile = naPath.join(this.userData, "netops", "live.json");
        this.state = null;
        this.selectedIp = "";
        this.lastKey = "";
        this.lastGoodReadAt = 0;
        this.staleMs = 4600;
        this.pollMs = 350;
        this.copiedFilter = "";
        this.copiedUntil = 0;
        this.cityReader = null;
        this.asnReader = null;

        this._buildSkeleton();
        this._bindEvents();
        this._safeRefresh = () => {
            try { this.refresh(); }
            catch (err) { console.error("NetOpsAddressDetails refresh error", err); }
        };
        this._loadGeo();
        this._safeRefresh();
        this.timer = setInterval(this._safeRefresh, this.pollMs);
        window.addEventListener("resize", () => {
            this.lastKey = "";
            this._safeRefresh();
        });
        window.addEventListener("netwatch-selection-changed", () => {
            this.lastKey = "";
            this._safeRefresh();
        });
    }

    _esc(value) {
        return String(value == null ? "" : value).replace(/[&<>"']/g, ch => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
        }[ch]));
    }

    _num(value, fallback) {
        const n = Number(value);
        return Number.isFinite(n) ? n : (Number.isFinite(Number(fallback)) ? Number(fallback) : 0);
    }

    _fmtInt(value) {
        return String(Math.round(this._num(value))).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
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

    _fmtClock(timestamp) {
        const date = new Date(this._num(timestamp));
        if (!Number.isFinite(date.getTime())) return "--:--:--";
        const pad = n => (n < 10 ? "0" : "") + n;
        return pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds());
    }

    _fmtSpan(ms) {
        let total = Math.max(0, Math.floor(this._num(ms) / 1000));
        const h = Math.floor(total / 3600);
        total -= h * 3600;
        const m = Math.floor(total / 60);
        const s = total - m * 60;
        const pad = n => (n < 10 ? "0" : "") + n;
        return pad(h) + ":" + pad(m) + ":" + pad(s);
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

    _serviceName(port) {
        try {
            if (window.netops && typeof window.netops._serviceName === "function") {
                const name = String(window.netops._serviceName(port) || "");
                if (name && !/REGISTERED|DYNAMIC/i.test(name)) return name;
            }
        } catch (err) {}
        const map = {
            "53": "DNS", "80": "HTTP", "123": "NTP", "443": "HTTPS / TLS", "853": "DNS-OVER-TLS",
            "5353": "MDNS", "8080": "HTTP-ALT", "8443": "HTTPS-ALT"
        };
        return map[String(port)] || "";
    }

    _buildSkeleton() {
        const panel = document.createElement("div");
        panel.className = "nwa-panel nwa-hidden";
        panel.setAttribute("data-nwa-state", "offline");
        panel.innerHTML = `
            <header class="nwa-head">
                <div class="nwa-brand">
                    <span class="nwa-brand-mark">◈</span>
                    <span class="nwa-brand-title">NETWATCH</span>
                    <span class="nwa-brand-sep">//</span>
                    <span class="nwa-brand-sub">WIRESHARK ADDRESS DETAILS</span>
                </div>
                <div class="nwa-head-right">
                    <span class="nwa-live-dot"></span>
                    <span class="nwa-live-text">LIVE ENDPOINT</span>
                    <span class="nwa-divider">◆</span>
                    <span class="nwa-meta">WLAN · TS 4.6.10</span>
                    <button type="button" class="nwa-open-btn" data-nwa-action="wireshark" title="Open Wireshark with a capture filter for the selected address">WIRESHARK ↗</button>
                </div>
            </header>
            <div class="nwa-body"></div>`;
        this.terminalEl.appendChild(panel);
        this.panel = panel;
        this.bodyEl = panel.querySelector(".nwa-body");
        this.liveTextEl = panel.querySelector(".nwa-live-text");
        this.metaEl = panel.querySelector(".nwa-meta");
    }

    _bindEvents() {
        this.panel.addEventListener("click", event => {
            const button = event.target.closest("button[data-nwa-action]");
            if (!button) return;
            const action = button.getAttribute("data-nwa-action");
            if (action === "wireshark") {
                if (this.selectedIp && window.netops && typeof window.netops._launchWireshark === "function") {
                    window.netops._launchWireshark(this.selectedIp);
                }
            } else if (action === "copy-filter") {
                const filter = button.getAttribute("data-filter") || "";
                if (!filter) return;
                try {
                    if (naRemote.clipboard && typeof naRemote.clipboard.writeText === "function") {
                        naRemote.clipboard.writeText(filter);
                    }
                    this.copiedFilter = filter;
                    this.copiedUntil = Date.now() + 1600;
                    this.lastKey = "";
                    this._safeRefresh();
                    setTimeout(() => {
                        this.copiedUntil = 0;
                        this.lastKey = "";
                        this._safeRefresh();
                    }, 1700);
                } catch (err) {}
            }
        });
    }

    _loadGeo() {
        const roots = [naPath.join(this.userData, "geoIPcache")];
        const portableRoot = process.env.EDEX_PORTABLE_ROOT;
        if (portableRoot) roots.push(naPath.join(portableRoot, "portable-seed", "NetWatch", "geoIPcache"));
        try {
            roots.push(naPath.join(naPath.dirname(naRemote.app.getPath("exe")), "portable-seed", "NetWatch", "geoIPcache"));
        } catch (err) {}
        this.dbRoots = roots;

        this._openGeo("GeoLite2-City.mmdb").then(reader => {
            this.cityReader = reader;
            this._geoChanged();
        }).catch(err => console.warn("NetOpsAddressDetails: GeoLite2 City unavailable", err && err.message || err));
        this._openGeo("GeoLite2-ASN.mmdb").then(reader => {
            this.asnReader = reader;
            this._geoChanged();
        }).catch(err => console.warn("NetOpsAddressDetails: GeoLite2 ASN unavailable", err && err.message || err));
    }

    _openGeo(filename) {
        for (const root of this.dbRoots) {
            const file = naPath.join(root, filename);
            if (naFs.existsSync(file)) return Promise.resolve(naMaxmind.open(file));
        }
        return Promise.reject(new Error("missing " + filename));
    }

    _geoChanged() {
        this.lastKey = "";
        if (this._safeRefresh) this._safeRefresh();
    }

    _geoFor(ip) {
        const out = { country: "", countryCode: "", city: "", region: "", asn: "", organization: "" };
        try {
            const rec = this.cityReader && this.cityReader.get(ip);
            if (rec) {
                if (rec.country && rec.country.names) out.country = rec.country.names.en || rec.country.names["zh-CN"] || "";
                if (rec.country && rec.country.iso_code) out.countryCode = rec.country.iso_code;
                if (!out.country && rec.registered_country && rec.registered_country.names) {
                    out.country = rec.registered_country.names.en || rec.registered_country.names["zh-CN"] || "";
                }
                if (!out.countryCode && rec.registered_country && rec.registered_country.iso_code) out.countryCode = rec.registered_country.iso_code;
                if (rec.city && rec.city.names) out.city = rec.city.names.en || rec.city.names["zh-CN"] || "";
                if (rec.subdivisions && rec.subdivisions.length && rec.subdivisions[0].names) {
                    out.region = rec.subdivisions[0].names.en || rec.subdivisions[0].names["zh-CN"] || "";
                }
            }
        } catch (err) {}
        try {
            const asnRec = this.asnReader && this.asnReader.get(ip);
            if (asnRec) {
                if (asnRec.autonomous_system_number) out.asn = "AS" + asnRec.autonomous_system_number;
                if (asnRec.autonomous_system_organization) out.organization = asnRec.autonomous_system_organization;
            }
        } catch (err) {}
        return out;
    }

    _readState() {
        try {
            const raw = naFs.readFileSync(this.stateFile, "utf8");
            if (!raw) return null;
            return JSON.parse(raw.replace(/^\uFEFF/, ""));
        } catch (err) {
            if (this.state && Date.now() - this.lastGoodReadAt < 1800) return this.state;
            return null;
        }
    }

    _layout() {
        const api = window.term && window.term[0] && window.term[0].term;
        if (!api) return false;
        const rows = Number(api.rows) || 0;
        const cols = Number(api.cols) || 0;
        if (rows <= NWA_HUD_ROWS || cols < 150) return false;
        const screen = this.terminalEl.querySelector(".xterm-screen");
        if (!screen) return false;
        const screenH = screen.getBoundingClientRect().height;
        if (!(screenH > 0)) return false;
        const rowH = screenH / rows;
        const height = Math.floor(this.terminalEl.clientHeight - (NWA_HUD_ROWS * rowH));
        if (height < 106) return false;
        this.panel.style.height = height + "px";
        return true;
    }

    _hide() {
        if (!this.panel.classList.contains("nwa-hidden")) this.panel.classList.add("nwa-hidden");
        this.panel.setAttribute("data-nwa-state", "offline");
        this.state = null;
        this.selectedIp = "";
        this.lastKey = "";
    }

    _dnsFor(ip) {
        const netops = window.netops;
        if (!netops) return { status: "pending", name: "" };
        if (!netops.dnsCache || !netops.dnsCache[ip]) {
            try { if (typeof netops._ensureDns === "function") netops._ensureDns(ip); } catch (err) {}
            return { status: "pending", name: "" };
        }
        const entry = netops.dnsCache[ip];
        if (entry && entry.status === "ok" && entry.name) return { status: "ok", name: String(entry.name) };
        if (entry && entry.status === "none") return { status: "none", name: "" };
        return { status: "pending", name: "" };
    }

    refresh() {
        const state = this._readState();
        if (!state || state.engine !== "netwatch" || !state.active || !state.capture || state.capture.mode !== "packet") {
            this._hide();
            return;
        }
        const age = Date.now() - this._num(state.updatedAtMs);
        if (!(age >= -1500 && age < this.staleMs)) {
            this._hide();
            return;
        }
        this.lastGoodReadAt = Date.now();
        state.hosts = Array.isArray(state.hosts) ? state.hosts : [];
        const ip = String((window.netops && window.netops.selectedIp) || state.capture.selectedIp || "");
        if (!ip || !this._layout()) {
            this._hide();
            return;
        }
        const host = state.hosts.find(h => String(h.ip || "").toLowerCase() === ip.toLowerCase());
        if (!host) {
            this._hide();
            return;
        }
        this.state = state;
        this.selectedIp = String(host.ip);
        host.processes = Array.isArray(host.processes) ? host.processes : [];
        host.states = Array.isArray(host.states) ? host.states : [];
        host.protocols = Array.isArray(host.protocols) ? host.protocols : [];
        host.ports = Array.isArray(host.ports) ? host.ports : [];
        host.sni = Array.isArray(host.sni) ? host.sni.filter(Boolean) : [];
        const dns = this._dnsFor(this.selectedIp);
        const geo = this._geoFor(this.selectedIp);
        const filter = this._filterFor(this.selectedIp);
        const copied = this.copiedUntil > Date.now() && this.copiedFilter === filter;
        const key = [
            Math.floor(this._num(state.updatedAtMs) / 1000), this.selectedIp, host.packets,
            host.bytesSent, host.bytesRecv, host.packetsSent, host.packetsRecv,
            host.activeSockets, host.processes.join(","), host.states.join(","),
            host.protocols.map(p => (p.name || "") + ":" + (p.count || 0)).join(","),
            host.ports.map(p => (p.port || "") + ":" + (p.count || 0)).join(","),
            host.sni.join(","), dns.status, dns.name,
            geo.country, geo.countryCode, geo.city, geo.region, geo.asn, geo.organization, copied
        ].join("|");
        if (key !== this.lastKey) {
            this.lastKey = key;
            this._render(state, host, dns, geo);
        }
        this.panel.classList.remove("nwa-hidden");
    }

    _filterFor(ip) {
        return (String(ip).indexOf(":") >= 0 ? "ipv6.addr == " : "ip.addr == ") + String(ip);
    }

    _render(state, host, dns, geo) {
        const c = state.capture || {};
        const ip = String(host.ip);
        const scope = String(host.scope || "PUBLIC").toUpperCase();
        const scopeClass = scope.toLowerCase().replace(/[^a-z]/g, "");
        const packets = this._num(host.packets);
        const sent = this._num(host.bytesSent);
        const recv = this._num(host.bytesRecv);
        const totalBytes = sent + recv;
        const packetsSent = host.packetsSent == null ? null : this._num(host.packetsSent);
        const packetsRecv = host.packetsRecv == null ? null : this._num(host.packetsRecv);
        const totalPackets = this._num(c.totalPackets);
        const captureBytes = this._num(c.totalBytes);
        const byteShare = captureBytes > 0 ? (totalBytes / captureBytes) * 100 : 0;
        const pktShare = totalPackets > 0 ? (packets / totalPackets) * 100 : 0;
        const firstSeen = this._num(host.firstSeenMs);
        const lastSeen = this._num(host.lastSeenMs);
        const span = this._fmtSpan(lastSeen - firstSeen);
        const processText = host.processes.length ? host.processes.join(", ") : "unresolved process";
        const stateText = host.states.length ? host.states[0] : "";
        const socketCount = this._num(host.activeSockets);
        const ownerMeta = socketCount + " sock" + (socketCount === 1 ? "" : "s") + (stateText ? " · " + stateText : "");
        const sniText = host.sni.length ? host.sni.join(" · ") : "none observed";
        const dnsText = dns.status === "ok" ? dns.name : (dns.status === "pending" ? "resolving reverse DNS…" : "no PTR record");

        // Counters
        const dirRecvPkts = packetsRecv == null ? "—" : this._fmtInt(packetsRecv);
        const dirSentPkts = packetsSent == null ? "—" : this._fmtInt(packetsSent);

        // GeoIP / ASN
        const countryText = geo.country ? (geo.country + (geo.countryCode ? " · " + geo.countryCode : "")) : "unavailable";
        const cityText = geo.city || geo.region || "unavailable";
        const asnText = geo.asn || "unavailable";
        const orgText = geo.organization || "unavailable";

        // Protocols / ports / filter
        const protocols = host.protocols.slice(0, 5);
        const protoHtml = protocols.length
            ? protocols.map(p => {
                const count = this._num(p.count);
                const pctRaw = packets > 0 ? (count / packets) * 100 : 0;
                const pctLabel = pctRaw >= 10 ? String(Math.round(pctRaw)) : (pctRaw >= 1 ? String(Math.round(pctRaw * 10) / 10) : (pctRaw > 0 ? "<1" : "0"));
                const color = this._protoColor(p.name);
                return '<span class="nwa-proto-chip" title="' + this._esc(String(p.name) + " · " + this._fmtInt(count) + " frames") + '">'
                    + '<i style="background:' + color + ';box-shadow:0 0 5px ' + color + ';"></i>'
                    + '<b>' + this._esc(p.name) + '</b><em>' + pctLabel + '%</em></span>';
            }).join("")
            : '<span class="nwa-muted">no decoded protocols</span>';
        const ports = host.ports.slice(0, 3);
        const portsHtml = ports.length
            ? ports.map(p => {
                const port = String(p.port || "");
                const svc = this._serviceName(port);
                return '<span class="nwa-port" title="' + this._esc(port + (svc ? " · " + svc : "") + " · " + this._fmtInt(p.count) + " frames") + '">'
                    + '<b>' + this._esc(port) + '</b>' + (svc ? '<span>' + this._esc(svc) + '</span>' : '')
                    + '<i>×' + this._fmtInt(p.count) + '</i></span>';
            }).join("")
            : '<span class="nwa-muted">no decoded ports</span>';

        const filter = this._filterFor(ip);
        const copied = this.copiedUntil > Date.now() && this.copiedFilter === filter;

        this.panel.setAttribute("data-nwa-state", "online");
        this.liveTextEl.textContent = "LIVE ENDPOINT";
        this.metaEl.textContent = [
            c.interface || "WLAN", "TSHARK " + (c.tshark || "—"), this._fmtClock(state.updatedAtMs)
        ].join(" · ");

        this.bodyEl.innerHTML = `
            <section class="nwa-col nwa-ident">
                <div class="nwa-ident-top">
                    <span class="nwa-ident-ip" title="${this._esc(ip)}">${this._esc(ip)}</span>
                    <span class="nwa-scope nwa-scope-${this._esc(scopeClass)}">${this._esc(scope)}</span>
                </div>
                <div class="nwa-kv"><span class="nwa-k">DNS PTR</span><span class="nwa-v" title="${this._esc(dnsText)}">${this._esc(dnsText)}</span></div>
                <div class="nwa-kv"><span class="nwa-k">TLS SNI</span><span class="nwa-v" title="${this._esc(sniText)}">${this._esc(sniText)}</span></div>
                <div class="nwa-kv"><span class="nwa-k">OWNER</span><span class="nwa-v" title="${this._esc(processText + " · " + ownerMeta)}"><b class="nwa-owner">${this._esc(processText)}</b><em class="nwa-owner-meta">· ${this._esc(ownerMeta)}</em></span></div>
            </section>

            <section class="nwa-col nwa-counters">
                <div class="nwa-col-title"><span>WIRESHARK ENDPOINT COUNTERS</span><em>TSHARK</em></div>
                <div class="nwa-stat-row">
                    <div class="nwa-stat nwa-stat-packets"><span class="nwa-stat-label">PACKETS</span><strong class="nwa-stat-value">${this._fmtInt(packets)}</strong><em class="nwa-stat-sub">${pktShare.toFixed(1)}% of capture</em></div>
                    <div class="nwa-stat nwa-stat-bytes"><span class="nwa-stat-label">BYTES</span><strong class="nwa-stat-value">${this._fmtBytes(totalBytes)}</strong><em class="nwa-stat-sub">${byteShare.toFixed(1)}% of capture</em></div>
                    <div class="nwa-stat nwa-stat-seen"><span class="nwa-stat-label">LAST SEEN</span><strong class="nwa-stat-value">${this._fmtClock(lastSeen)}</strong><em class="nwa-stat-sub">first ${this._fmtClock(firstSeen)} · ${span}</em></div>
                </div>
                <div class="nwa-dir-row">
                    <span class="nwa-dir nwa-dir-in"><i>▼</i> PEER → LOCAL <b>${dirRecvPkts} pkts</b> / <b>${this._fmtBytes(recv)}</b></span>
                    <span class="nwa-dir nwa-dir-out"><i>▲</i> LOCAL → PEER <b>${dirSentPkts} pkts</b> / <b>${this._fmtBytes(sent)}</b></span>
                </div>
            </section>

            <section class="nwa-col nwa-geo">
                <div class="nwa-col-title"><span>GEOIP / ASN</span><em>MAXMIND</em></div>
                <div class="nwa-geo-grid">
                    <div class="nwa-geo-cell"><span>COUNTRY</span><b title="${this._esc(countryText)}">${this._esc(countryText)}</b></div>
                    <div class="nwa-geo-cell"><span>CITY / REGION</span><b title="${this._esc(cityText)}">${this._esc(cityText)}</b></div>
                    <div class="nwa-geo-cell"><span>ASN</span><b title="${this._esc(asnText)}">${this._esc(asnText)}</b></div>
                    <div class="nwa-geo-cell"><span>ORGANIZATION</span><b title="${this._esc(orgText)}">${this._esc(orgText)}</b></div>
                </div>
            </section>

            <section class="nwa-col nwa-services">
                <div class="nwa-col-title"><span>SERVICES · PROTOCOLS · DISPLAY FILTER</span><em>WIRESHARK</em></div>
                <div class="nwa-proto-row">${protoHtml}</div>
                <div class="nwa-port-row"><span class="nwa-k">TOP PORTS</span>${portsHtml}</div>
                <div class="nwa-filter-row">
                    <span class="nwa-k">WS FILTER</span>
                    <code class="nwa-filter" title="${this._esc(filter)}">${this._esc(filter)}</code>
                    <button type="button" class="nwa-copy-btn" data-nwa-action="copy-filter" data-filter="${this._esc(filter)}" title="Copy Wireshark display filter">${copied ? "COPIED ✓" : "COPY"}</button>
                </div>
            </section>`;
    }
}

module.exports = { NetOpsAddressDetails };
