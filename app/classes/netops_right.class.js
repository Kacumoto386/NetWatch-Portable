"use strict";

/*
 * NetWatch Right Column Telemetry for NetWatch
 *
 * Replaces the legacy wmic-dependent right sidebar modules with a resilient
 * data layer:
 *   - Network status/latency/public IPv4 use Node primitives instead of wmic
 *   - Traffic charts use NetWatch live.json when available, and fall back to a
 *     persistent read-only PowerShell Get-NetAdapterStatistics sampler
 *   - The ENCOM dot-matrix globe is retained (same rotating Three.js widget),
 *     now lit up with GeoLite2-derived local and active remote endpoint pins
 */

const nrOs = require("os");
const nrNet = require("net");
const nrFs = require("fs");
const nrPath = require("path");
const nrHttps = require("https");
const nrChildProcess = require("child_process");
const nrRemote = require("@electron/remote");

class NetOpsRightFeed {
    constructor() {
        this.userData = nrRemote.app.getPath("userData");
        this.netopsDir = nrPath.join(this.userData, "netops");
        this.liveFile = nrPath.join(this.netopsDir, "live.json");
        this.ifaceName = null;
        this.localIp = null;
        this.publicIp = null;
        this.online = false;
        this.pingMs = null;
        this.pingTarget = "";
        this.live = null;
        this.liveActive = false;
        this.geoReader = null;
        this.traffic = { up: 0, down: 0, txBytes: 0, rxBytes: 0, source: "none", available: false };
        this._fallbackChild = null;
        this._fallbackBuf = "";
        this._fallbackPrev = null;
        this._fallbackCooldownUntil = 0;
        this._lastLiveOk = 0;
        this._disposed = false;
        this._pingRunning = false;
        this._pingFailures = 0;
        this._pingTimer = null;
        this._publicTimer = null;
        this._boundDispose = () => this.dispose();

        this._initGeo();
        this._refreshInterfaces();
        this._refreshLive();
        this._probePing();
        this._fetchPublicIp();

        this._liveTimer = setInterval(() => this._refreshLive(), 450);
        this._ifaceTimer = setInterval(() => this._refreshInterfaces(), 5000);
        window.addEventListener("beforeunload", this._boundDispose);
    }

    _initGeo() {
        try {
            const mmdb = nrPath.join(this.userData, "geoIPcache", "GeoLite2-City.mmdb");
            if (!nrFs.existsSync(mmdb)) return;
            const maxmind = require("maxmind");
            maxmind.open(mmdb).then(reader => {
                if (!this._disposed) this.geoReader = reader;
            }).catch(() => {});
        } catch (e) {}
    }

    _refreshInterfaces() {
        if (this._disposed) return;
        let chosenName = null, chosenIp = null;
        try {
            const all = nrOs.networkInterfaces();
            const pick = (name, list) => {
                if (!Array.isArray(list)) return null;
                for (let i = 0; i < list.length; i++) {
                    const a = list[i];
                    if (a.family === "IPv4" && !a.internal && a.address && a.mac && a.mac !== "00:00:00:00:00:00") return a.address;
                }
                return null;
            };
            const configured = (window.settings && typeof window.settings.iface === "string") ? window.settings.iface : "";
            if (configured && all[configured]) {
                const addr = pick(configured, all[configured]);
                if (addr) { chosenName = configured; chosenIp = addr; }
            }
            if (!chosenName) {
                const names = Object.keys(all);
                for (let i = 0; i < names.length; i++) {
                    const addr = pick(names[i], all[names[i]]);
                    if (addr) { chosenName = names[i]; chosenIp = addr; break; }
                }
            }
        } catch (e) {}
        const changed = chosenName !== this.ifaceName || chosenIp !== this.localIp;
        this.ifaceName = chosenName;
        this.localIp = chosenIp;
            if (changed) {
            this.online = false;
            this.pingMs = null;
            this._debug(`interfaces changed: iface=${chosenName} localIp=${chosenIp}`);
            if (this._fallbackChild) this._stopFallback();
            if (chosenName && !this._pingRunning && !this._disposed) this._probePing();
        }
    }

    _debug(message) {
        if (!process.env.EDEX_NETOPS_DEBUG) return;
        try {
            nrFs.appendFileSync(nrPath.join(this.netopsDir, "feed-debug.log"), `[${new Date().toISOString()}] ${message}\n`);
        } catch (e) {}
    }

    _tcpPing(host, port, localAddress) {
        return new Promise((resolve, reject) => {
            let socket;
            try {
                socket = nrNet.connect({ port: port, host: host, localAddress: localAddress, family: 4 });
            } catch (e) { reject(e); return; }
            let done = false;
            const started = process.hrtime.bigint();
            const finish = (err, value) => {
                if (done) return;
                done = true;
                try { socket.destroy(); } catch (e) {}
                if (err) reject(err); else resolve(value);
            };
            socket.setTimeout(2400, () => finish(new Error("timeout")));
            socket.once("connect", () => {
                const ns = Number(process.hrtime.bigint() - started);
                finish(null, ns / 1000000);
            });
            socket.once("error", e => finish(e));
        });
    }

    async _probePing() {
        if (this._disposed || this._pingRunning) return;
        this._pingRunning = true;
        try {
            let result = null;
            if (this.localIp) {
                const targets = [];
                const configured = window.settings && window.settings.pingAddr ? String(window.settings.pingAddr) : "1.1.1.1";
                targets.push({ host: "223.5.5.5", port: 443 });
                targets.push({ host: configured, port: 80 });
                targets.push({ host: "114.114.114.114", port: 53 });
                for (let i = 0; i < targets.length; i++) {
                    try {
                        const ms = await this._tcpPing(targets[i].host, targets[i].port, this.localIp);
                        result = { ms: ms, target: targets[i].host };
                        this._debug(`ping ${targets[i].host}:${targets[i].port} OK ${ms.toFixed(1)}ms local=${this.localIp}`);
                        break;
                    } catch (e) {
                        this._debug(`ping ${targets[i].host}:${targets[i].port} FAIL ${e && e.message ? e.message : e}`);
                    }
                    if (this._disposed) return;
                }
            }
            if (!this._disposed) {
                if (result) {
                    this.online = true;
                    this.pingMs = Math.max(1, Math.round(result.ms));
                    this.pingTarget = result.target;
                    this._pingFailures = 0;
                    this._debug(`state ONLINE ping=${this.pingMs}ms`);
                } else {
                    this._pingFailures++;
                    this._debug(`state probe failed count=${this._pingFailures}`);
                    if (this._pingFailures >= 3 || this.pingMs === null) {
                        this.online = false;
                        this.pingMs = null;
                    }
                }
            }
        } catch (e) {
            this._pingFailures++;
            this._debug(`state probe exception ${e && e.message ? e.message : e}`);
            if (this._pingFailures >= 3 || this.pingMs === null) {
                this.online = false;
                this.pingMs = null;
            }
        } finally {
            this._pingRunning = false;
            if (!this._disposed) {
                this._pingTimer = setTimeout(() => this._probePing(), this.online ? 2400 : 3200);
            }
        }
    }

    _httpsText(url, timeoutMs) {
        return new Promise((resolve, reject) => {
            let req;
            try {
                req = nrHttps.get(url, { timeout: timeoutMs, headers: { "User-Agent": "Mozilla/5.0 NetWatch-NetOps/1.1" } }, res => {
                    if (res.statusCode !== 200) {
                        res.resume();
                        reject(new Error("HTTP " + res.statusCode));
                        return;
                    }
                    let body = "";
                    res.setEncoding("utf8");
                    res.on("data", chunk => { if (body.length < 16384) body += chunk; });
                    res.on("end", () => resolve(body));
                    res.on("error", reject);
                });
            } catch (e) { reject(e); return; }
            req.on("timeout", () => { try { req.destroy(new Error("timeout")); } catch (e) {} });
            req.on("error", reject);
        });
    }

    _isPublicIpv4(ip) {
        const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || "").trim());
        if (!m) return false;
        const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
        if ([a, b, c, d].some(v => v < 0 || v > 255)) return false;
        if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
        if (a === 100 && b >= 64 && b <= 127) return false;
        if (a === 169 && b === 254) return false;
        if (a === 172 && b >= 16 && b <= 31) return false;
        if (a === 192 && b === 168) return false;
        return true;
    }

    _extractPublicIp(text, url) {
        let value = String(text || "").trim();
        if (url.indexOf("ipinfo.io") !== -1) {
            try { value = JSON.parse(value).ip || ""; } catch (e) { value = ""; }
        } else if (url.indexOf("myip.ipip.net") !== -1) {
            try { value = JSON.parse(value).data.ip || ""; } catch (e) { value = ""; }
        }
        const m = value.match(/(?:\d{1,3}\.){3}\d{1,3}/);
        return m && this._isPublicIpv4(m[0]) ? m[0] : null;
    }

    async _fetchPublicIp() {
        if (this._disposed) return;
        const endpoints = ["https://api.ip.sb/ip", "https://ipinfo.io/json", "https://myip.ipip.net/json"];
        let found = null;
        for (let i = 0; i < endpoints.length && !found; i++) {
            try {
                const text = await this._httpsText(endpoints[i], 5000);
                found = this._extractPublicIp(text, endpoints[i]);
            } catch (e) {}
        }
        if (this._disposed) return;
        if (found) this.publicIp = found;
        this._publicTimer = setTimeout(() => this._fetchPublicIp(), found ? 600000 : 30000);
    }

    _fromLive(live) {
        const cap = live.capture || {};
        return {
            up: Math.max(0, Number(cap.upRate) || 0) / 1000000,
            down: Math.max(0, Number(cap.downRate) || 0) / 1000000,
            txBytes: Math.max(0, Number(cap.totalOutBytes) || 0),
            rxBytes: Math.max(0, Number(cap.totalInBytes) || 0),
            source: "netwatch",
            available: true
        };
    }

    _refreshLive() {
        if (this._disposed) return;
        let live = null;
        try {
            const raw = nrFs.readFileSync(this.liveFile, "utf8").replace(/^\uFEFF/, "");
            const parsed = JSON.parse(raw);
            const age = Date.now() - Number(parsed.updatedAtMs || 0);
            if (parsed.engine === "netwatch" && parsed.active === true && parsed.capture && age >= -1500 && age < 4500) {
                live = parsed;
            }
        } catch (e) {}
        if (live) {
            this.live = live;
            this.liveActive = true;
            this._lastLiveOk = Date.now();
            this.traffic = this._fromLive(live);
            if (this._fallbackChild) this._stopFallback();
            return;
        }
        if (this.liveActive && Date.now() - this._lastLiveOk < 1500) return;
        if (this.liveActive) {
            this.liveActive = false;
            this.live = null;
        }
        if (this.online && this.ifaceName && !this._fallbackChild && Date.now() >= this._fallbackCooldownUntil) {
            this._startFallback();
        }
    }

    _startFallback() {
        if (this._disposed || this._fallbackChild || !this.ifaceName) return;
        const script = [
            "$ErrorActionPreference='Stop'",
            "$ProgressPreference='SilentlyContinue'",
            "$name=$env:EDEX_NETOPS_IFACE",
            "while($true){",
            "  try {",
            "    $s=Get-NetAdapterStatistics -Name $name -ErrorAction Stop",
            "    $t=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()",
            "    [Console]::Out.WriteLine('{\"rx\":' + [long]$s.ReceivedBytes + ',\"tx\":' + [long]$s.SentBytes + ',\"t\":' + $t + '}')",
            "    [Console]::Out.Flush()",
            "  } catch {}",
            "  Start-Sleep -Milliseconds 1000",
            "}"
        ].join("\n");
        const encoded = Buffer.from(script, "utf16le").toString("base64");
        const psExe = nrPath.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        let child;
        try {
            child = nrChildProcess.spawn(psExe, ["-NoProfile", "-NoLogo", "-NonInteractive", "-EncodedCommand", encoded], {
                env: Object.assign({}, process.env, { EDEX_NETOPS_IFACE: this.ifaceName }),
                windowsHide: true,
                stdio: ["ignore", "pipe", "pipe"]
            });
        } catch (e) {
            this._fallbackCooldownUntil = Date.now() + 5000;
            return;
        }
        this._fallbackChild = child;
        this._fallbackBuf = "";
        this._fallbackPrev = null;
        if (child.stdout) {
            child.stdout.setEncoding("utf8");
            child.stdout.on("data", chunk => {
                if (this._fallbackChild !== child) return;
                this._fallbackBuf += chunk;
                let idx;
                while ((idx = this._fallbackBuf.indexOf("\n")) >= 0) {
                    const line = this._fallbackBuf.slice(0, idx).trim();
                    this._fallbackBuf = this._fallbackBuf.slice(idx + 1);
                    if (line) this._onFallbackSample(line);
                }
            });
        }
        if (child.stderr) child.stderr.resume();
        child.on("error", () => {
            if (this._fallbackChild === child) {
                this._fallbackChild = null;
                this._fallbackCooldownUntil = Date.now() + 5000;
            }
        });
        child.on("exit", () => {
            if (this._fallbackChild === child) {
                this._fallbackChild = null;
                this._fallbackPrev = null;
                this._fallbackCooldownUntil = Date.now() + 2500;
            }
        });
    }

    _stopFallback() {
        const child = this._fallbackChild;
        this._fallbackChild = null;
        this._fallbackBuf = "";
        this._fallbackPrev = null;
        if (child) {
            try { child.kill(); } catch (e) {}
        }
    }

    _onFallbackSample(line) {
        if (this._disposed || this.liveActive) return;
        let s;
        try { s = JSON.parse(line); } catch (e) { return; }
        const rx = Number(s.rx), tx = Number(s.tx), t = Number(s.t);
        if (![rx, tx, t].every(Number.isFinite)) return;
        let up = 0, down = 0;
        if (this._fallbackPrev) {
            const dt = Math.max(0.2, (t - this._fallbackPrev.t) / 1000);
            up = Math.max(0, (tx - this._fallbackPrev.tx) / dt);
            down = Math.max(0, (rx - this._fallbackPrev.rx) / dt);
        }
        this._fallbackPrev = { rx: rx, tx: tx, t: t };
        this.traffic = { up: up / 1000000, down: down / 1000000, txBytes: tx, rxBytes: rx, source: "adapter-fallback", available: true };
    }

    geoRecord(ip) {
        if (!this.geoReader || !ip) return null;
        try { return this.geoReader.get(ip) || null; } catch (e) { return null; }
    }

    getGeo(ip) {
        if (!ip) return null;
        const rec = this.geoRecord(ip);
        if (!rec || !rec.location) return null;
        const lat = Number(rec.location.latitude);
        const lon = Number(rec.location.longitude);
        if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
        const city = rec.city && rec.city.names ? (rec.city.names.en || rec.city.names["zh-CN"] || "") : "";
        const country = rec.country && rec.country.iso_code ? rec.country.iso_code : "";
        return { latitude: lat, longitude: lon, city: city, country: country };
    }

    getHosts() {
        if (!this.liveActive || !this.live || !Array.isArray(this.live.hosts)) return [];
        return this.live.hosts;
    }

    dispose() {
        if (this._disposed) return;
        this._disposed = true;
        try { clearInterval(this._liveTimer); } catch (e) {}
        try { clearInterval(this._ifaceTimer); } catch (e) {}
        try { clearTimeout(this._pingTimer); } catch (e) {}
        try { clearTimeout(this._publicTimer); } catch (e) {}
        this._stopFallback();
        try { window.removeEventListener("beforeunload", this._boundDispose); } catch (e) {}
    }
}

class NetOpsNetstat {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";
        this.parent = document.getElementById(parentId);
        this.parent.innerHTML += `<div id="mod_netstat">
            <div id="mod_netstat_inner">
                <h1>NETWORK STATUS<i id="mod_netstat_iname"></i></h1>
                <div id="mod_netstat_innercontainer">
                    <div><h1>STATE</h1><h2>PROBING</h2></div>
                    <div><h1>IPv4</h1><h2>--.--.--.--</h2></div>
                    <div><h1>PING</h1><h2>--ms</h2></div>
                </div>
            </div>
        </div>`;
        this.feed = window.netopsFeed;
        this.offline = true;
        this.iface = null;
        this.ipinfo = { ip: "", geo: {} };
        this.geoLookup = { get: ip => this.feed ? this.feed.geoRecord(ip) : null };
        this.updateInfo();
        this.infoUpdater = setInterval(() => this.updateInfo(), 700);
    }
    updateInfo() {
        try {
            const f = this.feed;
            if (!f) return;
            const nameEl = document.getElementById("mod_netstat_iname");
            const stateEl = document.querySelector("#mod_netstat_innercontainer > div:nth-child(1) > h2");
            const ipEl = document.querySelector("#mod_netstat_innercontainer > div:nth-child(2) > h2");
            const pingEl = document.querySelector("#mod_netstat_innercontainer > div:nth-child(3) > h2");
            if (!nameEl || !stateEl || !ipEl || !pingEl) return;
            this.nameEl = nameEl;
            this.stateEl = stateEl;
            this.ipEl = ipEl;
            this.pingEl = pingEl;
            this.iface = f.ifaceName;
            this.offline = !(f.online && f.ifaceName && f.localIp);
            const shownIp = f.publicIp || f.localIp || "";
            this.ipinfo = { ip: shownIp, geo: f.getGeo(f.publicIp || "") || {} };
            this.nameEl.textContent = "Interface: " + (f.ifaceName || "(offline)");
            const root = document.getElementById("mod_netstat");
            if (this.offline) {
                if (root) root.setAttribute("class", "offline");
                this.stateEl.textContent = "OFFLINE";
                this.ipEl.textContent = "--.--.--.--";
                this.pingEl.textContent = "--ms";
            } else {
                if (root) root.setAttribute("class", "");
                this.stateEl.textContent = "ONLINE";
                this.ipEl.textContent = shownIp || "--.--.--.--";
                this.pingEl.textContent = (f.pingMs ? Math.round(f.pingMs) : "--") + "ms";
            }
        } catch (e) {}
    }
}

class NetOpsConninfo {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";
        this.parent = document.getElementById(parentId);
        this.parent.innerHTML += `<div id="mod_conninfo">
            <div id="mod_conninfo_innercontainer">
                <h1>NETWORK TRAFFIC<i>UP / DOWN, MB/S</i></h1>
                <h2>TOTAL<i>0B OUT, 0B IN</i></h2>
                <canvas id="mod_conninfo_canvas_top"></canvas>
                <canvas id="mod_conninfo_canvas_bottom"></canvas>
                <h3>OFFLINE</h3>
            </div>
        </div>`;
        this.root = document.getElementById("mod_conninfo");
        this.current = this.root.querySelector("h1 > i");
        this.total = this.root.querySelector("h2 > i");
        this.feed = window.netopsFeed;
        this._pb = require("pretty-bytes");
        const TimeSeries = require("smoothie").TimeSeries;
        const SmoothieChart = require("smoothie").SmoothieChart;
        const chartOptions = [{
            limitFPS: 40,
            responsive: true,
            millisPerPixel: 70,
            interpolation: "linear",
            grid: {
                millisPerLine: 5000,
                fillStyle: "transparent",
                strokeStyle: `rgba(${window.theme.r},${window.theme.g},${window.theme.b},0.4)`,
                verticalSections: 3,
                borderVisible: false
            },
            labels: {
                fontSize: 10,
                fillStyle: `rgb(${window.theme.r},${window.theme.g},${window.theme.b})`,
                precision: 2
            }
        }];
        chartOptions.push(Object.assign({}, chartOptions[0]));
        chartOptions[0].minValue = 0;
        chartOptions[1].maxValue = 0;
        this.series = [new TimeSeries(), new TimeSeries()];
        this.charts = [new SmoothieChart(chartOptions[0]), new SmoothieChart(chartOptions[1])];
        this.charts[0].addTimeSeries(this.series[0], { lineWidth: 1.7, strokeStyle: `rgb(${window.theme.r},${window.theme.g},${window.theme.b})` });
        this.charts[1].addTimeSeries(this.series[1], { lineWidth: 1.7, strokeStyle: `rgb(${window.theme.r},${window.theme.g},${window.theme.b})` });
        this.charts[0].streamTo(this.root.querySelector("#mod_conninfo_canvas_top"), 1000);
        this.charts[1].streamTo(this.root.querySelector("#mod_conninfo_canvas_bottom"), 1000);
        this.updateInfo();
        this.infoUpdater = setInterval(() => this.updateInfo(), 1000);
    }
    _fmtBytes(bytes) {
        try {
            const v = Math.max(0, Math.round(Number(bytes) || 0));
            return String(this._pb(v)).toUpperCase();
        } catch (e) { return "0 B"; }
    }
    updateInfo() {
        try {
            const now = Date.now();
            const f = this.feed;
            const t = f ? f.traffic : null;
            const ready = !!(f && f.online && t && t.available);
            if (!ready) {
                this.root.setAttribute("class", "offline");
                if (!t || !t.available) {
                    this.series[0].append(now, 0);
                    this.series[1].append(now, 0);
                }
                return;
            }
            this.root.setAttribute("class", "");
            const up = Math.max(0, Number(t.up) || 0);
            const down = Math.max(0, Number(t.down) || 0);
            const max0 = this.series[0].maxValue;
            const max1 = -this.series[1].minValue;
            if (max0 > max1) this.series[1].minValue = -max0;
            else if (max1 > max0) this.series[0].maxValue = max1;
            this.series[0].append(now, up);
            this.series[1].append(now, -down);
            this.current.textContent = "↑ " + up.toFixed(2) + "  ↓ " + down.toFixed(2);
            this.total.textContent = this._fmtBytes(t.txBytes) + " OUT, " + this._fmtBytes(t.rxBytes) + " IN";
            this.total.setAttribute("title", t.source === "netwatch" ? "NetWatch session totals" : "Adapter lifetime totals");
        } catch (e) {}
    }
}

class NetOpsGlobe {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";
        const path = require("path");
        this._geodata = require(path.join(__dirname, "assets/misc/grid.json"));
        require(path.join(__dirname, "assets/vendor/encom-globe.js"));
        this.ENCOM = window.ENCOM;
        this.parent = document.getElementById(parentId);
        this.parent.innerHTML += `<div id="mod_globe">
            <div id="mod_globe_innercontainer">
                <h1>WORLD VIEW<i>GLOBAL NETWORK MAP</i></h1>
                <h2>ENDPOINT LAT/LON<i class="mod_globe_headerInfo">ACQUIRING UPLINK...</i></h2>
                <div id="mod_globe_canvas_placeholder"></div>
                <h3>OFFLINE</h3>
            </div>
        </div>`;
        this.lastgeo = {};
        this.conns = [];
        this.localPin = null;
        this.localMarker = null;
        this.globe = null;
        this._alive = true;
        this._onUnload = () => {
            this._alive = false;
            try { clearInterval(this.locUpdater); } catch (e) {}
            try { clearInterval(this.connsUpdater); } catch (e) {}
            try { clearTimeout(this._tickTimer); } catch (e) {}
            if (this.resizeHandler) window.removeEventListener("resize", this.resizeHandler);
        };
        window.addEventListener("beforeunload", this._onUnload);

        setTimeout(() => {
            if (!this._alive) return;
            try { this._createGlobe(); } catch (e) { console.warn("NetOpsGlobe init failed", e); }
        }, 1800);

        setTimeout(() => {
            if (!this._alive) return;
            this.updateLoc();
            this.locUpdater = setInterval(() => this.updateLoc(), 1000);
            this.updateConns();
            this.connsUpdater = setInterval(() => this.updateConns(), 2000);
        }, 3200);
    }

    _createGlobe() {
        const theme = window.theme;
        const container = document.getElementById("mod_globe_innercontainer");
        const placeholder = document.getElementById("mod_globe_canvas_placeholder");
        if (!placeholder) return;
        this.globe = new this.ENCOM.Globe(placeholder.offsetWidth, placeholder.offsetHeight, {
            font: theme.cssvars.font_main,
            data: [],
            tiles: this._geodata.tiles,
            baseColor: theme.globe.base || `rgb(${theme.r},${theme.g},${theme.b})`,
            markerColor: theme.globe.marker || `rgb(${theme.r},${theme.g},${theme.b})`,
            pinColor: theme.globe.pin || `rgb(${theme.r},${theme.g},${theme.b})`,
            satelliteColor: theme.globe.satellite || `rgb(${theme.r},${theme.g},${theme.b})`,
            scale: 1.1,
            viewAngle: 0.630,
            dayLength: 1000 * 45,
            introLinesDuration: 2000,
            introLinesColor: theme.globe.marker || `rgb(${theme.r},${theme.g},${theme.b})`,
            maxPins: 300,
            maxMarkers: 100
        });
        placeholder.remove();
        container.append(this.globe.domElement);

        this._animate = () => {
            if (!this._alive || !this.globe) return;
            try { this.globe.tick(); } catch (e) {}
            this._tickTimer = setTimeout(() => {
                if (!this._alive) return;
                try { requestAnimationFrame(this._animate); }
                catch (e) { console.warn(e); }
            }, 1000 / 30);
        };
        this.globe.init(theme.colors.light_black, () => {
            this._animate();
            try { window.audioManager.scan.play(); } catch (e) {}
        });

        this.resizeHandler = () => {
            try {
                const canvas = document.querySelector("div#mod_globe canvas");
                if (!canvas || !this.globe) return;
                this.globe.camera.aspect = canvas.offsetWidth / canvas.offsetHeight;
                this.globe.camera.updateProjectionMatrix();
                this.globe.renderer.setSize(canvas.offsetWidth, canvas.offsetHeight);
            } catch (e) {}
        };
        window.addEventListener("resize", this.resizeHandler);

        const constellation = [];
        for (let i = 0; i < 2; i++) {
            for (let j = 0; j < 3; j++) {
                constellation.push({
                    lat: 50 * i - 30 + 15 * Math.random(),
                    lon: 120 * j - 120 + 30 * i,
                    altitude: Math.random() * (1.7 - 1.3) + 1.3
                });
            }
        }
        this.globe.addConstellation(constellation);
    }

    _clearLocalPin() {
        try { if (this.localPin) this.localPin.remove(); } catch (e) {}
        try { if (this.localMarker) this.localMarker.remove(); } catch (e) {}
        this.localPin = null;
        this.localMarker = null;
    }

    _clearRemotePins() {
        for (let i = 0; i < this.conns.length; i++) {
            try { this.conns[i].pin.remove(); } catch (e) {}
        }
        this.conns = [];
    }

    updateLoc() {
        try {
            const root = document.getElementById("mod_globe");
            const info = document.querySelector("i.mod_globe_headerInfo");
            const feed = window.netopsFeed;
            if (!root || !info) return;
            if (!this.globe || !feed || !feed.online) {
                root.setAttribute("class", "offline");
                info.textContent = "(OFFLINE)";
                this._clearLocalPin();
                this._clearRemotePins();
                this.lastgeo = {};
                return;
            }
            root.setAttribute("class", "");
            const geo = feed.publicIp ? feed.getGeo(feed.publicIp) : null;
            if (!geo) {
                info.textContent = feed.publicIp ? "LOCATING..." : "ACQUIRING UPLINK...";
                return;
            }
            const lat = Math.round(geo.latitude * 10000) / 10000;
            const lon = Math.round(geo.longitude * 10000) / 10000;
            if (lat !== this.lastgeo.latitude || lon !== this.lastgeo.longitude) {
                info.textContent = `${lat}, ${lon}`;
                this._clearLocalPin();
                this.localPin = this.globe.addPin(lat, lon, "", 1.28);
                this.localMarker = this.globe.addMarker(lat, lon, "", false, 1.2);
                this.lastgeo = { latitude: lat, longitude: lon };
            }
        } catch (e) {}
    }

    updateConns() {
        try {
            if (!this.globe) return;
            const feed = window.netopsFeed;
            if (!feed || !feed.online || !feed.liveActive) {
                this._clearRemotePins();
                return;
            }
            const hosts = feed.getHosts();
            const wanted = [];
            const seenLocations = {};
            for (let i = 0; i < hosts.length && wanted.length < 14; i++) {
                const h = hosts[i];
                if (!h || !h.ip) continue;
                const geo = feed.getGeo(h.ip);
                if (!geo) continue;
                const key = geo.latitude.toFixed(1) + "," + geo.longitude.toFixed(1);
                if (seenLocations[key]) continue;
                seenLocations[key] = true;
                wanted.push({ ip: h.ip, latitude: geo.latitude, longitude: geo.longitude });
            }
            for (let i = this.conns.length - 1; i >= 0; i--) {
                if (!wanted.some(w => w.ip === this.conns[i].ip)) {
                    try { this.conns[i].pin.remove(); } catch (e) {}
                    this.conns.splice(i, 1);
                }
            }
            for (let i = 0; i < wanted.length; i++) {
                const w = wanted[i];
                if (this.conns.some(c => c.ip === w.ip)) continue;
                try {
                    const pin = this.globe.addPin(w.latitude, w.longitude, "", 1.05);
                    this.conns.push({ ip: w.ip, pin: pin });
                } catch (e) {}
            }
        } catch (e) {}
    }
}

module.exports = { NetOpsRightFeed, NetOpsNetstat, NetOpsConninfo, NetOpsGlobe };
