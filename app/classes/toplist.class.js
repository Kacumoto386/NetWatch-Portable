class Toplist {
    constructor(parentId) {
        if (!parentId) throw "Missing parameters";
        this.parent = document.getElementById(parentId);
        this._element = document.createElement("div");
        this._element.setAttribute("id", "mod_toplist");
        this._element.innerHTML = '<h1>TOP PROCESSES<i>PID | NAME | CPU | MEM</i></h1><br>\n        <table id="mod_toplist_table"></table>';
        this._element.onclick = () => this.processList();
        this.parent.append(this._element);
        this.currentlyUpdating = false;
        this.lastError = "";
        this.updateList();
        this.listUpdater = setInterval(() => { this.updateList(); }, 2000);
    }

    _escapeHtml(value) {
        return String(value == null ? "" : value).replace(/[&<>"']/g, ch => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
        }[ch]));
    }

    _normalizeProcesses(rawList) {
        let list = Array.isArray(rawList) ? rawList.slice() : [];
        // Windows exposes the aggregated idle time as PID 0. It would always
        // sit at #1 and hide every real process, so never show it here.
        list = list.filter(p => p && p.pid !== 0 && !/^(system idle process|system idle|idle)$/i.test(String(p.name || "")));
        list.forEach(p => {
            p.cpu = Number(p.cpu) || 0;
            p.mem = Number(p.mem) || 0;
        });
        if (window.settings.excludeThreadsFromToplist === true) {
            // Preserve the original option: fold same-named processes into one
            // row (Windows exposes many svchost/msedge entries).
            const grouped = new Map();
            list.forEach(p => {
                const name = String(p.name || "unknown");
                const entry = grouped.get(name);
                if (entry) {
                    entry.cpu += p.cpu;
                    entry.mem += p.mem;
                } else {
                    grouped.set(name, Object.assign({}, p, { name: name }));
                }
            });
            list = Array.from(grouped.values());
        }
        return list;
    }

    _fetchProcesses() {
        return Promise.resolve()
            .then(() => window.si.processes())
            .then(data => this._normalizeProcesses(data && data.list));
    }

    updateList() {
        if (this.currentlyUpdating) return;
        this.currentlyUpdating = true;
        this._fetchProcesses().then(list => {
            this.lastError = "";
            const top = list
                .sort((a, b) => (100 * (b.cpu - a.cpu) + (b.mem - a.mem)))
                .slice(0, 5);
            const table = document.getElementById("mod_toplist_table");
            if (!table) return;
            table.innerHTML = top.map(p => {
                const name = this._escapeHtml(p.name);
                const pid = Number(p.pid) || 0;
                const cpu = Math.round(10 * p.cpu) / 10;
                const mem = Math.round(10 * p.mem) / 10;
                return `<tr title="${name} · PID ${pid} · CPU ${cpu}% · MEM ${mem}%"><td>${pid}</td><td><strong>${name}</strong></td><td>${cpu}%</td><td>${mem}%</td></tr>`;
            }).join("");
        }).catch(err => {
            const message = String(err && err.message || err || "unknown error");
            if (message !== this.lastError) {
                this.lastError = message;
                console.warn("Toplist process refresh failed:", message);
            }
        }).then(() => {
            this.currentlyUpdating = false;
        });
    }

    _fmtElapsed(value) {
        const total = Math.floor(Number(value) / 1000);
        const days = Math.floor(total / 86400);
        let rest = total % 86400;
        const hours = Math.floor(rest / 3600);
        rest %= 3600;
        const minutes = Math.floor(rest / 60);
        const seconds = rest % 60;
        const pad = n => (n < 10 ? "0" : "") + n;
        return `${pad(days)}:${pad(hours)}:${pad(minutes)}:${pad(seconds)}`;
    }

    processList() {
        let sortBy;
        let reversed = false;
        let closed = false;
        let updating = false;
        let modalTimer = null;
        const nextSort = name => {
            if (sortBy === name) {
                if (reversed) { sortBy = undefined; reversed = false; }
                else reversed = true;
            } else {
                sortBy = name;
                reversed = false;
            }
        };

        const load = () => {
            if (updating || closed) return;
            updating = true;
            this._fetchProcesses().then(list => {
                list.forEach(p => {
                    const started = Date.parse(p.started);
                    p.runtime = Number.isFinite(started) ? new Date(Date.now() - started) : new Date(0);
                });
                const sorted = list.sort((a, b) => {
                    switch (sortBy) {
                        case "PID": return reversed ? a.pid - b.pid : b.pid - a.pid;
                        case "Name": return reversed ? (a.name > b.name ? -1 : a.name < b.name ? 1 : 0) : (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
                        case "User": return reversed ? (a.user > b.user ? -1 : a.user < b.user ? 1 : 0) : (a.user < b.user ? -1 : a.user > b.user ? 1 : 0);
                        case "CPU": return reversed ? a.cpu - b.cpu : b.cpu - a.cpu;
                        case "Memory": return reversed ? a.mem - b.mem : b.mem - a.mem;
                        case "State": return a.state < b.state ? -1 : a.state > b.state ? 1 : 0;
                        case "Started": return reversed ? Date.parse(a.started) - Date.parse(b.started) : Date.parse(b.started) - Date.parse(a.started);
                        case "Runtime": return reversed ? a.runtime - b.runtime : b.runtime - a.runtime;
                        default: return 100 * (b.cpu - a.cpu) + (b.mem - a.mem);
                    }
                });
                if (closed) {
                    if (modalTimer) clearInterval(modalTimer);
                    return;
                }
                const body = document.getElementById("processList");
                if (!body) return;
                body.innerHTML = sorted.map(p => {
                    const runtime = this._fmtElapsed(p.runtime);
                    return `<tr>
                        <td class="pid">${Number(p.pid) || 0}</td>
                        <td class="name">${this._escapeHtml(p.name)}</td>
                        <td class="user">${this._escapeHtml(p.user)}</td>
                        <td class="cpu">${Math.round(10 * p.cpu) / 10}%</td>
                        <td class="mem">${Math.round(10 * p.mem) / 10}%</td>
                        <td class="state">${this._escapeHtml(p.state)}</td>
                        <td class="started">${this._escapeHtml(p.started)}</td>
                        <td class="runtime">${runtime}</td>
                    </tr>`;
                }).join("");
            }).catch(err => {
                console.warn("Toplist process modal refresh failed:", err);
            }).then(() => {
                updating = false;
            });
        };

        window.keyboard.detach();
        new Modal({
            type: "custom",
            title: "Active Processes",
            html: `
<table id="processContainer">
    <thead>
        <tr>
            <td class="pid header">PID</td>
            <td class="name header">Name</td>
            <td class="user header">User</td>
            <td class="cpu header">CPU</td>
            <td class="mem header">Memory</td>
            <td class="state header">State</td>
            <td class="started header">Started</td>
            <td class="runtime header">Runtime</td>
        </tr>
    </thead>
    <tbody id="processList">
    </tbody>
  </table>`
        }, () => {
            closed = true;
            if (modalTimer) {
                clearInterval(modalTimer);
                modalTimer = null;
            }
        });
        const headers = document.getElementsByClassName("header");
        for (const header of headers) {
            const name = header.textContent;
            header.addEventListener("click", () => {
                for (const h of headers) h.textContent = h.textContent.replace("▲", "").replace("▼", "");
                nextSort(name);
                if (sortBy) header.textContent = `${name}${reversed ? "▲" : "▼"}`;
            });
        }
        load();
        window.keyboard.attach();
        window.term[window.currentTerm].term.focus();
        modalTimer = setInterval(load, 1000);
    }
}

module.exports = { Toplist };
