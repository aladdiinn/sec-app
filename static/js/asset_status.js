/**
 * BSmart SOC — Unified Asset & App Node Status Rule
 * Single Source of Truth for:
 * 1. Card badge
 * 2. Card border colour
 * 3. Status strip counts (DOWN, CRITICAL, TROUBLE, MAINT, UP)
 * 4. Grid filtering
 */

function getUnifiedAssetStatus(item) {
    if (!item) return 'UP';

    // =========================================================
    // 1. APPLICATION NODES (_type === 'app')
    // =========================================================
    if (item._type === 'app') {
        const a = item.raw || item;
        const totalComp = a.total_components ?? (a.components ? a.components.length : 0);
        const repComp = a.reporting_components ?? 0;
        const critInc = Number(a.critical_incidents || 0);
        const critEv = Number(a.critical_events || a.critical_security_events || 0);
        const openInc = Number(a.open_incidents || 0);
        const highInc = Number(a.high_incidents || 0);
        const highEv = Number(a.high_events || a.high_security_events || 0);
        const openSecEv = Number(a.open_security_events || 0);
        const settings = a.settings || {};
        const isMaint = settings.maintenance_mode || a.status === 'MAINT' || a.computed_status === 'MAINT';

        // 1a. DOWN: all reporting components dead or explicit DOWN status
        if (a.status === 'DOWN' || a.computed_status === 'DOWN' || (totalComp > 0 && repComp === 0 && a.last_event_at)) {
            return 'DOWN';
        }

        // 1b. CRITICAL: open critical incident or critical exploit event
        if (critInc > 0 || critEv > 0 || (a.status === 'CRITICAL' && (critInc > 0 || critEv > 0 || openInc > 0))) {
            return 'CRITICAL';
        }

        // 1c. TROUBLE: open incidents, high/medium attacks, open security events
        if (openInc > 0 || highInc > 0 || highEv > 0 || openSecEv > 0 || (a.status === 'TROUBLE' && (openInc > 0 || openSecEv > 0))) {
            return 'TROUBLE';
        }

        // 1d. Stale telemetry check (> 5 mins since last event)
        if (a.last_event_at) {
            const dt = new Date(a.last_event_at);
            if (!isNaN(dt.getTime()) && (Date.now() - dt.getTime()) > 5 * 60 * 1000) {
                return 'TROUBLE';
            }
        }

        // 1e. Component ratio trouble (some components down)
        if (totalComp > 0 && repComp < totalComp) {
            return 'TROUBLE';
        }

        // 1f. MAINT: scheduled maintenance window (only if no threats)
        if (isMaint) {
            return 'MAINT';
        }

        // 1g. Healthy UP
        return 'UP';
    }

    // =========================================================
    // 2. INFRASTRUCTURE SERVERS (_type === 'server')
    // =========================================================
    const s = item.raw || item;
    const st = String(s.status || 'online').trim().toLowerCase();
    const rawMaint = s.is_maintenance;
    const untilMs = s.maintenance_until ? Date.parse(s.maintenance_until) : NaN;
    const hasActiveUntil = !isNaN(untilMs) && untilMs > Date.now();
    const isMaint = rawMaint === true || rawMaint === 1 || String(rawMaint).trim().toLowerCase() === 'true' || st === 'maintenance' || st === 'isolated' || hasActiveUntil;

    // 2a. MAINT: maintenance / isolated always takes precedence over alerts and offline
    if (isMaint) {
        return 'MAINT';
    }

    // 2b. DOWN: offline/down
    if (st === 'offline' || st === 'down') {
        return 'DOWN';
    }

    // 2c. CRITICAL: open critical alerts/incidents
    const critAlerts = Number(s.critical_alert_count || 0);
    if (critAlerts > 0) {
        return 'CRITICAL';
    }

    // 2d. TROUBLE: warnings, high resources, open trouble alerts
    const cpu = Number(s.cpu_percent || 0);
    const ram = Number(s.memory_percent || 0);
    const disk = Number(s.disk_percent || 0);
    const sev = (s.severity || s.computed_severity || 'info').toLowerCase();
    const troubleAlerts = Number(s.trouble_alert_count || 0);
    const alertCount = Number(s.alert_count || 0);

    const degCount = (s.degraded_collectors && typeof s.degraded_collectors === 'object')
        ? Object.entries(s.degraded_collectors).filter(([k, v]) => {
            const kl = k.toLowerCase();
            if (kl.includes('heartbeat') || kl.includes('telemetry_loop') || kl.includes('network') || kl.includes('socket')) return false;
            const msg = String((v && v.message) || v || '').toLowerCase();
            if (msg.includes('connection refused') || msg.includes('errno 111') || msg.includes('timed out') || msg.includes('unreachable')) return false;
            return true;
        }).length
        : 0;
    if (troubleAlerts > 0 || alertCount > 0 || (sev !== 'info' && sev !== 'normal') || cpu > 85 || ram > 85 || disk > 85 || degCount > 0) {
        return 'TROUBLE';
    }

    // 2e. Healthy UP
    return 'UP';
}

function getAssetBorderColor(status) {
    switch (status) {
        case 'DOWN': return 'var(--red, #ef4444)';
        case 'CRITICAL': return 'var(--red, #ef4444)';
        case 'TROUBLE': return 'var(--amber, #f59e0b)';
        case 'MAINT': return 'var(--cyan, #00d4ff)';
        case 'UP': return '';
        default: return '';
    }
}

/* ============================================================================
 * Shared Compact Website & Asset Card Renderers (apps.html, servers.html, dashboard.html)
 * ============================================================================ */

function _spEsc(val) {
    if (typeof escapeHtml === 'function') return escapeHtml(val);
    return String(val ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function _spParseVerArr(v) {
    const m = String(v || '').match(/\d+/g);
    return m ? m.map(Number) : [0];
}

function _spIsVerAtLeast(curr, target) {
    const c = _spParseVerArr(curr), t = _spParseVerArr(target);
    for (let i = 0; i < Math.max(c.length, t.length); i++) {
        const cv = c[i] || 0, tv = t[i] || 0;
        if (cv > tv) return true;
        if (cv < tv) return false;
    }
    return true;
}

function renderSpWebsiteIcon(color) {
    const c = color || '#d97706';
    return `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" xmlns="http://www.w3.org/2000/svg" style="vertical-align:middle; flex-shrink:0;">
        <path d="M12 2L2 7L12 12L22 7L12 2Z" fill="${c}" fill-opacity="0.85" stroke="${c}" stroke-width="1.2" stroke-linejoin="round"/>
        <path d="M2 12L12 17L22 12" stroke="${c}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        <path d="M2 17L12 22L22 17" stroke="${c}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
}

function renderSpAssetChassisIcon(color) {
    const c = color || '#60a5fa';
    return `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" xmlns="http://www.w3.org/2000/svg" style="vertical-align:middle; flex-shrink:0;">
        <rect x="2" y="3.5" width="20" height="7.5" rx="3" fill="${c}" fill-opacity="0.88" />
        <circle cx="15.5" cy="7.25" r="1.1" fill="#0f172a" />
        <circle cx="18.5" cy="7.25" r="1.1" fill="#0f172a" />
        <rect x="2" y="13" width="20" height="7.5" rx="3" fill="${c}" fill-opacity="0.88" />
        <circle cx="15.5" cy="16.75" r="1.1" fill="#0f172a" />
        <circle cx="18.5" cy="16.75" r="1.1" fill="#0f172a" />
    </svg>`;
}

function renderSpDatabaseIcon(color) {
    const c = color || '#a78bfa';
    return `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="${c}" stroke-width="2" style="vertical-align:middle; flex-shrink:0;">
        <ellipse cx="12" cy="5" rx="9" ry="3"/>
        <path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/>
        <path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>
    </svg>`;
}

function closeAllSpCardMenus() {
    document.querySelectorAll('.sp-kebab-menu.open').forEach(m => {
        m.classList.remove('open');
        const card = m.closest('.sp-card');
        if (card) card.classList.remove('menu-open');
    });
}

function toggleSpCardMenu(menuId, ev) {
    if (ev) ev.stopPropagation();
    const menu = document.getElementById(menuId);
    if (!menu) return;
    const willOpen = !menu.classList.contains('open');
    closeAllSpCardMenus();
    if (willOpen) {
        menu.classList.add('open');
        const card = menu.closest('.sp-card');
        if (card) card.classList.add('menu-open');
    }
}

document.addEventListener('click', function (e) {
    if (!e.target.closest('.sp-kebab-wrap')) {
        closeAllSpCardMenus();
    }
});
document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeAllSpCardMenus();
});

async function spToggleServerMaintenance(id, isMaint, ctx) {
    closeAllSpCardMenus();
    try {
        await apiFetch(`/api/servers/${id}/maintenance`, { method: 'POST' });
        if (typeof showToast === 'function') {
            showToast(`Maintenance mode ${isMaint ? 'disabled' : 'enabled'}`, 'success');
        }
        if (ctx === 'dashboard' && typeof loadDashboardData === 'function') {
            loadDashboardData();
        } else if (typeof loadServers === 'function') {
            loadServers();
        }
    } catch (e) {
        if (typeof showToast === 'function') showToast('Maintenance toggle failed', 'error');
    }
}

async function spDeleteServer(id, ctx) {
    closeAllSpCardMenus();
    if (!confirm('Are you sure you want to permanently delete this asset?')) return;
    try {
        await apiFetch(`/api/servers/${id}`, { method: 'DELETE' });
        const card = document.getElementById(`srv-card-${id}`) || document.getElementById(`dash-srv-card-${id}`);
        if (card) card.remove();
        if (typeof showToast === 'function') showToast('Asset deleted', 'success');
        if (ctx === 'dashboard' && typeof loadDashboardData === 'function') {
            loadDashboardData();
        }
    } catch (e) {
        if (typeof showToast === 'function') showToast(e.message || 'Delete failed', 'error');
    }
}

async function spViewAgentCrashLogs(id, name) {
    closeAllSpCardMenus();
    if (typeof viewAgentCrashLogs === 'function') {
        return viewAgentCrashLogs(id, name);
    }
    try {
        const res = await apiFetch(`/api/servers/${id}/recent-logs`);
        const logs = res.logs || [];
        const bodyText = logs.length ? logs.join('\n') : 'No recent agent log lines collected yet.';
        alert(`Last 20 Agent Logs — ${name}:\n\n${bodyText}`);
    } catch (e) {
        if (typeof showToast === 'function') showToast('Failed to load agent logs', 'error');
    }
}

function renderCompactWebsiteCard(a, opts = {}) {
    const id = a.id;
    const name = _spEsc(a.name || 'Unnamed Application');
    const url = _spEsc(a.primary_url || '');
    const status = opts.computedStatus || a.computed_status || a.status || 'WAITING';
    const compRatio = _spEsc(a.components_ratio || '0/0');
    const epm = Number(a.events_per_min || 0);
    const openIncCnt = Number(a.open_incidents || 0);
    const openSecCnt = Number(a.open_security_events || 0);
    const inc = openIncCnt > 0 ? openIncCnt : Number(a.open_threats_count || openSecCnt || 0);
    const threatLbl = (openIncCnt === 0 && openSecCnt > 0) ? 'OPEN ALERTS' : 'OPEN INCIDENTS';
    const incCls = inc > 0 ? (status === 'CRITICAL' ? 'sp-val-crit' : 'sp-val-warn') : '';
    const lastEv = _spEsc(a.last_event_formatted || (a.last_event_at ? 'Recent' : 'never'));
    const proj = _spEsc(a.project_name || 'No project');
    const isRead = a.is_read === true || a.is_read === 'true';
    const readBadgeHtml = opts.readBadgeHtml !== undefined ? opts.readBadgeHtml : (isRead ? '<span class="badge-read-tag">✓ Read</span>' : '');
    const onClickFn = opts.onClick || `openAppDetailsModal(${id})`;

    let pillCls = 'sp-pill-muted';
    let pillText = status === 'WAITING' ? 'WAITING DATA' : status;
    let stateClass = '';

    if (status === 'CRITICAL') {
        pillCls = 'sp-pill-crit';
        stateClass = 'sp-card-crit';
    } else if (status === 'TROUBLE') {
        pillCls = 'sp-pill-warn';
        stateClass = 'sp-card-warn';
    } else if (status === 'NORMAL' || status === 'UP') {
        pillCls = 'sp-pill-ok';
        pillText = 'UP';
    } else if (status === 'MAINT') {
        pillCls = 'sp-pill-info';
        stateClass = 'sp-card-maint';
    } else if (status === 'DOWN') {
        pillCls = 'sp-pill-crit';
        stateClass = 'sp-card-crit';
        pillText = 'DOWN';
    } else if (status === 'PENDING_APPROVAL' || status === 'WAITING') {
        pillCls = 'sp-pill-warn';
    }

    return `
    <div class="sp-card sp-website-card ${stateClass} fade-in" onclick="${onClickFn}">
        <div class="sp-card-head">
            <div class="sp-card-title-wrap">
                ${renderSpWebsiteIcon('#d97706')}
                <span class="sp-card-title" title="${name}">${name}</span>
            </div>
            <div class="sp-card-head-right">
                ${readBadgeHtml}
                <span class="sp-status-pill ${pillCls}">${_spEsc(pillText)}</span>
            </div>
        </div>

        <div class="sp-card-sub" title="${url}">${url || '&mdash;'}</div>

        <div class="sp-metric-box sp-metric-3">
            <div class="sp-metric-col">
                <span class="sp-metric-lbl">COMPONENTS</span>
                <span class="sp-metric-val">${compRatio}</span>
            </div>
            <div class="sp-metric-col">
                <span class="sp-metric-lbl">EVENTS/MIN</span>
                <span class="sp-metric-val">${epm}</span>
            </div>
            <div class="sp-metric-col">
                <span class="sp-metric-lbl">${threatLbl}</span>
                <span class="sp-metric-val ${incCls}">${inc}</span>
            </div>
        </div>

        <div class="sp-card-foot-links">
            <span class="sp-foot-proj" title="${proj}">
                <span style="opacity:0.75">📁</span>
                <span class="sp-foot-proj-name">${proj}</span>
            </span>
            <span class="sp-foot-time">Last event: <strong>${lastEv}</strong></span>
        </div>
    </div>`;
}

function renderCompactAssetCard(s, opts = {}) {
    const id = s.id;
    const rawName = String(s.hostname || s.name || s.ip || 'server-node');
    const nameEsc = _spEsc(rawName);
    const nameJs = rawName.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
    const ip = _spEsc(s.ip_address || s.ip || '127.0.0.1');
    const fromPage = opts.from || 'assets';
    const ctx = opts.ctx || (fromPage === 'dashboard' ? 'dashboard' : 'assets');
    const cardDomId = ctx === 'dashboard' ? `dash-srv-card-${id}` : `srv-card-${id}`;
    const menuDomId = `sp-menu-${ctx}-${id}`;
    const manageUrl = opts.manageUrl || `/servers/${id}?from=${fromPage}`;

    const unifiedStatus = opts.computedStatus || getUnifiedAssetStatus({ _type: 'server', raw: s });
    const isDown = unifiedStatus === 'DOWN';
    const isMaint = unifiedStatus === 'MAINT';
    const isCrit = unifiedStatus === 'CRITICAL';
    const isTrouble = unifiedStatus === 'TROUBLE';

    const cpu = Math.round(Number(s.cpu_percent || 0));
    const ram = Math.round(Number(s.memory_percent || 0));
    const disk = Math.round(Number(s.disk_percent || 0));
    const openAlerts = Number(s.alert_count || 0);
    const critAlerts = Number(s.critical_alert_count || 0);
    const isSrvRead = s.is_read === true || s.is_read === 'true';
    const readBadgeHtml = opts.readBadgeHtml !== undefined ? opts.readBadgeHtml : (isSrvRead ? '<span class="badge-read-tag">✓ Read</span>' : '');
    const manageLabel = _spEsc(opts.manageLabel || 'MANAGE ASSET');

    const nameLow = rawName.toLowerCase();
    const osLow = (s.os_info || '').toLowerCase();
    const dbInstances = Array.isArray(s.db_instances_list) ? s.db_instances_list : [];
    const hasDiscoveredDb = dbInstances.length > 0;
    const isDb = hasDiscoveredDb || nameLow.includes('db') || osLow.includes('postgres') || osLow.includes('mysql');
    const isWin = osLow.includes('windows');

    let typeLabel = 'LINUX SERVER';
    let nodeIcon = renderSpAssetChassisIcon('#1D63F0');
    if (isDb) {
        typeLabel = 'DATABASE';
        nodeIcon = renderSpDatabaseIcon('#a78bfa');
    } else if (isWin) {
        typeLabel = 'WINDOWS SERVER';
    }

    let rawAgentV = String(s.agent_version || '1.6.2');
    if (rawAgentV.includes('{') || rawAgentV.includes('version')) rawAgentV = '2.1.7';
    const targetV = opts.targetVersion || '2.2.0';
    let upStat = s.update_status || (_spIsVerAtLeast(rawAgentV, targetV) ? 'up_to_date' : 'update_available');
    if (_spIsVerAtLeast(rawAgentV, targetV)) {
        upStat = 'up_to_date';
    } else if (upStat === 'up_to_date' || !upStat) {
        upStat = 'update_available';
    } else if (upStat === 'unsupported' && (String(s.agent_version).includes('{') || String(s.agent_version).includes('version') || s.is_canary)) {
        upStat = 'update_available';
    }

    let upHtml = '';
    if (upStat === 'up_to_date') {
        upHtml = '<span class="sp-ver-ok">Up to date</span>';
    } else if (upStat === 'update_available') {
        upHtml = '<span class="sp-ver-info">Update avail</span>';
    } else if (upStat === 'updating') {
        upHtml = '<span class="sp-ver-warn">Updating...</span>';
    } else if (upStat === 'failed') {
        upHtml = `<span class="sp-ver-err" title="${_spEsc(s.update_error || 'Update failed')}">Failed</span>`;
    } else if (upStat === 'unsupported') {
        upHtml = '<span class="sp-ver-err">Unsupported</span>';
    }

    let dotClass = 'sp-dot-ok';
    let statusLabel = 'NORMAL';
    let statusDetail = `CPU: ${cpu}%`;
    let stateClass = '';
    const isRecentFail = upStat === 'failed' || s.update_error || (s.last_update_attempt && (Date.now() - new Date(s.last_update_attempt).getTime() < 1800000));

    const degEntries = s.degraded_collectors && typeof s.degraded_collectors === 'object'
        ? Object.entries(s.degraded_collectors).filter(([k, v]) => {
            const kl = k.toLowerCase();
            if (kl.includes('heartbeat') || kl.includes('telemetry_loop') || kl.includes('network') || kl.includes('socket')) return false;
            const msg = String((v && v.message) || v || '').toLowerCase();
            if (msg.includes('connection refused') || msg.includes('errno 111') || msg.includes('timed out') || msg.includes('unreachable')) return false;
            return true;
        })
        : [];

    if (isDown) {
        dotClass = 'sp-dot-crit';
        stateClass = 'sp-card-crit';
        statusLabel = isRecentFail ? 'UPDATE FAILED' : 'OFFLINE';
        statusDetail = isRecentFail ? `v${_spEsc(rawAgentV)}` : 'Connection Lost';
    } else if (degEntries.length > 0 && !isCrit) {
        dotClass = 'sp-dot-warn';
        stateClass = 'sp-card-warn';
        statusLabel = 'DEGRADED';
        statusDetail = `${_spEsc(degEntries[0][0])}`;
    } else if (isMaint) {
        dotClass = 'sp-dot-info';
        stateClass = 'sp-card-maint';
        statusLabel = 'MAINT';
        statusDetail = `CPU: ${cpu}%`;
    } else if (isCrit) {
        dotClass = 'sp-dot-crit';
        stateClass = 'sp-card-crit';
        statusLabel = 'CRITICAL';
        statusDetail = `${critAlerts || openAlerts || 1} Alert(s) • CPU: ${cpu}%`;
    } else if (isTrouble) {
        dotClass = 'sp-dot-warn';
        stateClass = 'sp-card-warn';
        if (cpu > 85 || ram > 85 || disk > 85) {
            statusLabel = 'HIGH RES';
            statusDetail = `CPU: ${cpu}% / RAM: ${ram}%`;
        } else {
            statusLabel = 'TROUBLE';
            statusDetail = `${openAlerts} Alert(s) • CPU: ${cpu}%`;
        }
    }

    const canAdmin = window.USER_ROLE !== 'normal';

    return `
    <div id="${cardDomId}" class="sp-card sp-asset-card ${stateClass} fade-in" onclick="openImage3Modal(${id})">
        <div class="sp-card-head">
            <div class="sp-card-title-wrap">
                ${nodeIcon}
                <span class="sp-card-title" title="${nameEsc}">${nameEsc}</span>
            </div>
            <div class="sp-card-head-right">
                ${readBadgeHtml}
                <span class="sp-type-pill">${typeLabel}</span>
            </div>
        </div>

        <div class="sp-card-sub">
            <span class="sp-sub-ip" title="${ip}">${ip}</span>
            <span class="sp-sep">|</span>
            <span class="sp-sub-ver"><span>v${_spEsc(rawAgentV)}</span>${upHtml}</span>
        </div>

        <div class="sp-metric-box sp-metric-2">
            <div class="sp-metric-col">
                <span class="sp-metric-lbl">OPEN ALERTS</span>
                <span class="sp-metric-val ${openAlerts > 0 ? 'sp-val-warn' : ''}">${openAlerts > 0 ? openAlerts : '-'}</span>
            </div>
            <div class="sp-metric-col">
                <span class="sp-metric-lbl">CRITICAL ALERTS</span>
                <span class="sp-metric-val ${critAlerts > 0 ? 'sp-val-crit' : ''}">${critAlerts > 0 ? critAlerts : '-'}</span>
            </div>
        </div>

        ${typeof spRenderAssetCardDbStrip === 'function' ? spRenderAssetCardDbStrip(s) : ''}

        <div class="sp-card-foot-bar">
            <div class="sp-status-strip" title="${_spEsc(statusLabel)} - ${_spEsc(statusDetail)}">
                <span class="sp-status-dot ${dotClass}"></span>
                <span class="sp-status-txt"><strong>${_spEsc(statusLabel)}</strong> &ndash; ${_spEsc(statusDetail)}</span>
            </div>

            <div class="sp-kebab-wrap" onclick="event.stopPropagation();">
                <button type="button" class="sp-kebab-btn" onclick="toggleSpCardMenu('${menuDomId}', event)" title="Asset options" aria-label="Asset options">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor">
                        <circle cx="12" cy="5" r="2"/>
                        <circle cx="12" cy="12" r="2"/>
                        <circle cx="12" cy="19" r="2"/>
                    </svg>
                </button>
                <div id="${menuDomId}" class="sp-kebab-menu">
                    <button type="button" class="sp-kebab-item" onclick="closeAllSpCardMenus(); window.location.href='${manageUrl}'">
                        ${manageLabel}
                    </button>
                    <button type="button" class="sp-kebab-item" onclick="closeAllSpCardMenus(); openImage3Modal(${id})">
                        View Incidents &amp; Details
                    </button>
                    ${canAdmin ? `
                    <button type="button" class="sp-kebab-item" onclick="spToggleServerMaintenance(${id}, ${isMaint}, '${ctx}')">
                        ${isMaint ? 'Disable Maintenance' : 'Enable Maintenance'}
                    </button>` : ''}
                    ${(isDown && isRecentFail) ? `
                    <button type="button" class="sp-kebab-item" onclick="spViewAgentCrashLogs(${id}, '${nameJs}')">
                        View Last 20 Agent Logs
                    </button>` : ''}
                    ${canAdmin ? `
                    <button type="button" class="sp-kebab-item sp-kebab-danger" onclick="spDeleteServer(${id}, '${ctx}')">
                        Delete Asset
                    </button>` : ''}
                </div>
            </div>
        </div>
    </div>`;
}

function spUpdateModalFilterSummary(count, sev, days) {
    const el = document.getElementById('i3-filter-summary');
    if (!el) return;
    const typeLabels = { all: 'All Types', critical: 'Critical', warning: 'Warning', info: 'Info' };
    const tLabel = typeLabels[(sev || 'all').toLowerCase()] || 'All Types';
    const dNum = (days === 0 || days === '0') ? 0 : parseInt(days || '30', 10);
    const dLabel = dNum === 1 ? 'Last 24 Hours' : (dNum > 0 ? `Last ${dNum} Days` : 'All Time');
    el.textContent = `${tLabel} · ${dLabel} · ${count} alert(s)`;
}

function spFilterAlertsLocally(rawAlerts, sev, days) {
    const list = Array.isArray(rawAlerts) ? rawAlerts : [];
    const s = (sev || 'all').toLowerCase();
    const dNum = (days === 0 || days === '0') ? 0 : parseInt(days || '30', 10);
    const cutoffMs = dNum > 0 ? (Date.now() - dNum * 24 * 60 * 60 * 1000) : 0;
    return list.filter((al) => {
        const alSev = String(al.severity || 'info').toLowerCase();
        if (s === 'critical' && alSev !== 'critical') return false;
        if (s === 'warning' && !['warning', 'medium', 'high'].includes(alSev)) return false;
        if (s === 'info' && !['info', 'low'].includes(alSev)) return false;
        if (cutoffMs > 0) {
            const tsVal = al.last_seen || al.updated_at || al.created_at;
            if (tsVal) {
                const parsed = Date.parse(tsVal);
                if (!Number.isNaN(parsed) && parsed < cutoffMs) return false;
            }
        }
        return true;
    });
}

async function spApplyModalIncidentFilters(opts = {}) {
    const sid = window._spActiveModalServerId;
    if (!sid) return;
    const typeEl = document.getElementById('i3-filter-type');
    const daysEl = document.getElementById('i3-filter-days');
    const applyBtn = document.getElementById('i3-apply-btn');
    const sev = typeEl ? typeEl.value : 'all';
    const days = daysEl ? daysEl.value : '30';
    const srv = window._spActiveModalSrv || { id: sid };
    const reqSeq = (window._spModalFilterSeq = (window._spModalFilterSeq || 0) + 1);
    const prevBtnHtml = applyBtn ? (applyBtn.dataset.origHtml || applyBtn.innerHTML) : '';
    if (applyBtn && !applyBtn.dataset.origHtml) {
        applyBtn.dataset.origHtml = prevBtnHtml;
    }

    if (!opts.silent && applyBtn) {
        applyBtn.disabled = true;
        applyBtn.innerHTML = 'Filtering...';
    }
    try {
        const raw = await apiFetch(
            `/api/servers/${sid}/incidents?status=all&severity=${encodeURIComponent(sev)}&days=${encodeURIComponent(days)}&limit=500`
        );
        const payload = (raw && typeof raw.json === 'function') ? await raw.json() : raw;
        if (reqSeq !== window._spModalFilterSeq) return;
        if (payload && Array.isArray(payload.items)) {
            const items = spFilterAlertsLocally(payload.items, sev, 0);
            let displayedCount = items.length;
            if (typeof window.renderModalIncidentsList === 'function') {
                const renderedCount = window.renderModalIncidentsList(items, srv, sev);
                if (typeof renderedCount === 'number' && !Number.isNaN(renderedCount)) {
                    displayedCount = renderedCount;
                }
            }
            spUpdateModalFilterSummary(displayedCount, sev, days);
        }
    } catch (e) {
        console.warn('Incident filter fetch failed:', e);
        if (!opts.silent && typeof showToast === 'function') {
            showToast('Failed to apply alert filter', 'error');
        }
    } finally {
        if (applyBtn && reqSeq === window._spModalFilterSeq) {
            applyBtn.disabled = false;
            if (applyBtn.dataset.origHtml) applyBtn.innerHTML = applyBtn.dataset.origHtml;
        }
    }
}

function spResetModalIncidentFilters() {
    const typeEl = document.getElementById('i3-filter-type');
    const daysEl = document.getElementById('i3-filter-days');
    if (typeEl) typeEl.value = 'all';
    if (daysEl) daysEl.value = '30';
    return spApplyModalIncidentFilters();
}

function spGetSavedView(storageKey, fallback = 'grid') {
    try {
        const val = localStorage.getItem(storageKey);
        return (val === 'list' || val === 'grid') ? val : fallback;
    } catch (_) {
        return fallback;
    }
}

function spApplyContainerView(containerId, view, btnGridId, btnListId, storageKey) {
    const mode = view === 'list' ? 'list' : 'grid';
    if (storageKey) {
        try { localStorage.setItem(storageKey, mode); } catch (_) {}
    }
    const btnGrid = btnGridId ? document.getElementById(btnGridId) : null;
    const btnList = btnListId ? document.getElementById(btnListId) : null;
    if (btnGrid && btnList) {
        btnGrid.classList.toggle('active', mode === 'grid');
        btnList.classList.toggle('active', mode === 'list');
        btnGrid.style.background = '';
        btnGrid.style.color = '';
        btnList.style.background = '';
        btnList.style.color = '';
    }
    const container = document.getElementById(containerId);
    if (container) {
        if (mode === 'list') {
            container.classList.add('view-is-list');
            container.style.display = 'flex';
            container.style.flexDirection = 'column';
            container.style.gap = '8px';
            container.style.gridTemplateColumns = 'none';
        } else {
            container.classList.remove('view-is-list');
            container.style.display = 'grid';
            container.style.flexDirection = '';
            container.style.gap = '';
            container.style.gridTemplateColumns = '';
        }
    }
    return mode;
}

// =====================================================================
// ASSET MODAL INCIDENT MULTI-SELECT & MARK ALL CLOSED HELPERS
// =====================================================================
window._spModalSelectedIds = window._spModalSelectedIds || new Set();
window._spModalVisibleIncIds = window._spModalVisibleIncIds || [];

function spSyncModalSelectionBar() {
    const selSet = window._spModalSelectedIds;
    const visIds = window._spModalVisibleIncIds || [];
    const selCount = selSet.size;

    const bar = document.getElementById('i3-modal-bulk-bar');
    if (bar) {
        bar.style.display = visIds.length > 0 ? 'flex' : 'none';
    }
    const countEl = document.getElementById('i3-modal-sel-count');
    if (countEl) {
        countEl.textContent = `${selCount} selected`;
    }
    const masterCb = document.getElementById('i3-modal-select-all');
    if (masterCb) {
        const selectedVisible = visIds.filter(id => selSet.has(id)).length;
        masterCb.checked = visIds.length > 0 && selectedVisible === visIds.length;
        masterCb.indeterminate = selectedVisible > 0 && selectedVisible < visIds.length;
    }
    document.querySelectorAll('#i3-modal-bulk-bar .sp-bulk-btn').forEach(btn => {
        btn.disabled = selCount === 0;
    });
}

function spSetModalVisibleIncidentIds(ids) {
    const validIds = (ids || []).map(x => Number(x)).filter(x => !Number.isNaN(x) && x > 0);
    window._spModalVisibleIncIds = validIds;
    const visibleSet = new Set(validIds);
    for (const existingId of Array.from(window._spModalSelectedIds)) {
        if (!visibleSet.has(existingId)) {
            window._spModalSelectedIds.delete(existingId);
        }
    }
    document.querySelectorAll('#i3-incidents-list .inc-checkbox[data-inc-id]').forEach(cb => {
        const idNum = Number(cb.getAttribute('data-inc-id'));
        cb.checked = window._spModalSelectedIds.has(idNum);
    });
    spSyncModalSelectionBar();
}

function spToggleModalIncidentSelect(incId, checkbox, ev) {
    if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
    const idNum = Number(incId);
    if (Number.isNaN(idNum) || idNum <= 0) return;
    if (checkbox && checkbox.checked) {
        window._spModalSelectedIds.add(idNum);
    } else {
        window._spModalSelectedIds.delete(idNum);
    }
    spSyncModalSelectionBar();
}

function spToggleModalSelectAllIncidents(masterCheckbox) {
    const checkAll = !!(masterCheckbox && masterCheckbox.checked);
    const visIds = window._spModalVisibleIncIds || [];
    if (checkAll) {
        visIds.forEach(id => window._spModalSelectedIds.add(id));
    } else {
        window._spModalSelectedIds.clear();
    }
    document.querySelectorAll('#i3-incidents-list .inc-checkbox[data-inc-id]').forEach(cb => {
        cb.checked = checkAll;
    });
    spSyncModalSelectionBar();
}

function spClearModalIncidentSelection() {
    window._spModalSelectedIds.clear();
    document.querySelectorAll('#i3-incidents-list .inc-checkbox[data-inc-id]').forEach(cb => {
        cb.checked = false;
    });
    spSyncModalSelectionBar();
}

async function spBulkModalIncidentAction(action) {
    const ids = Array.from(window._spModalSelectedIds || []);
    if (!ids.length) {
        if (typeof showToast === 'function') showToast('Select at least one alert first', 'warning');
        return;
    }
    const payload = { ids: ids, action: action };
    if (action === 'false_positive' || action === 'true_positive') {
        const msg = action === 'false_positive' ? 'Enter reason for False Positive:' : 'Enter notes for True Positive investigation:';
        const reason = prompt(msg);
        if (reason === null) return;
        payload.reason = reason;
        payload.note = reason;
    } else if (action === 'close') {
        payload.note = 'Bulk closed from asset modal triage';
    }

    const actionBtns = document.querySelectorAll('#i3-modal-bulk-bar .sp-bulk-btn');
    actionBtns.forEach(b => { b.disabled = true; });
    try {
        const res = await apiFetch('/api/alerts/bulk-action', {
            method: 'POST',
            body: JSON.stringify(payload)
        });
        if (res && res.ok === false) {
            if (typeof showToast === 'function') showToast(res.message || 'Bulk action failed', 'error');
            return;
        }
        spClearModalIncidentSelection();
        if (typeof showToast === 'function') {
            showToast((res && res.message) || `Updated ${ids.length} alert(s)`, 'success');
        }
        await spApplyModalIncidentFilters({ silent: true });
        if (typeof loadDashboardData === 'function') loadDashboardData();
        if (typeof loadServers === 'function') loadServers({ silent: true });
    } catch (e) {
        if (typeof showToast === 'function') showToast('Failed to execute bulk action', 'error');
    } finally {
        spSyncModalSelectionBar();
    }
}

async function resolveAllServerAlerts() {
    const sid = window._spActiveModalServerId || (typeof activeModalServerId !== 'undefined' ? activeModalServerId : null);
    if (!sid) return;
    const btn = document.getElementById('i3-mark-all-closed-btn');
    const prevTxt = btn ? btn.innerText : '';
    if (btn) {
        btn.disabled = true;
        btn.innerText = 'Closing...';
    }
    try {
        const res = await apiFetch(`/api/servers/${sid}/alerts/resolve-all`, {
            method: 'POST'
        });
        if (res && res.ok === false) {
            if (typeof showToast === 'function') showToast(res.message || 'Failed to close alerts', 'error');
            return;
        }
        spClearModalIncidentSelection();
        const closedCnt = (res && typeof res.resolved_count === 'number') ? res.resolved_count : null;
        if (typeof showToast === 'function') {
            showToast(
                closedCnt !== null
                    ? `All active alerts closed (${closedCnt} updated)`
                    : 'All alerts for this server marked as closed',
                'success'
            );
        }
        await spApplyModalIncidentFilters({ silent: true });
        if (typeof loadDashboardData === 'function') loadDashboardData();
        if (typeof loadServers === 'function') loadServers({ silent: true });
    } catch (e) {
        if (typeof showToast === 'function') showToast('Failed to close alerts', 'error');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerText = prevTxt || 'Mark All Closed';
        }
    }
}

function spEscapeHtmlDb(val) {
    return String(val === null || val === undefined ? '' : val)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

const _SP_HBA_RISK_META = {
    hba_trust_auth: {
        title: "Passwordless 'trust' Authentication Allowed",
        severity: 'CRITICAL',
        impact: 'Any matching client can authenticate as any database role without supplying a password or certificate.',
        fix: "Replace 'trust' in pg_hba.conf with 'scram-sha-256' (or 'peer' for local Unix socket admin connections), verify a working login session stays open, then run SELECT pg_reload_conf();",
    },
    hba_open_cidr: {
        title: 'Wildcard Network CIDR (0.0.0.0/0, ::/0, or all)',
        severity: 'HIGH',
        impact: 'Accepts DB login attempts from every IP address instead of restricting connections to approved application and DBA subnets.',
        fix: 'Replace 0.0.0.0/0 or ::/0 in pg_hba.conf with explicit application/management CIDR ranges (for example 10.0.0.0/24), then run SELECT pg_reload_conf();',
    },
    hba_plaintext_password: {
        title: "Cleartext 'password' Authentication Method",
        severity: 'HIGH',
        impact: "Clients transmit cleartext credentials during login when method is 'password' instead of salted SCRAM challenge-response.",
        fix: "Change method from 'password' to 'scram-sha-256' paired with 'hostssl', ensure roles use SCRAM hashes, and reload PostgreSQL.",
    },
    hba_unencrypted_host: {
        title: "Unencrypted TCP ('host' / 'hostnossl') Allowed Over Network",
        severity: 'WARNING',
        impact: "Non-loopback client connections can connect over plain TCP without enforcing TLS encryption ('hostssl').",
        fix: "Ensure ssl = 'on' in postgresql.conf and change non-loopback 'host' / 'hostnossl' entries in pg_hba.conf to 'hostssl'.",
    },
    hba_weak_md5: {
        title: "Legacy 'md5' Authentication Method",
        severity: 'WARNING',
        impact: 'MD5 password authentication uses legacy hashing rather than modern salted SCRAM-SHA-256.',
        fix: "Set password_encryption = 'scram-sha-256', update pg_hba.conf rules from 'md5' to 'scram-sha-256', rotate role passwords, and run SELECT pg_reload_conf();",
    },
};

window._spDbInstancesByDomId = window._spDbInstancesByDomId || {};
window._spDbContextState = window._spDbContextState || {};

function _spEscJsStr(val) {
    return String(val == null ? '' : val)
        .replace(/\\/g, '\\\\')
        .replace(/'/g, "\\'")
        .replace(/"/g, '&quot;');
}

function spToggleHbaRiskPanel(btnEl, cardDomId, riskCode) {
    if (typeof event !== 'undefined' && event && event.stopPropagation) {
        event.stopPropagation();
    }
    const drawer = document.getElementById(`${cardDomId}-hba-drawer`);
    if (!drawer) return;

    const currentRisk = drawer.getAttribute('data-open-risk') || '';
    if (drawer.style.display === 'block' && currentRisk === riskCode) {
        drawer.style.display = 'none';
        drawer.setAttribute('data-open-risk', '');
        if (btnEl) btnEl.style.boxShadow = '';
        return;
    }

    const inst = (window._spDbInstancesByDomId && window._spDbInstancesByDomId[cardDomId]) || {};
    const meta = _SP_HBA_RISK_META[riskCode] || {
        title: riskCode,
        severity: 'WARNING',
        impact: 'Potential authentication or network exposure found during read-only pg_hba.conf inspection.',
        fix: 'Review pg_hba.conf rules manually with your DBA and run SELECT pg_reload_conf();',
    };

    const details = Array.isArray(inst.hba_risk_details) ? inst.hba_risk_details : [];
    const matchingLines = details.filter(d => Array.isArray(d.risks) && d.risks.includes(riskCode));
    const hbaFile = inst.hba_file || (matchingLines[0] && matchingLines[0].file) || (inst.data_dir ? `${inst.data_dir}/pg_hba.conf` : (inst.config_file || 'pg_hba.conf'));

    const sevBg = meta.severity === 'CRITICAL' ? 'rgba(239,68,68,0.22)' : (meta.severity === 'HIGH' ? 'rgba(249,115,22,0.2)' : 'rgba(245,158,11,0.18)');
    const sevFg = meta.severity === 'CRITICAL' ? '#fca5a5' : (meta.severity === 'HIGH' ? '#fdba74' : '#fcd34d');

    const scopeLabels = {
        wildcard_all: 'Open / Wildcard (any IP)',
        cidr_subnet: 'Remote CIDR subnet',
        loopback: 'Loopback only',
        local_socket: 'Local Unix socket',
    };

    const linesHtml = matchingLines.length > 0
        ? `<div style="margin-top:8px; overflow-x:auto; border:1px solid rgba(255,255,255,0.08); border-radius:4px; background:rgba(0,0,0,0.35)">
            <table style="width:100%; border-collapse:collapse; font-size:10.5px; font-family:monospace; text-align:left">
                <thead style="background:rgba(255,255,255,0.04); color:#cbd5e1; font-size:9.5px">
                    <tr>
                        <th style="padding:4px 7px">Line</th>
                        <th style="padding:4px 7px">Conn Type</th>
                        <th style="padding:4px 7px">DB Scope</th>
                        <th style="padding:4px 7px">Role Scope</th>
                        <th style="padding:4px 7px">Network Scope</th>
                        <th style="padding:4px 7px">Auth Method</th>
                        <th style="padding:4px 7px">Flags</th>
                    </tr>
                </thead>
                <tbody>
                    ${matchingLines.map(ln => `<tr style="border-top:1px solid rgba(255,255,255,0.05); color:#e2e8f0">
                        <td style="padding:4px 7px; color:#fca5a5; font-weight:700">:${spEscapeHtmlDb(ln.line)}</td>
                        <td style="padding:4px 7px">${spEscapeHtmlDb(ln.type)}</td>
                        <td style="padding:4px 7px">${spEscapeHtmlDb(ln.db_scope || 'scoped')}</td>
                        <td style="padding:4px 7px">${spEscapeHtmlDb(ln.user_scope || 'scoped')}</td>
                        <td style="padding:4px 7px; color:#fcd34d">${spEscapeHtmlDb(scopeLabels[ln.scope] || ln.scope || 'subnet')}</td>
                        <td style="padding:4px 7px; color:#f87171; font-weight:700">${spEscapeHtmlDb(ln.auth)}</td>
                        <td style="padding:4px 7px; color:#94a3b8">${spEscapeHtmlDb(Array.isArray(ln.risks) ? ln.risks.join(', ') : '')}</td>
                    </tr>`).join('')}
                </tbody>
            </table>
           </div>`
        : `<div style="margin-top:6px; font-size:10.5px; color:#cbd5e1; background:rgba(0,0,0,0.28); padding:6px 8px; border-radius:4px">
            Matched via read-only scan of <code style="color:#93c5fd">${spEscapeHtmlDb(hbaFile)}</code>. Line-by-line excerpts populate automatically on next agent telemetry cycle (v2.2.5+); to inspect locally on host run: <code style="color:#e2e8f0">grep -nE 'trust|md5|password|0\\.0\\.0\\.0|::/0' ${spEscapeHtmlDb(hbaFile)}</code>
           </div>`;

    drawer.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; flex-wrap:wrap">
            <div style="display:flex; align-items:center; gap:7px; flex-wrap:wrap">
                <span style="background:${sevBg}; color:${sevFg}; border:1px solid ${sevFg}55; font-size:9.5px; font-weight:700; padding:1px 6px; border-radius:3px">${meta.severity}</span>
                <strong style="font-size:11.5px; color:#fecaca">${spEscapeHtmlDb(meta.title)}</strong>
                <code style="font-size:10px; color:#94a3b8">(${spEscapeHtmlDb(riskCode)})</code>
            </div>
            <button type="button" onclick="event.stopPropagation(); spToggleHbaRiskPanel(null, '${_spEscJsStr(cardDomId)}', '${_spEscJsStr(riskCode)}')" style="background:transparent; border:1px solid rgba(255,255,255,0.15); color:#cbd5e1; font-size:10px; padding:1px 7px; border-radius:4px; cursor:pointer">Close ✕</button>
        </div>
        <div style="margin-top:5px; font-size:11px; color:#e2e8f0; line-height:1.45">
            <b>Impact:</b> ${spEscapeHtmlDb(meta.impact)}
        </div>
        <div style="margin-top:4px; font-size:10.5px; color:#cbd5e1">
            <b>Config File:</b> <code style="color:#93c5fd">${spEscapeHtmlDb(hbaFile)}</code>
        </div>
        ${linesHtml}
        <div style="margin-top:6px; font-size:10.5px; color:#86efac; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.25); padding:5px 8px; border-radius:4px">
            <b>Recommended DBA Fix (Read-Only Advice):</b> ${spEscapeHtmlDb(meta.fix)}
        </div>
    `;
    drawer.setAttribute('data-open-risk', riskCode);
    drawer.style.display = 'block';
}

function spRenderDbInstances(containerId, countBadgeId, instances, options) {
    const box = document.getElementById(containerId);
    const badge = countBadgeId ? document.getElementById(countBadgeId) : null;
    const list = Array.isArray(instances) ? instances : [];
    const opts = options || {};
    const dbCtxId = opts.ctxId || (containerId === 'detail-db-instances-list' ? 'detail' : 'modal');
    if (badge) {
        badge.textContent = String(list.length);
    }
    const tabBadge = document.getElementById('i3-tab-db-badge');
    if (tabBadge) {
        tabBadge.textContent = list.length > 0 ? `(${list.length})` : '';
    }
    if (!box) return;

    if (!window._spDbContextState[dbCtxId]) {
        window._spDbContextState[dbCtxId] = {};
    }
    window._spDbContextState[dbCtxId].instances = list;
    spPopulateDbAlertsPortOptions(dbCtxId, list);

    if (list.length === 0) {
        box.innerHTML = `<div style="text-align:center; padding:22px; color:var(--text2); font-size:12px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.1); border-radius:6px">
            No database instances discovered on this host yet.<br>
            <span style="font-size:11px; opacity:0.8">Universal Read-Only DB SIEM discovers PostgreSQL clusters (&amp; MongoDB/MySQL/Redis inventory) automatically without DB logins or queries.</span>
        </div>`;
        return;
    }

    box.innerHTML = list.map((inst, idx) => {
        const cardDomId = `${containerId}-card-${idx}`;
        window._spDbInstancesByDomId[cardDomId] = inst;

        const eng = spEscapeHtmlDb((inst.db_engine || 'unknown').toUpperCase());
        const port = inst.port ? spEscapeHtmlDb(inst.port) : 'N/A';
        const ver = inst.version ? `v${spEscapeHtmlDb(inst.version)}` : 'v?';
        const pid = inst.pid ? `PID ${spEscapeHtmlDb(inst.pid)}` : 'Stopped / Unknown PID';
        const user = spEscapeHtmlDb(inst.user || 'unknown');
        const pstatus = String(inst.parser_status || '').toLowerCase();
        const isQueued = pstatus === 'adapter_queued';
        const isContainerStdout = pstatus === 'container_stdout';
        const isReady = Boolean(inst.audit_ready);

        let statusColor = 'var(--amber)';
        let statusBg = 'rgba(245,158,11,0.16)';
        let statusLabel = 'NEEDS AUDIT CONFIG';
        if (isQueued) {
            statusColor = '#38bdf8';
            statusBg = 'rgba(56,189,248,0.16)';
            statusLabel = 'ADAPTER QUEUED (INVENTORY ONLY)';
        } else if (isContainerStdout) {
            statusColor = '#38bdf8';
            statusBg = 'rgba(56,189,248,0.16)';
            statusLabel = 'CONTAINER (STDOUT LOG)';
        } else if (isReady) {
            statusColor = 'var(--green)';
            statusBg = 'rgba(16,185,129,0.16)';
            statusLabel = 'AUDIT READY';
        }

        const risks = Array.isArray(inst.hba_risks) ? inst.hba_risks : [];
        const risksHtml = risks.length > 0
            ? `<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:6px; align-items:center">
                <span style="font-size:10.5px; color:#f87171; font-weight:700">pg_hba Posture Risks:</span>
                ${risks.map(r => `<button type="button" onclick="spToggleHbaRiskPanel(this, '${_spEscJsStr(cardDomId)}', '${_spEscJsStr(r)}')" title="Click to inspect exact pg_hba.conf lines &amp; remediation" style="background:rgba(239,68,68,0.18); color:#fca5a5; border:1px solid rgba(239,68,68,0.45); font-size:10px; padding:2px 7px; border-radius:4px; font-family:monospace; cursor:pointer; display:inline-flex; align-items:center; gap:4px">${spEscapeHtmlDb(r)} <span style="opacity:0.75; font-size:9px">▾</span></button>`).join('')}
                <span style="font-size:9.5px; color:#94a3b8">(click risk for line details)</span>
               </div>
               <div id="${cardDomId}-hba-drawer" data-open-risk="" style="display:none; margin-top:8px; background:rgba(239,68,68,0.08); border:1px solid rgba(239,68,68,0.35); border-radius:5px; padding:9px 11px"></div>`
            : '';

        const issues = Array.isArray(inst.readiness_issues) ? inst.readiness_issues : [];
        let issuesHtml = '';
        if (isContainerStdout) {
            issuesHtml = `<div style="margin-top:8px; background:rgba(56,189,248,0.08); border:1px solid rgba(56,189,248,0.28); border-radius:4px; padding:7px 10px; font-size:11px; color:#bae6fd">
                <b>Container Runtime Mode:</b> ${spEscapeHtmlDb(issues[0] || 'Logs are written to Docker/container stdout rather than a host file.')}
            </div>`;
        } else if (!isQueued && issues.length > 0) {
            const sqlParts = [];
            if (issues.some(x => String(x).includes('logging_collector'))) sqlParts.push("ALTER SYSTEM SET logging_collector='on';");
            if (issues.some(x => String(x).includes('log_connections'))) sqlParts.push("ALTER SYSTEM SET log_connections='on';");
            if (issues.some(x => String(x).includes('log_disconnections'))) sqlParts.push("ALTER SYSTEM SET log_disconnections='on';");
            if (issues.some(x => String(x).includes('log_statement'))) sqlParts.push("ALTER SYSTEM SET log_statement='ddl';");
            const dbaSql = sqlParts.length ? `${sqlParts.join(' ')} SELECT pg_reload_conf();` : "ALTER SYSTEM SET log_connections='on'; ALTER SYSTEM SET log_disconnections='on'; ALTER SYSTEM SET log_statement='ddl'; SELECT pg_reload_conf();";
            issuesHtml = `<div style="margin-top:8px; background:rgba(245,158,11,0.08); border:1px solid rgba(245,158,11,0.28); border-radius:4px; padding:7px 10px; font-size:11px; color:#fcd34d">
                <b>Missing Audit Settings:</b> ${issues.map(i => spEscapeHtmlDb(i)).join(' · ')}
                <div style="margin-top:4px; font-family:monospace; font-size:10px; color:#cbd5e1; background:rgba(0,0,0,0.35); padding:4px 6px; border-radius:3px; overflow-x:auto">
                    DBA Read-Only Guidance: ${spEscapeHtmlDb(dbaSql)}
                </div>
               </div>`;
        }

        const pgMeta = (inst.db_engine || '').toLowerCase() === 'postgresql'
            ? `<div style="display:flex; flex-wrap:wrap; gap:10px; font-size:11px; color:var(--text2); margin-top:6px">
                <span>log_statement: <b style="color:var(--text)">${spEscapeHtmlDb(inst.log_statement || 'none')}</b></span>
                <span>log_connections: <b style="color:var(--text)">${spEscapeHtmlDb(inst.log_connections || 'off')}</b></span>
                <span>log_disconnections: <b style="color:var(--text)">${spEscapeHtmlDb(inst.log_disconnections || 'off')}</b></span>
                <span>collector: <b style="color:var(--text)">${spEscapeHtmlDb(inst.log_collector || 'off')}</b></span>
                <span>ssl: <b style="color:var(--text)">${spEscapeHtmlDb(inst.ssl || 'off')}</b></span>
                <span>auth: <b style="color:var(--text)">${spEscapeHtmlDb(inst.password_encryption || 'default')}</b></span>
               </div>`
            : '';

        const portNumAttr = inst.port ? Number(inst.port) : '';
        const alertsBtnHtml = `<button type="button" onclick="event.stopPropagation(); spOpenDbAlertsForInstance('${_spEscJsStr(dbCtxId)}', '${portNumAttr}', '${_spEscJsStr(inst.instance_id || '')}')" title="Open DB Alerts filtered to ${inst.port ? 'Port ' + inst.port : 'this instance'}" style="background:rgba(168,85,247,0.16); color:#d8b4fe; border:1px solid rgba(168,85,247,0.45); font-size:10px; font-weight:700; padding:2px 8px; border-radius:4px; cursor:pointer">🚨 DB Alerts</button>`;

        return `<div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.08); border-left:3px solid ${statusColor}; border-radius:6px; padding:12px 14px; margin-bottom:10px">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap">
                    <span style="background:rgba(0,229,255,0.14); color:var(--cyan); border:1px solid rgba(0,229,255,0.3); font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; font-family:monospace">${eng} ${ver}</span>
                    <strong style="font-size:13px; color:var(--text); font-family:monospace">PORT ${port}</strong>
                    <span style="font-size:11px; color:var(--text2)">(${pid} · User: ${user})</span>
                    <span style="background:rgba(16,185,129,0.12); color:#6ee7b7; border:1px solid rgba(16,185,129,0.3); font-size:9.5px; font-weight:700; padding:1px 5px; border-radius:3px">100% READ-ONLY</span>
                </div>
                <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap">
                    ${alertsBtnHtml}
                    <span style="background:${statusBg}; color:${statusColor}; border:1px solid ${statusColor}55; font-size:10px; font-weight:700; padding:2px 8px; border-radius:4px">${statusLabel}</span>
                </div>
            </div>
            <div style="margin-top:6px; font-size:11px; font-family:monospace; color:var(--text2)">
                <div><b>Data Dir:</b> <span style="color:var(--text)">${spEscapeHtmlDb(inst.data_dir || 'N/A')}</span></div>
                <div><b>Active Log:</b> <span style="color:var(--text)">${spEscapeHtmlDb(inst.active_log_file || (isContainerStdout ? 'Container stdout/stderr (no host log)' : 'None detected'))}</span></div>
            </div>
            ${pgMeta}
            ${risksHtml}
            ${issuesHtml}
        </div>`;
    }).join('');
}

async function spRefreshDbInstances(serverId, containerId = 'i3t-databases-list', countBadgeId = 'i3-db-count', sessionsContainerId = 'i3t-db-sessions-list', sessionsBadgeId = 'i3-db-sessions-count', alertsMountId = null) {
    if (!serverId) return;
    const dbCtxId = containerId === 'detail-db-instances-list' ? 'detail' : 'modal';
    const resolvedAlertsMount = alertsMountId || (dbCtxId === 'detail' ? 'detail-db-alerts-panel' : 'i3t-db-alerts-panel');
    if (!window._spDbContextState[dbCtxId]) window._spDbContextState[dbCtxId] = {};
    window._spDbContextState[dbCtxId].serverId = serverId;
    window._spDbContextState[dbCtxId].alertsMountId = resolvedAlertsMount;

    try {
        const [instRes, sessRes] = await Promise.all([
            apiFetch(`/api/servers/${serverId}/db-instances`),
            document.getElementById(sessionsContainerId)
                ? apiFetch(`/api/servers/${serverId}/db-sessions?limit=100`).catch(() => ({ sessions: [] }))
                : Promise.resolve(null),
        ]);
        spRenderDbInstances(containerId, countBadgeId, (instRes && instRes.instances) || [], { ctxId: dbCtxId });
        if (sessRes && document.getElementById(sessionsContainerId)) {
            spRenderDbSessions(sessionsContainerId, sessionsBadgeId, sessRes.sessions || [], {
                serverId,
                distinctUsers: sessRes.distinct_users || [],
                selectedUser: ((window._spDbSessMeta || {})[sessionsContainerId] || {}).selectedUser || '',
                selectedPort: ((window._spDbSessMeta || {})[sessionsContainerId] || {}).selectedPort || '',
                selectedStatus: ((window._spDbSessMeta || {})[sessionsContainerId] || {}).selectedStatus || '',
            });
        }
        if (document.getElementById(resolvedAlertsMount)) {
            spEnsureDbAlertsMounted(dbCtxId, resolvedAlertsMount, serverId);
            spLoadDbAlerts(dbCtxId, { silent: true });
        }
    } catch (e) {
        console.warn('Failed to load DB SIEM inventory:', e);
    }
}

function spSwitchDbSubView(ctxId, viewName) {
    const invEl = document.getElementById(`${ctxId}-db-subview-inventory`);
    const alEl = document.getElementById(`${ctxId}-db-subview-alerts`);
    const btnInv = document.getElementById(`${ctxId}-db-tab-inventory`);
    const btnAl = document.getElementById(`${ctxId}-db-tab-alerts`);
    const showAlerts = viewName === 'alerts';
    if (invEl) invEl.style.display = showAlerts ? 'none' : 'block';
    if (alEl) alEl.style.display = showAlerts ? 'block' : 'none';
    if (btnInv) {
        btnInv.style.background = showAlerts ? 'transparent' : 'rgba(0,229,255,0.16)';
        btnInv.style.color = showAlerts ? 'var(--text2, #94a3b8)' : 'var(--cyan, #22d3ee)';
        btnInv.style.borderColor = showAlerts ? 'rgba(255,255,255,0.12)' : 'rgba(0,229,255,0.45)';
    }
    if (btnAl) {
        btnAl.style.background = showAlerts ? 'rgba(168,85,247,0.24)' : 'transparent';
        btnAl.style.color = showAlerts ? '#e9d5ff' : 'var(--text2, #94a3b8)';
        btnAl.style.borderColor = showAlerts ? 'rgba(168,85,247,0.55)' : 'rgba(255,255,255,0.12)';
    }
    if (showAlerts) {
        if (!window._spDbContextState[ctxId]) window._spDbContextState[ctxId] = {};
        const st = window._spDbContextState[ctxId];
        const mountId = st.alertsMountId || (ctxId === 'detail' ? 'detail-db-alerts-panel' : 'i3t-db-alerts-panel');
        const sid = st.serverId || (typeof activeModalServerId !== 'undefined' ? activeModalServerId : null) || (typeof serverId !== 'undefined' ? serverId : null);
        if (mountId && sid) {
            spEnsureDbAlertsMounted(ctxId, mountId, sid);
            spLoadDbAlerts(ctxId);
        }
    }
}

function spOpenDbAlertsForInstance(ctxId, port, instanceId) {
    if (!window._spDbContextState[ctxId]) window._spDbContextState[ctxId] = {};
    const st = window._spDbContextState[ctxId];
    const mountId = st.alertsMountId || (ctxId === 'detail' ? 'detail-db-alerts-panel' : 'i3t-db-alerts-panel');
    const sid = st.serverId || (typeof activeModalServerId !== 'undefined' ? activeModalServerId : null) || (typeof serverId !== 'undefined' ? serverId : null);
    if (mountId && sid) {
        spEnsureDbAlertsMounted(ctxId, mountId, sid);
    }
    const portSel = document.getElementById(`${ctxId}-db-al-port`);
    if (portSel) {
        if (port) {
            if (!Array.from(portSel.options || []).some(o => o.value === String(port))) {
                const opt = document.createElement ? document.createElement('option') : null;
                if (opt) {
                    opt.value = String(port);
                    opt.textContent = `PORT ${port}`;
                    portSel.appendChild(opt);
                } else {
                    portSel.innerHTML += `<option value="${spEscapeHtmlDb(port)}">PORT ${spEscapeHtmlDb(port)}</option>`;
                }
            }
            portSel.value = String(port);
        } else {
            portSel.value = '';
        }
    }
    spSwitchDbSubView(ctxId, 'alerts');
}

function spPopulateDbAlertsPortOptions(ctxId, instances, availablePorts) {
    const portSel = document.getElementById(`${ctxId}-db-al-port`);
    if (!portSel) return;
    const prev = portSel.value;
    const portMap = {};
    (Array.isArray(instances) ? instances : []).forEach(inst => {
        if (inst && inst.port) {
            const eng = String(inst.db_engine || 'pg').toUpperCase();
            const ver = inst.version ? ` v${inst.version}` : '';
            portMap[String(inst.port)] = `PORT ${inst.port} (${eng}${ver})`;
        }
    });
    (Array.isArray(availablePorts) ? availablePorts : []).forEach(p => {
        if (p && !portMap[String(p)]) {
            portMap[String(p)] = `PORT ${p}`;
        }
    });
    const keys = Object.keys(portMap).sort((a, b) => Number(a) - Number(b));
    portSel.innerHTML = `<option value="">All DB Ports</option>` + keys.map(k => `<option value="${spEscapeHtmlDb(k)}">${spEscapeHtmlDb(portMap[k])}</option>`).join('');
    if (prev && portMap[prev]) portSel.value = prev;
}

function spEnsureDbAlertsMounted(ctxId, mountId, serverId) {
    const box = document.getElementById(mountId);
    if (!box) return;
    if (!window._spDbContextState[ctxId]) window._spDbContextState[ctxId] = {};
    const ctxState = window._spDbContextState[ctxId];
    const switchedServer = Boolean(ctxState.mountedServerId && ctxState.mountedServerId !== serverId);
    ctxState.serverId = serverId;
    ctxState.mountedServerId = serverId;
    ctxState.alertsMountId = mountId;
    if (!ctxState.selectedIds || switchedServer) ctxState.selectedIds = new Set();
    if (!ctxState.density) ctxState.density = 'compact';
    if (!ctxState.page || switchedServer) ctxState.page = 1;

    if (box.getAttribute('data-mounted') === '1') {
        if (switchedServer) {
            const pEl = document.getElementById(`${ctxId}-db-al-port`);
            const rEl = document.getElementById(`${ctxId}-db-al-rule`);
            if (pEl) pEl.value = '';
            if (rEl) rEl.value = '';
        }
        spPopulateDbAlertsPortOptions(ctxId, ctxState.instances || [], ctxState.availablePorts || []);
        return;
    }
    box.setAttribute('data-mounted', '1');
    box.innerHTML = `
        <div style="background:rgba(255,255,255,0.02); border:1px solid rgba(168,85,247,0.28); border-radius:8px; padding:12px 14px; margin-bottom:12px">
            <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:flex-end; justify-content:space-between">
                <div style="display:flex; gap:9px; flex:1; flex-wrap:wrap; align-items:center">
                    <div style="min-width:118px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">Status</label>
                        <select id="${ctxId}-db-al-status" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="open" selected>Open (Default)</option>
                            <option value="closed">Closed / Resolved</option>
                            <option value="all">All Statuses</option>
                        </select>
                    </div>
                    <div style="min-width:118px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">Read State</label>
                        <select id="${ctxId}-db-al-read" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="all" selected>All Read/Unread</option>
                            <option value="unread">Unread Only</option>
                            <option value="read">Read Only</option>
                        </select>
                    </div>
                    <div style="min-width:118px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">Severity</label>
                        <select id="${ctxId}-db-al-sev" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="">All Severities</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="warning">Warning</option>
                            <option value="info">Info</option>
                        </select>
                    </div>
                    <div style="min-width:126px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">Time Period</label>
                        <select id="${ctxId}-db-al-days" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="90" selected>Last 90 Days (All)</option>
                            <option value="1">Last 24 Hours</option>
                            <option value="3">Last 3 Days</option>
                            <option value="7">Last 7 Days</option>
                            <option value="15">Last 15 Days</option>
                            <option value="30">Last 30 Days</option>
                        </select>
                    </div>
                    <div style="min-width:130px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">DB Port</label>
                        <select id="${ctxId}-db-al-port" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="">All DB Ports</option>
                        </select>
                    </div>
                    <div style="min-width:140px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">DB Rule</label>
                        <select id="${ctxId}-db-al-rule" class="sp-filter-select" style="width:100%" onchange="spResetDbAlertsPageAndLoad('${ctxId}')">
                            <option value="">All DB Rules</option>
                        </select>
                    </div>
                    <div style="flex:1; min-width:165px">
                        <label style="display:block; margin-bottom:3px; font-size:10px; color:var(--text2); text-transform:uppercase">Search DB Alerts</label>
                        <input type="text" id="${ctxId}-db-al-search" placeholder="Rule, DB user, db, IP, port..." style="width:100%; background:var(--bg2, #0f172a); border:1px solid rgba(255,255,255,0.14); color:var(--text, #f8fafc); padding:5px 9px; border-radius:6px; font-size:11.5px; height:28px; box-sizing:border-box" onkeyup="spDebounceDbAlerts('${ctxId}')">
                    </div>
                </div>
                <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap">
                    <div style="display:flex; background:rgba(0,0,0,0.3); border:1px solid rgba(255,255,255,0.1); border-radius:4px; padding:2px">
                        <button type="button" id="${ctxId}-db-al-dens-compact" onclick="spSetDbAlertsDensity('${ctxId}', 'compact')" style="background:var(--cyan, #22d3ee); color:#000; border:none; padding:2px 7px; border-radius:3px; font-size:10.5px; font-weight:700; cursor:pointer">Compact</button>
                        <button type="button" id="${ctxId}-db-al-dens-comfortable" onclick="spSetDbAlertsDensity('${ctxId}', 'comfortable')" style="background:transparent; color:var(--text2, #94a3b8); border:none; padding:2px 7px; border-radius:3px; font-size:10.5px; cursor:pointer">Comfortable</button>
                    </div>
                    <button type="button" class="btn btn-glass" style="font-size:11px; padding:4px 9px; height:28px" onclick="spLoadDbAlerts('${ctxId}')">🔄 Refresh</button>
                    <button type="button" class="sp-filter-reset" style="height:28px" onclick="spResetDbAlertsFilters('${ctxId}')">↺ Reset</button>
                </div>
            </div>
            <div id="${ctxId}-db-al-summary" style="margin-top:8px; font-size:11px; color:var(--text2); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px">
                <span>Loading DB SIEM alerts...</span>
            </div>
        </div>
        <div id="${ctxId}-db-al-bulk" class="sp-modal-bulk-bar" style="display:none; margin-bottom:8px">
            <div class="sp-modal-bulk-left">
                <label class="sp-select-all-label">
                    <input type="checkbox" id="${ctxId}-db-al-select-all" class="inc-checkbox" onchange="spToggleDbAlertsSelectAll('${ctxId}', this)">
                    <span>Select All</span>
                </label>
                <span id="${ctxId}-db-al-sel-count" class="sp-sel-count-pill">0 selected</span>
            </div>
            <div class="sp-modal-bulk-actions">
                <button type="button" class="sp-bulk-btn sp-bulk-btn-close" onclick="spBulkDbAlertsAction('${ctxId}', 'close')" disabled>✓ Close Selected</button>
                <button type="button" class="sp-bulk-btn sp-bulk-btn-fp" onclick="spBulkDbAlertsAction('${ctxId}', 'false_positive')" disabled>False Positive</button>
                <button type="button" class="sp-bulk-btn sp-bulk-btn-tp" onclick="spBulkDbAlertsAction('${ctxId}', 'true_positive')" disabled>True Positive</button>
                <button type="button" class="sp-bulk-btn" onclick="spBulkDbAlertsAction('${ctxId}', 'reopen')" disabled>Reopen</button>
                <button type="button" class="sp-bulk-btn" onclick="spClearDbAlertsSelection('${ctxId}')" disabled>Clear</button>
            </div>
        </div>
        <div id="${ctxId}-db-al-list" class="density-compact" style="display:flex; flex-direction:column; gap:5px"></div>
    `;
    spPopulateDbAlertsPortOptions(ctxId, ctxState.instances || [], ctxState.availablePorts || []);
}

let _spDbAlertSearchTimers = {};
function spDebounceDbAlerts(ctxId) {
    clearTimeout(_spDbAlertSearchTimers[ctxId]);
    _spDbAlertSearchTimers[ctxId] = setTimeout(() => spResetDbAlertsPageAndLoad(ctxId), 260);
}

function spResetDbAlertsPageAndLoad(ctxId) {
    if (window._spDbContextState && window._spDbContextState[ctxId]) {
        window._spDbContextState[ctxId].page = 1;
    }
    spLoadDbAlerts(ctxId);
}

function spResetDbAlertsFilters(ctxId) {
    const ids = {
        [`${ctxId}-db-al-status`]: 'open',
        [`${ctxId}-db-al-read`]: 'all',
        [`${ctxId}-db-al-sev`]: '',
        [`${ctxId}-db-al-days`]: '90',
        [`${ctxId}-db-al-port`]: '',
        [`${ctxId}-db-al-rule`]: '',
        [`${ctxId}-db-al-search`]: '',
    };
    Object.entries(ids).forEach(([id, val]) => {
        const el = document.getElementById(id);
        if (el) el.value = val;
    });
    spResetDbAlertsPageAndLoad(ctxId);
}

function spSetDbAlertsDensity(ctxId, mode) {
    const st = window._spDbContextState[ctxId];
    if (!st) return;
    st.density = mode === 'comfortable' ? 'comfortable' : 'compact';
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    if (listEl) listEl.className = `density-${st.density}`;
    const btnC = document.getElementById(`${ctxId}-db-al-dens-compact`);
    const btnF = document.getElementById(`${ctxId}-db-al-dens-comfortable`);
    if (btnC && btnF) {
        const isC = st.density === 'compact';
        btnC.style.background = isC ? 'var(--cyan, #22d3ee)' : 'transparent';
        btnC.style.color = isC ? '#000' : 'var(--text2, #94a3b8)';
        btnF.style.background = !isC ? 'var(--cyan, #22d3ee)' : 'transparent';
        btnF.style.color = !isC ? '#000' : 'var(--text2, #94a3b8)';
    }
}

async function spLoadDbAlerts(ctxId, opts) {
    const st = window._spDbContextState && window._spDbContextState[ctxId];
    if (!st || !st.serverId) return;
    const silent = opts && opts.silent;
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    const summaryEl = document.getElementById(`${ctxId}-db-al-summary`);
    if (listEl && !silent) {
        listEl.innerHTML = `<div style="text-align:center; padding:26px; color:var(--text2); font-size:12px">Loading DB SIEM alerts...</div>`;
    }

    const status = document.getElementById(`${ctxId}-db-al-status`)?.value || 'open';
    const read = document.getElementById(`${ctxId}-db-al-read`)?.value || 'all';
    const sev = document.getElementById(`${ctxId}-db-al-sev`)?.value || '';
    const days = document.getElementById(`${ctxId}-db-al-days`)?.value || '90';
    const port = document.getElementById(`${ctxId}-db-al-port`)?.value || '';
    const rule = document.getElementById(`${ctxId}-db-al-rule`)?.value || '';
    const q = (document.getElementById(`${ctxId}-db-al-search`)?.value || '').trim();

    let url = `/api/servers/${st.serverId}/db-alerts?limit=100&status=${encodeURIComponent(status)}&read=${encodeURIComponent(read)}`;
    if (sev) url += `&severity=${encodeURIComponent(sev)}`;
    if (days) url += `&days=${encodeURIComponent(days)}`;
    if (port) url += `&port=${encodeURIComponent(port)}`;
    if (rule) url += `&alert_type=${encodeURIComponent(rule)}`;
    if (q) url += `&q=${encodeURIComponent(q)}`;

    try {
        const res = await apiFetch(url);
        const items = Array.isArray(res.items) ? res.items : [];
        st.items = items;
        st.availablePorts = res.available_ports || [];
        spPopulateDbAlertsPortOptions(ctxId, st.instances || [], st.availablePorts);

        const ruleSel = document.getElementById(`${ctxId}-db-al-rule`);
        if (ruleSel && Array.isArray(res.available_rules)) {
            const curRule = ruleSel.value;
            const rules = Array.from(new Set(res.available_rules)).sort();
            ruleSel.innerHTML = `<option value="">All DB Rules</option>` + rules.map(r => `<option value="${spEscapeHtmlDb(r)}">${spEscapeHtmlDb(r)}</option>`).join('');
            if (curRule && rules.includes(curRule)) ruleSel.value = curRule;
        }

        const tabOpenBadge = document.getElementById(`${ctxId}-db-alerts-tab-badge`);
        if (tabOpenBadge) {
            tabOpenBadge.textContent = String(res.open_count ?? items.length);
        }
        if (summaryEl) {
            summaryEl.innerHTML = `<span>Showing <strong style="color:var(--text)">${items.length}</strong> of <strong>${res.total ?? items.length}</strong> DB alert(s) &middot; Open: <strong style="color:#f59e0b">${res.open_count ?? 0}</strong> &middot; Unread: <strong style="color:var(--cyan)">${res.unread_count ?? 0}</strong></span>`;
        }
        spRenderDbAlertsList(ctxId, items);
    } catch (e) {
        if (listEl) {
            listEl.innerHTML = `<div style="text-align:center; padding:22px; color:#f87171; font-size:12px">Failed to load DB alerts: ${spEscapeHtmlDb(e.message || 'Error')}</div>`;
        }
    }
}

function spSyncDbAlertsBulkBar(ctxId) {
    const st = window._spDbContextState && window._spDbContextState[ctxId];
    if (!st) return;
    const bulkBar = document.getElementById(`${ctxId}-db-al-bulk`);
    if (!bulkBar) return;
    const items = st.items || [];
    bulkBar.style.display = items.length > 0 ? 'flex' : 'none';
    const visibleIds = new Set(items.filter(x => x.row_kind !== 'alert').map(x => Number(x.id)));
    const selCount = Array.from(st.selectedIds || []).filter(id => visibleIds.has(id)).length;
    const countPill = document.getElementById(`${ctxId}-db-al-sel-count`);
    if (countPill) countPill.textContent = `${selCount} selected`;
    bulkBar.querySelectorAll('.sp-bulk-btn').forEach(b => { b.disabled = selCount === 0; });
    const master = document.getElementById(`${ctxId}-db-al-select-all`);
    if (master) {
        master.checked = visibleIds.size > 0 && selCount === visibleIds.size;
        master.indeterminate = selCount > 0 && selCount < visibleIds.size;
    }
}

function spToggleDbAlertSelect(ctxId, incId, cb, ev) {
    if (ev && ev.stopPropagation) ev.stopPropagation();
    const st = window._spDbContextState[ctxId];
    if (!st) return;
    if (!st.selectedIds) st.selectedIds = new Set();
    if (cb && cb.checked) st.selectedIds.add(Number(incId));
    else st.selectedIds.delete(Number(incId));
    spSyncDbAlertsBulkBar(ctxId);
}

function spToggleDbAlertsSelectAll(ctxId, master) {
    const st = window._spDbContextState[ctxId];
    if (!st) return;
    if (!st.selectedIds) st.selectedIds = new Set();
    const items = st.items || [];
    items.forEach(it => {
        if (it.row_kind !== 'alert') {
            if (master && master.checked) st.selectedIds.add(Number(it.id));
            else st.selectedIds.delete(Number(it.id));
        }
    });
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    if (listEl) {
        listEl.querySelectorAll('.db-al-cb').forEach(c => {
            c.checked = st.selectedIds.has(Number(c.dataset.id));
        });
    }
    spSyncDbAlertsBulkBar(ctxId);
}

function spClearDbAlertsSelection(ctxId) {
    const st = window._spDbContextState[ctxId];
    if (!st || !st.selectedIds) return;
    st.selectedIds.clear();
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    if (listEl) listEl.querySelectorAll('.db-al-cb').forEach(c => { c.checked = false; });
    spSyncDbAlertsBulkBar(ctxId);
}

function spToggleDbAlertExpand(ctxId, cardId, evObj) {
    if (evObj && evObj.target && (evObj.target.closest('input[type="checkbox"]') || evObj.target.closest('button'))) {
        if (!evObj.target.closest('.inc-expand-btn')) return;
    }
    const card = document.getElementById(cardId);
    if (!card) return;
    const wasOpen = card.classList.contains('expanded');
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    if (listEl) {
        listEl.querySelectorAll('.inc-row-container.expanded').forEach(el => el.classList.remove('expanded'));
    }
    if (!wasOpen) card.classList.add('expanded');
}

function spRenderDbEvidenceBoxHtml(inc, ev) {
    if (!ev || typeof ev !== 'object' || Object.keys(ev).length === 0) return '';
    const descText = (inc.message || inc.description || '').trim();
    const titleText = inc.title || inc.alert_type || 'DB Security Alert';
    const hbaDetails = Array.isArray(ev.hba_risk_details) ? ev.hba_risk_details : [];

    return `<div class="inc-evidence-box">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; flex-wrap:wrap; gap:6px;">
            <span style="font-weight:700; color:#c084fc; letter-spacing:0.5px; font-size:11px">
                DB SIEM EVIDENCE &amp; ATTRIBUTION <span style="color:var(--muted, #94a3b8); font-weight:normal; font-size:10px;">(Rule ${spEscapeHtmlDb(ev.rule_id || inc.alert_type || 'DB-SIEM')})</span>
            </span>
            <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap">
                ${ev.mitre ? `<span class="badge" style="font-size:9.5px; background:rgba(168,85,247,0.16); color:#e9d5ff; border:1px solid rgba(168,85,247,0.4)">${spEscapeHtmlDb(ev.mitre)}</span>` : ''}
                ${ev.network_zone ? `<span style="font-size:10.5px; color:var(--text2)">Zone: <b style="color:${ev.network_zone === 'INTERNAL' ? 'var(--green)' : '#f87171'}">${spEscapeHtmlDb(ev.network_zone)}</b></span>` : ''}
            </div>
        </div>
        <div class="inc-attr-bar" style="display:flex; flex-wrap:wrap; gap:10px">
            ${ev.db_engine ? `<span><b>Engine:</b> <code style="color:#c084fc">${spEscapeHtmlDb(String(ev.db_engine).toUpperCase())}</code></span>` : ''}
            ${ev.port ? `<span><b>Port:</b> <code class="inc-code-blue">${spEscapeHtmlDb(ev.port)}</code></span>` : ''}
            ${ev.db_user ? `<span><b>DB User:</b> <code class="inc-code-blue">${spEscapeHtmlDb(ev.db_user)}</code></span>` : ''}
            ${ev.db_name ? `<span><b>Database:</b> <code style="color:#6ee7b7">${spEscapeHtmlDb(ev.db_name)}</code></span>` : ''}
            ${ev.public_ip ? `<span><b>Public IP:</b> <code class="inc-code-green">${spEscapeHtmlDb(ev.public_ip)}</code></span>` : ''}
            ${(ev.source_ip && ev.source_ip !== ev.public_ip) ? `<span><b>Client IP:</b> <code class="inc-code-amber">${spEscapeHtmlDb(ev.source_ip)}</code></span>` : ''}
            ${ev.log_source ? `<span><b>Log Source:</b> <code style="color:#94a3b8">${spEscapeHtmlDb(ev.log_source)}</code></span>` : ''}
        </div>
        <div style="color:var(--text); margin-top:6px; margin-bottom:4px; font-size:11.5px"><b>Why it fired:</b> ${spEscapeHtmlDb(ev.why_it_fired || descText || titleText)}</div>
        ${ev.matched_value ? `<div style="font-size:11px; color:var(--green-1, #34d399); margin:3px 0"><b>Matched Pattern:</b> <code style="color:var(--text); background:rgba(0,0,0,0.3); padding:1px 5px; border-radius:3px">${spEscapeHtmlDb(ev.matched_value)}</code></div>` : ''}
        ${ev.raw_log_redacted ? `<div class="inc-raw-log" style="margin-top:6px"><b>Redacted Log Excerpt:</b> ${spEscapeHtmlDb(ev.raw_log_redacted)}</div>` : ''}
        ${hbaDetails.length > 0 ? `<div style="margin-top:6px; font-size:10.5px; font-family:monospace; color:#cbd5e1; background:rgba(0,0,0,0.3); padding:6px 8px; border-radius:4px">
            <b style="color:#fca5a5">pg_hba.conf Offending Entries:</b>
            ${hbaDetails.slice(0, 8).map(d => `<div>:${spEscapeHtmlDb(d.line)} — type=${spEscapeHtmlDb(d.type)} scope=${spEscapeHtmlDb(d.scope)} auth=${spEscapeHtmlDb(d.auth)} <span style="color:#f87171">[${spEscapeHtmlDb((d.risks || []).join(', '))}]</span></div>`).join('')}
        </div>` : ''}
    </div>`;
}

function spRenderDbAlertsList(ctxId, items) {
    const listEl = document.getElementById(`${ctxId}-db-al-list`);
    const st = window._spDbContextState && window._spDbContextState[ctxId];
    if (!listEl || !st) return;

    if (!items || items.length === 0) {
        listEl.innerHTML = `<div style="text-align:center; padding:28px; color:var(--text2); font-size:12px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.1); border-radius:6px">
            ✅ No DB SIEM alerts match the current filters.
        </div>`;
        spSyncDbAlertsBulkBar(ctxId);
        return;
    }

    listEl.className = `density-${st.density || 'compact'}`;
    listEl.innerHTML = items.map((inc) => {
        const cardId = `${ctxId}-db-al-card-${inc.id}`;
        const sev = String(inc.severity || 'warning').toLowerCase();
        let sevBg = 'var(--blue-tint, rgba(59,130,246,0.16))';
        let sevFg = 'var(--blue, #60a5fa)';
        let sevLabel = 'INFO';
        if (sev === 'critical') {
            sevBg = 'var(--red-tint, rgba(239,68,68,0.18))';
            sevFg = 'var(--red, #f87171)';
            sevLabel = 'CRITICAL';
        } else if (sev === 'high') {
            sevBg = 'rgba(249,115,22,0.16)';
            sevFg = '#fb923c';
            sevLabel = 'HIGH';
        } else if (sev === 'warning' || sev === 'medium' || sev === 'warn') {
            sevBg = 'var(--amber-tint, rgba(245,158,11,0.16))';
            sevFg = 'var(--amber, #fbbf24)';
            sevLabel = 'WARNING';
        }

        const stStr = String(inc.status || (inc.is_resolved ? 'closed' : 'open')).toLowerCase();
        const isClosed = stStr === 'closed' || stStr === 'resolved';
        const stBg = isClosed ? 'var(--green-tint, rgba(16,185,129,0.16))' : 'var(--red-tint, rgba(239,68,68,0.16))';
        const stFg = isClosed ? 'var(--green, #34d399)' : 'var(--red, #f87171)';
        const isRead = inc.is_read === true;
        const occ = parseInt(inc.occurrences, 10) || 1;
        const ev = (typeof inc.evidence_data === 'object' && inc.evidence_data) ? inc.evidence_data : {};
        const portTag = inc.db_port || ev.port ? `PORT ${inc.db_port || ev.port}` : (ev.db_user ? `User: ${ev.db_user}` : '');
        const timeRef = inc.last_seen || inc.created_at;
        const fullDate = timeRef ? new Date(timeRef).toLocaleString() : 'recently';
        const ageLabel = inc.last_seen_ago || inc.created_at_ago || fullDate;
        const titleText = inc.title || inc.alert_type || 'Database Security Alert';
        const descText = (inc.description || inc.message || '').trim();
        const isSel = st.selectedIds && st.selectedIds.has(Number(inc.id));
        const canBulk = inc.row_kind !== 'alert';
        const aiHtml = (canBulk && window.AiAnalysisComponent) ? window.AiAnalysisComponent.renderPanelHtml(inc.id, 'incident', inc.severity) : '';

        return `
        <div class="inc-row-container" id="${cardId}" style="background:rgba(168,85,247,0.05); border:1px solid rgba(168,85,247,0.18); border-radius:6px">
            <div class="inc-compact-row" style="border-left-color:#a855f7" onclick="spToggleDbAlertExpand('${ctxId}', '${cardId}', event)">
                <input type="checkbox" class="inc-checkbox db-al-cb" data-id="${inc.id}" ${isSel ? 'checked' : ''} ${canBulk ? '' : 'disabled'} onclick="spToggleDbAlertSelect('${ctxId}', ${inc.id}, this, event)">
                <span class="unread-dot ${isRead ? 'read-placeholder' : ''}" title="${isRead ? 'Read' : 'Unread'}"></span>
                <span class="badge" style="background:${sevBg}; color:${sevFg}; font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; border:1px solid ${sevFg}40">${sevLabel}</span>
                <span class="badge" style="background:${stBg}; color:${stFg}; font-size:10px; font-weight:600; padding:2px 6px; border-radius:4px">${stStr.toUpperCase()}</span>
                <span class="badge" style="background:rgba(168,85,247,0.18); color:#c084fc; border:1px solid rgba(168,85,247,0.45); font-size:9.5px; font-weight:700; padding:1px 6px; border-radius:4px">🗄️ DB SIEM</span>
                ${occ > 1 ? `<span class="badge" style="background:rgba(255,255,255,0.06); color:var(--text); border:1px solid rgba(255,255,255,0.15); font-size:10px; font-weight:700; padding:1px 5px; border-radius:4px; font-family:monospace">x${occ}</span>` : ''}
                <span style="font-size:11px; color:var(--text2); font-family:monospace; flex-shrink:0">#${canBulk ? 'INC' : 'ALT'}-${inc.id}</span>
                <div class="inc-title-col" title="${spEscapeHtmlDb(titleText)}">
                    <span class="${isRead ? 'inc-title-normal' : 'inc-title-bold'}">${spEscapeHtmlDb(titleText)}</span>
                    ${descText ? `<span class="inc-desc-muted"> &mdash; ${spEscapeHtmlDb(descText)}</span>` : ''}
                </div>
                ${portTag ? `<span style="font-size:10.5px; color:#d8b4fe; font-family:monospace; white-space:nowrap; flex-shrink:0">${spEscapeHtmlDb(portTag)}</span>` : ''}
                <span style="font-size:11px; color:var(--text2); font-family:monospace; white-space:nowrap; flex-shrink:0" title="${spEscapeHtmlDb(fullDate)}">${spEscapeHtmlDb(ageLabel)}</span>
                <button type="button" class="btn btn-glass inc-expand-btn" onclick="spToggleDbAlertExpand('${ctxId}', '${cardId}', event)" style="padding:3px 6px; border:none; background:transparent; color:var(--text2); cursor:pointer" title="Expand details">
                    <svg class="chevron-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="6 9 12 15 18 9"></polyline></svg>
                </button>
            </div>
            <div class="inc-details-panel">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; margin-bottom:10px">
                    <div style="flex:1; min-width:220px">
                        <div style="font-size:14px; font-weight:700; color:var(--text); margin-bottom:4px">${spEscapeHtmlDb(titleText)}</div>
                        <div style="font-size:12px; color:var(--text2); line-height:1.5">${spEscapeHtmlDb(descText)}</div>
                        ${occ > 1 ? `<div style="font-size:11px; color:#34d399; margin-top:5px; font-weight:600">🔄 Aggregated: ${occ} occurrences (${inc.first_seen ? spEscapeHtmlDb(new Date(inc.first_seen).toLocaleString()) : ''} – ${inc.last_seen ? spEscapeHtmlDb(new Date(inc.last_seen).toLocaleString()) : ''})</div>` : ''}
                    </div>
                    ${canBulk ? `<div style="display:flex; gap:6px; flex-wrap:wrap; flex-shrink:0">
                        ${!isClosed
                            ? `<button type="button" class="btn btn-glass" onclick="spSingleDbAlertAction('${ctxId}', ${inc.id}, 'close')" style="font-size:11px; padding:4px 10px; color:var(--green); border-color:var(--green)">✓ Mark Closed</button>
                               <button type="button" class="btn btn-glass" onclick="spSingleDbAlertAction('${ctxId}', ${inc.id}, 'false_positive')" style="font-size:11px; padding:4px 10px">False Positive</button>
                               <button type="button" class="btn btn-glass" onclick="spSingleDbAlertAction('${ctxId}', ${inc.id}, 'true_positive')" style="font-size:11px; padding:4px 10px; color:#f87171; border-color:#f87171">True Positive</button>`
                            : `<button type="button" class="btn btn-glass" onclick="spSingleDbAlertAction('${ctxId}', ${inc.id}, 'reopen')" style="font-size:11px; padding:4px 10px; color:var(--cyan); border-color:var(--cyan)">Reopen</button>`}
                    </div>` : ''}
                </div>
                ${spRenderDbEvidenceBoxHtml(inc, ev)}
                <div style="display:flex; gap:18px; flex-wrap:wrap; font-size:11px; color:var(--text2); border-top:1px solid rgba(255,255,255,0.08); padding-top:8px; margin-top:8px">
                    <span>Rule Type: <strong style="color:var(--text)">${spEscapeHtmlDb(inc.alert_type || 'DB_SIEM')}</strong></span>
                    <span>Assigned: <strong style="color:var(--text)">${spEscapeHtmlDb(inc.assigned_to || 'Unassigned')}</strong></span>
                    <span>Logged: <span style="font-family:monospace">${spEscapeHtmlDb(fullDate)}</span></span>
                </div>
                ${aiHtml}
            </div>
        </div>`;
    }).join('');
    spSyncDbAlertsBulkBar(ctxId);
}

async function spSingleDbAlertAction(ctxId, incId, action) {
    let reason = '';
    if (action === 'false_positive' || action === 'true_positive') {
        const promptMsg = action === 'false_positive' ? 'Enter reason for False Positive:' : 'Enter notes for True Positive investigation:';
        const val = prompt(promptMsg);
        if (val === null) return;
        reason = val;
    }
    try {
        await apiFetch('/api/alerts/bulk-action', {
            method: 'POST',
            body: JSON.stringify({ ids: [incId], action, reason, note: reason || 'Updated from DB SIEM panel' }),
        });
        if (typeof showToast === 'function') showToast(`DB Alert updated (${action.replace('_', ' ')})`, 'success');
        await spLoadDbAlerts(ctxId, { silent: true });
        if (typeof loadServers === 'function') loadServers({ silent: true });
    } catch (e) {
        if (typeof showToast === 'function') showToast('Action failed: ' + (e.message || 'Error'), 'error');
    }
}

async function spBulkDbAlertsAction(ctxId, action) {
    const st = window._spDbContextState && window._spDbContextState[ctxId];
    if (!st || !st.selectedIds || st.selectedIds.size === 0) return;
    const ids = Array.from(st.selectedIds);
    let reason = '';
    if (action === 'false_positive' || action === 'true_positive') {
        const val = prompt(action === 'false_positive' ? `False Positive reason for ${ids.length} alert(s):` : `True Positive note for ${ids.length} alert(s):`);
        if (val === null) return;
        reason = val;
    }
    try {
        await apiFetch('/api/alerts/bulk-action', {
            method: 'POST',
            body: JSON.stringify({ ids, action, reason, note: reason || 'Bulk DB SIEM triage' }),
        });
        st.selectedIds.clear();
        if (typeof showToast === 'function') showToast(`Updated ${ids.length} DB alert(s)`, 'success');
        await spLoadDbAlerts(ctxId, { silent: true });
        if (typeof loadServers === 'function') loadServers({ silent: true });
    } catch (e) {
        if (typeof showToast === 'function') showToast('Bulk action failed: ' + (e.message || 'Error'), 'error');
    }
}

function spIsDbAlert(alertObj, evObj = null) {
    if (!alertObj || typeof alertObj !== 'object') return false;
    let ev = evObj;
    if (!ev && alertObj.evidence_data) {
        if (typeof alertObj.evidence_data === 'string') {
            try { ev = JSON.parse(alertObj.evidence_data); } catch (e) { ev = null; }
        } else if (typeof alertObj.evidence_data === 'object') {
            ev = alertObj.evidence_data;
        }
    }
    if (ev && String(ev.source || '').toLowerCase() === 'db_siem') return true;
    const at = String(alertObj.alert_type || '').toUpperCase();
    const dk = String(alertObj.dedup_key || '').toUpperCase();
    if (at.startsWith('PG_') || at.startsWith('DB_') || dk.includes(':PG_') || dk.includes(':DB_')) return true;
    const titleLow = String(alertObj.title || '').toLowerCase();
    return titleLow.includes('postgresql');
}

function spRenderAssetCardDbStrip(s) {
    const list = (s && Array.isArray(s.db_instances_list)) ? s.db_instances_list : [];
    if (list.length === 0) return '';
    const first = list[0] || {};
    const engRaw = String(first.db_engine || 'postgresql').toLowerCase();
    const engTag = engRaw === 'postgresql' ? 'PG' : engRaw.toUpperCase().slice(0, 6);
    const verStr = first.version ? ` ${first.version}` : '';
    const ports = Array.from(new Set(list.map(x => x.port).filter(Boolean)));
    const portLabel = ports.length > 0 ? `:${ports.slice(0, 2).join(',:')}${ports.length > 2 ? ` +${ports.length - 2}` : ''}` : `${list.length} cluster`;

    const allQueued = list.every(x => String(x.parser_status || '').toLowerCase() === 'adapter_queued');
    const allReady = !allQueued && list.every(x => Boolean(x.audit_ready));
    const dotColor = allQueued ? '#38bdf8' : (allReady ? '#10b981' : '#f59e0b');
    const dotTitle = allQueued ? 'Inventory only (read-only adapter queued)' : (allReady ? 'DB Audit Ready (100% Read-Only)' : 'DB Audit Config Needed (check Databases tab)');

    const dbAlerts = Number(s.db_alert_count || 0);
    const sid = Number(s.id || 0);
    const alertBg = dbAlerts > 0 ? 'rgba(168,85,247,0.22)' : 'rgba(148,163,184,0.12)';
    const alertFg = dbAlerts > 0 ? '#c084fc' : '#94a3b8';
    const alertBdr = dbAlerts > 0 ? 'rgba(168,85,247,0.45)' : 'rgba(148,163,184,0.25)';
    const alertTxt = dbAlerts > 0 ? `${dbAlerts} DB Alert${dbAlerts > 1 ? 's' : ''}` : '0 DB';
    const stripClick = sid ? `event.stopPropagation(); if (typeof openImage3Modal === 'function') openImage3Modal(${sid}, { initialTab: 'databases' });` : '';
    const alertClick = sid ? `event.stopPropagation(); if (typeof openImage3Modal === 'function') openImage3Modal(${sid}, { initialTab: 'databases', dbSection: 'alerts' });` : '';

    return `<div class="sp-card-db-strip" ${stripClick ? `onclick="${stripClick}"` : ''} style="display:flex; align-items:center; justify-content:space-between; gap:6px; margin-top:7px; padding:4px 8px; border-radius:5px; background:rgba(168,85,247,0.08); border:1px solid rgba(168,85,247,0.26); font-size:10px; font-family:var(--font-mono, monospace); cursor:pointer;">
        <div style="display:flex; align-items:center; gap:5px; min-width:0; overflow:hidden; white-space:nowrap; text-overflow:ellipsis;" title="${_spEsc(dotTitle)}">
            <span style="width:7px; height:7px; border-radius:50%; background:${dotColor}; flex-shrink:0; display:inline-block;"></span>
            <span style="color:#c084fc; font-weight:700;">${_spEsc(engTag + verStr)}</span>
            <span style="color:var(--text-sub, #94a3b8); overflow:hidden; text-overflow:ellipsis;">${_spEsc(portLabel)}</span>
            ${list.length > 1 ? `<span style="color:#a78bfa; font-weight:700;">(${list.length})</span>` : ''}
        </div>
        <button type="button" ${alertClick ? `onclick="${alertClick}"` : ''} title="Open DB SIEM alerts for this asset" style="background:${alertBg}; color:${alertFg}; border:1px solid ${alertBdr}; padding:1px 6px; border-radius:4px; font-weight:700; flex-shrink:0; font-size:10px; font-family:inherit; cursor:pointer;">${alertTxt}</button>
    </div>`;
}

const _SP_PRIV_DB_USERS = new Set(['postgres', 'root', 'admin', 'dba', 'rdsadmin', 'superuser']);
const _SP_INTERACTIVE_APPS = ['application_name=psql', 'application_name=navicat', 'application_name=pgadmin', 'application_name=dbeaver', 'application_name=datagrip'];
const _SP_AUTOMATED_DB_USER_RE = /^(?:monitoring(?:_user)?|.*_exporter|pgbouncer|healthcheck|datadog|zabbix|nagios|telegraf)$/i;

function _spIsAutomatedServiceCandidate(r) {
    if (!r) return false;
    const u = String(r.db_user || '').trim().toLowerCase();
    if (_SP_PRIV_DB_USERS.has(u)) return false;
    const ex = String(r.raw_excerpt || '').toLowerCase();
    if (_SP_INTERACTIVE_APPS.some(tag => ex.includes(tag))) return false;
    const st = String(r.status || 'active').toUpperCase();
    if (st === 'ACTIVE') return true;
    const dur = r.duration_seconds;
    return dur === null || dur === undefined || Number(dur) < 120;
}

function spToggleDbSessionsPoolFilter(containerId, countBadgeId, showAll) {
    window._spDbSessShowPool = !!showAll;
    const cache = (window._spDbSessCache || {})[containerId];
    const meta = (window._spDbSessMeta || {})[containerId] || {};
    if (cache) {
        spRenderDbSessions(containerId, countBadgeId, cache, meta);
    }
}

function spFilterDbSessionSuggestBox(containerId, query) {
    const dd = document.getElementById(`${containerId}-user-suggest`);
    if (!dd) return;
    const meta = (window._spDbSessMeta || {})[containerId] || {};
    const users = Array.isArray(meta.distinctUsers) ? meta.distinctUsers : [];
    const q = String(query || '').trim().toLowerCase();
    const matches = users.filter(u => !q || String(u.db_user || '').toLowerCase().includes(q)).slice(0, 14);
    if (matches.length === 0) {
        dd.style.display = 'none';
        return;
    }
    const badgeId = meta.countBadgeId || '';
    dd.innerHTML = `<div style="padding:5px 9px; font-size:9.5px; color:#94a3b8; border-bottom:1px solid rgba(255,255,255,0.08); display:flex; justify-content:space-between; align-items:center;">
            <span>Observed DB Users (${users.length})</span>
            <button type="button" onclick="spSelectDbSessionUser('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(badgeId)}', '')" style="background:none; border:none; color:#38bdf8; cursor:pointer; font-size:9.5px; font-weight:700; padding:0;">All Users</button>
        </div>` + matches.map(u => {
        const uname = String(u.db_user || 'unknown');
        const cnt = Number(u.session_count || 0);
        const tag = u.is_automated ? '<span style="font-size:8.5px; color:#c084fc; border:1px solid rgba(192,132,252,0.35); border-radius:3px; padding:0 4px;">auto</span>' : '';
        return `<div onclick="spSelectDbSessionUser('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(badgeId)}', '${spEscapeHtmlDb(uname)}')" style="padding:6px 10px; font-size:11px; cursor:pointer; display:flex; align-items:center; justify-content:space-between; gap:8px; border-bottom:1px solid rgba(255,255,255,0.04);" onmouseover="this.style.background='rgba(168,85,247,0.16)'" onmouseout="this.style.background='transparent'">
                <span style="font-weight:600; color:#e2e8f0; font-family:monospace;">${spEscapeHtmlDb(uname)}</span>
                <span style="display:inline-flex; align-items:center; gap:5px; font-size:10px; color:#94a3b8;">${tag}${cnt ? `<span>${cnt}</span>` : ''}</span>
            </div>`;
    }).join('');
    dd.style.display = 'block';
}

async function spSelectDbSessionUser(containerId, countBadgeId, userName) {
    const dd = document.getElementById(`${containerId}-user-suggest`);
    if (dd) dd.style.display = 'none';
    const inp = document.getElementById(`${containerId}-user-input`);
    const cleaned = String(userName || '').trim();
    if (inp) inp.value = cleaned;
    if (!window._spDbSessMeta) window._spDbSessMeta = {};
    if (!window._spDbSessMeta[containerId]) window._spDbSessMeta[containerId] = {};
    const meta = window._spDbSessMeta[containerId];
    meta.selectedUser = cleaned;
    meta.countBadgeId = countBadgeId || meta.countBadgeId || '';
    const sid = meta.serverId;
    if (sid && typeof apiFetch === 'function') {
        try {
            const qs = cleaned ? `&db_user=${encodeURIComponent(cleaned)}` : '';
            const res = await apiFetch(`/api/servers/${sid}/db-sessions?limit=100${qs}`);
            if (res) {
                meta.distinctUsers = res.distinct_users || meta.distinctUsers || [];
                spRenderDbSessions(containerId, meta.countBadgeId, res.sessions || [], meta);
                return;
            }
        } catch (e) {
            console.warn('Filtered DB session fetch failed, falling back to local filter:', e);
        }
    }
    const cache = (window._spDbSessCache || {})[containerId] || [];
    spRenderDbSessions(containerId, meta.countBadgeId, cache, meta);
}

function spUpdateDbSessionClientFilter(containerId, countBadgeId, field, value) {
    if (!window._spDbSessMeta) window._spDbSessMeta = {};
    if (!window._spDbSessMeta[containerId]) window._spDbSessMeta[containerId] = {};
    const meta = window._spDbSessMeta[containerId];
    meta[field] = String(value || '').trim();
    const cache = (window._spDbSessCache || {})[containerId] || [];
    spRenderDbSessions(containerId, countBadgeId, cache, meta);
}

if (typeof document !== 'undefined' && typeof document.addEventListener === 'function' && !globalThis._spDbSessSuggestCloserBound) {
    globalThis._spDbSessSuggestCloserBound = true;
    document.addEventListener('click', (ev) => {
        document.querySelectorAll('[id$="-user-suggest"]').forEach(dd => {
            const baseId = dd.id.slice(0, -'-user-suggest'.length);
            const inp = document.getElementById(`${baseId}-user-input`);
            if (!dd.contains(ev.target) && ev.target !== inp) {
                dd.style.display = 'none';
            }
        });
    });
}

function spRenderDbSessions(containerId, countBadgeId, sessions, opts = {}) {
    const box = document.getElementById(containerId);
    const badge = countBadgeId ? document.getElementById(countBadgeId) : null;
    const rawList = Array.isArray(sessions) ? sessions : [];
    if (!window._spDbSessCache) window._spDbSessCache = {};
    if (!window._spDbSessMeta) window._spDbSessMeta = {};
    const prevMeta = window._spDbSessMeta[containerId] || {};
    const derivedUsersMap = {};
    for (const r of rawList) {
        const u = String(r.db_user || 'unknown').trim() || 'unknown';
        derivedUsersMap[u] = (derivedUsersMap[u] || 0) + 1;
    }
    const derivedUsers = Object.keys(derivedUsersMap).map(u => ({
        db_user: u,
        session_count: derivedUsersMap[u],
        is_automated: _SP_AUTOMATED_DB_USER_RE.test(u.toLowerCase()),
    }));
    const meta = {
        ...prevMeta,
        ...(opts || {}),
        countBadgeId: countBadgeId || prevMeta.countBadgeId || '',
        distinctUsers: (opts && Array.isArray(opts.distinctUsers) && opts.distinctUsers.length > 0)
            ? opts.distinctUsers
            : (Array.isArray(prevMeta.distinctUsers) && prevMeta.distinctUsers.length > 0 ? prevMeta.distinctUsers : derivedUsers),
    };
    window._spDbSessMeta[containerId] = meta;
    window._spDbSessCache[containerId] = rawList;

    const selectedUser = String(meta.selectedUser || '').trim();
    const selectedPort = String(meta.selectedPort || '').trim();
    const selectedStatus = String(meta.selectedStatus || '').trim().toUpperCase();

    const list = rawList.filter((r) => {
        if (selectedUser && String(r.db_user || '').trim().toLowerCase() !== selectedUser.toLowerCase()) {
            return false;
        }
        if (selectedPort && String(r.port || '') !== selectedPort) {
            return false;
        }
        if (selectedStatus && String(r.status || 'active').toUpperCase() !== selectedStatus) {
            return false;
        }
        return true;
    });

    if (badge) badge.textContent = String(list.length);
    if (!box) return;

    const portsSet = Array.from(new Set(rawList.map(r => r.port).filter(Boolean))).sort((a, b) => Number(a) - Number(b));
    const portOptsHtml = `<option value="">All Ports</option>` + portsSet.map(p =>
        `<option value="${spEscapeHtmlDb(p)}" ${String(p) === selectedPort ? 'selected' : ''}>:${spEscapeHtmlDb(p)}</option>`
    ).join('');

    const userFilterBar = `<div class="sp-db-session-filter-bar" style="display:flex; align-items:center; gap:6px; flex-wrap:wrap; margin-bottom:8px; padding:7px 9px; background:rgba(15,23,42,0.55); border:1px solid rgba(255,255,255,0.08); border-radius:6px; font-size:11px;">
        <div style="position:relative; flex:1 1 210px; min-width:170px;">
            <input id="${spEscapeHtmlDb(containerId)}-user-input" type="text" autocomplete="off"
                value="${spEscapeHtmlDb(selectedUser)}"
                placeholder="Filter DB User (click for suggestions)..."
                onfocus="spFilterDbSessionSuggestBox('${spEscapeHtmlDb(containerId)}', this.value)"
                oninput="spFilterDbSessionSuggestBox('${spEscapeHtmlDb(containerId)}', this.value)"
                onkeydown="if(event.key==='Enter'){event.preventDefault(); spSelectDbSessionUser('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', this.value);}"
                style="width:100%; background:rgba(15,23,42,0.9); color:#e2e8f0; border:1px solid rgba(168,85,247,0.35); border-radius:5px; padding:5px 28px 5px 8px; font-size:11px; font-family:inherit; outline:none;" />
            <div id="${spEscapeHtmlDb(containerId)}-user-suggest" style="display:none; position:absolute; top:100%; left:0; right:0; margin-top:3px; max-height:190px; overflow-y:auto; background:#0f172a; border:1px solid rgba(168,85,247,0.45); border-radius:6px; box-shadow:0 10px 24px rgba(0,0,0,0.55); z-index:40;"></div>
        </div>
        <button type="button" onclick="spSelectDbSessionUser('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', document.getElementById('${spEscapeHtmlDb(containerId)}-user-input').value)" style="background:rgba(56,189,248,0.16); color:#38bdf8; border:1px solid rgba(56,189,248,0.38); border-radius:5px; padding:5px 10px; font-size:10.5px; font-weight:700; cursor:pointer; font-family:inherit;">Filter User</button>
        ${selectedUser ? `<button type="button" onclick="spSelectDbSessionUser('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', '')" style="background:rgba(248,113,113,0.14); color:#fca5a5; border:1px solid rgba(248,113,113,0.35); border-radius:5px; padding:5px 8px; font-size:10.5px; font-weight:700; cursor:pointer; font-family:inherit;">Clear</button>` : ''}
        <select onchange="spUpdateDbSessionClientFilter('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', 'selectedPort', this.value)" style="background:rgba(15,23,42,0.9); color:#cbd5e1; border:1px solid rgba(255,255,255,0.14); border-radius:5px; padding:5px 8px; font-size:10.5px; font-family:inherit;">
            ${portOptsHtml}
        </select>
        <select onchange="spUpdateDbSessionClientFilter('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', 'selectedStatus', this.value)" style="background:rgba(15,23,42,0.9); color:#cbd5e1; border:1px solid rgba(255,255,255,0.14); border-radius:5px; padding:5px 8px; font-size:10.5px; font-family:inherit;">
            <option value="" ${!selectedStatus ? 'selected' : ''}>All Status</option>
            <option value="ACTIVE" ${selectedStatus === 'ACTIVE' ? 'selected' : ''}>ACTIVE</option>
            <option value="CLOSED" ${selectedStatus === 'CLOSED' ? 'selected' : ''}>CLOSED</option>
        </select>
        <a href="/db-siem${meta.serverId ? '?server_id=' + encodeURIComponent(meta.serverId) : ''}" style="margin-left:auto; color:#c084fc; font-size:10.5px; font-weight:600; text-decoration:none;">Fleet DB SIEM →</a>
    </div>`;

    if (list.length === 0) {
        const emptyHint = selectedUser
            ? `No Group C DB sessions matched user <code>${spEscapeHtmlDb(selectedUser)}</code>.`
            : `No Group C DB login/disconnection sessions recorded yet (requires <code>log_connections = on</code> &amp; <code>log_disconnections = on</code>). Strictly isolated from Linux OS User Audit.`;
        box.innerHTML = `${rawList.length > 0 || selectedUser ? userFilterBar : ''}<div style="text-align:center; padding:16px; color:var(--text2, #94a3b8); font-size:11.5px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.08); border-radius:6px">
            ${emptyHint}
        </div>`;
        return;
    }

    const closedServiceCounts = {};
    const totalServiceCounts = {};
    for (const r of list) {
        if (_spIsAutomatedServiceCandidate(r)) {
            const u = String(r.db_user || 'unknown').trim().toLowerCase();
            totalServiceCounts[u] = (totalServiceCounts[u] || 0) + 1;
            if (String(r.status || 'active').toUpperCase() === 'CLOSED') {
                closedServiceCounts[u] = (closedServiceCounts[u] || 0) + 1;
            }
        }
    }
    const collapsedUsers = new Set();
    const isPoolChurnRow = (r) => {
        if (selectedUser) return false;
        if (!_spIsAutomatedServiceCandidate(r)) return false;
        const u = String(r.db_user || 'unknown').trim().toLowerCase();
        if ((closedServiceCounts[u] || 0) >= 3 || (totalServiceCounts[u] || 0) >= 4 || _SP_AUTOMATED_DB_USER_RE.test(u)) {
            collapsedUsers.add(u);
            return true;
        }
        return false;
    };
    const churnRows = list.filter(isPoolChurnRow);
    const primaryRows = list.filter(r => !isPoolChurnRow(r));
    const hasChurn = churnRows.length > 0;
    const showAll = !!window._spDbSessShowPool || !hasChurn;
    const visibleList = (showAll ? list : primaryRows).slice(0, 100);

    let filterBar = '';
    if (hasChurn) {
        const poolLabels = Array.from(collapsedUsers).join(', ');
        const toggleLabel = showAll
            ? `Hide Automated (${churnRows.length})`
            : `Show Automated (${churnRows.length}: ${poolLabels})`;
        const modeDesc = showAll
            ? `Showing all ${list.length} sessions (incl. ${churnRows.length} automated &lt;2m service/monitoring connections)`
            : `Focus view: showing ${primaryRows.length} DBA/interactive/active sessions (${churnRows.length} automated <b>${spEscapeHtmlDb(poolLabels)}</b> sessions collapsed)`;
        filterBar = `<div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; margin-bottom:8px; padding:6px 10px; background:rgba(168,85,247,0.08); border:1px solid rgba(168,85,247,0.22); border-radius:6px; font-size:11px; color:var(--text2, #cbd5e1);">
            <span>${modeDesc}</span>
            <button type="button" onclick="spToggleDbSessionsPoolFilter('${spEscapeHtmlDb(containerId)}', '${spEscapeHtmlDb(countBadgeId || '')}', ${showAll ? 'false' : 'true'})" style="background:rgba(168,85,247,0.22); color:#e9d5ff; border:1px solid rgba(168,85,247,0.45); border-radius:4px; padding:3px 9px; font-size:10.5px; font-weight:700; cursor:pointer; font-family:inherit;">${spEscapeHtmlDb(toggleLabel)}</button>
        </div>`;
    }

    if (visibleList.length === 0) {
        box.innerHTML = `${userFilterBar}${filterBar}<div style="text-align:center; padding:16px; color:var(--text2, #94a3b8); font-size:11.5px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.08); border-radius:6px">
            Only automated service/monitoring connections (&lt;2m) detected in recent log window. Click <b>Show Automated</b> above to view all ${list.length} sessions, or use the DB User filter above.
        </div>`;
        return;
    }

    const rowsHtml = visibleList.map((r) => {
        const st = String(r.status || 'active').toUpperCase();
        const stBg = st === 'ACTIVE' ? 'rgba(16,185,129,0.16)' : 'rgba(148,163,184,0.16)';
        const stFg = st === 'ACTIVE' ? '#34d399' : '#94a3b8';
        const loginStr = r.login_time ? new Date(r.login_time).toLocaleString() : '--';
        const logoutStr = r.logout_time ? new Date(r.logout_time).toLocaleString() : (st === 'ACTIVE' ? 'Active' : '--');
        const durStr = r.duration_human || (r.duration_seconds !== null && r.duration_seconds !== undefined ? `${r.duration_seconds}s` : (st === 'ACTIVE' ? 'Active' : '--'));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.05);">
            <td style="padding:6px 8px; font-family:monospace; color:#c084fc">${spEscapeHtmlDb((r.db_engine || 'pg').toUpperCase())}${r.port ? ':' + spEscapeHtmlDb(r.port) : ''}</td>
            <td style="padding:6px 8px; font-weight:600; color:var(--text)">${spEscapeHtmlDb(r.db_user || 'unknown')}</td>
            <td style="padding:6px 8px; color:var(--cyan); font-family:monospace">${spEscapeHtmlDb(r.db_name || '--')}</td>
            <td style="padding:6px 8px; font-family:monospace; color:var(--text2)">${spEscapeHtmlDb(r.client_ip || 'local')}</td>
            <td style="padding:6px 8px; font-size:10.5px; color:var(--text2)">${spEscapeHtmlDb(loginStr)}</td>
            <td style="padding:6px 8px; font-size:10.5px; color:${st === 'ACTIVE' ? '#34d399' : 'var(--text2)'}">${spEscapeHtmlDb(logoutStr)}</td>
            <td style="padding:6px 8px; font-family:monospace; font-size:10.5px">${spEscapeHtmlDb(durStr)}</td>
            <td style="padding:6px 8px"><span style="background:${stBg}; color:${stFg}; font-size:9.5px; font-weight:700; padding:1px 6px; border-radius:4px">${st}</span></td>
        </tr>`;
    }).join('');

    box.innerHTML = `${userFilterBar}${filterBar}<div style="overflow-x:auto; border:1px solid rgba(255,255,255,0.07); border-radius:6px;">
        <table style="width:100%; border-collapse:collapse; font-size:11.5px; text-align:left;">
            <thead style="background:rgba(168,85,247,0.1); color:#d8b4fe; font-size:10px; text-transform:uppercase;">
                <tr>
                    <th style="padding:7px 8px">Engine</th>
                    <th style="padding:7px 8px">DB User</th>
                    <th style="padding:7px 8px">Database</th>
                    <th style="padding:7px 8px">Client IP</th>
                    <th style="padding:7px 8px">Login Time</th>
                    <th style="padding:7px 8px">Logout Time</th>
                    <th style="padding:7px 8px">Duration</th>
                    <th style="padding:7px 8px">Status</th>
                </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
        </table>
    </div>`;
}
