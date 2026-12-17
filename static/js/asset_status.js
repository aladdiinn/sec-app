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

function spRenderDbInstances(containerId, countBadgeId, instances) {
    const box = document.getElementById(containerId);
    const badge = countBadgeId ? document.getElementById(countBadgeId) : null;
    const list = Array.isArray(instances) ? instances : [];
    if (badge) {
        badge.textContent = String(list.length);
    }
    const tabBadge = document.getElementById('i3-tab-db-badge');
    if (tabBadge) {
        tabBadge.textContent = list.length > 0 ? `(${list.length})` : '';
    }
    if (!box) return;

    if (list.length === 0) {
        box.innerHTML = `<div style="text-align:center; padding:22px; color:var(--text2); font-size:12px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.1); border-radius:6px">
            No database instances discovered on this host yet.<br>
            <span style="font-size:11px; opacity:0.8">Universal Read-Only DB SIEM discovers PostgreSQL clusters (&amp; MongoDB/MySQL/Redis inventory) automatically without DB logins or queries.</span>
        </div>`;
        return;
    }

    box.innerHTML = list.map((inst) => {
        const eng = spEscapeHtmlDb((inst.db_engine || 'unknown').toUpperCase());
        const port = inst.port ? spEscapeHtmlDb(inst.port) : 'N/A';
        const ver = inst.version ? `v${spEscapeHtmlDb(inst.version)}` : 'v?';
        const pid = inst.pid ? `PID ${spEscapeHtmlDb(inst.pid)}` : 'Stopped / Unknown PID';
        const user = spEscapeHtmlDb(inst.user || 'unknown');
        const pstatus = String(inst.parser_status || '').toLowerCase();
        const isQueued = pstatus === 'adapter_queued';
        const isReady = Boolean(inst.audit_ready);

        let statusColor = 'var(--amber)';
        let statusBg = 'rgba(245,158,11,0.16)';
        let statusLabel = 'NEEDS AUDIT CONFIG';
        if (isQueued) {
            statusColor = '#38bdf8';
            statusBg = 'rgba(56,189,248,0.16)';
            statusLabel = 'ADAPTER QUEUED (INVENTORY ONLY)';
        } else if (isReady) {
            statusColor = 'var(--green)';
            statusBg = 'rgba(16,185,129,0.16)';
            statusLabel = 'AUDIT READY';
        }

        const risks = Array.isArray(inst.hba_risks) ? inst.hba_risks : [];
        const risksHtml = risks.length > 0
            ? `<div style="margin-top:8px; display:flex; flex-wrap:wrap; gap:6px; align-items:center">
                <span style="font-size:10.5px; color:#f87171; font-weight:700">pg_hba Posture Risks:</span>
                ${risks.map(r => `<span style="background:rgba(239,68,68,0.18); color:#fca5a5; border:1px solid rgba(239,68,68,0.4); font-size:10px; padding:1px 6px; border-radius:4px; font-family:monospace">${spEscapeHtmlDb(r)}</span>`).join('')}
               </div>`
            : '';

        const issues = Array.isArray(inst.readiness_issues) ? inst.readiness_issues : [];
        const issuesHtml = (!isQueued && issues.length > 0)
            ? `<div style="margin-top:8px; background:rgba(245,158,11,0.08); border:1px solid rgba(245,158,11,0.28); border-radius:4px; padding:7px 10px; font-size:11px; color:#fcd34d">
                <b>Missing Audit Settings:</b> ${issues.map(i => spEscapeHtmlDb(i)).join(' · ')}
                <div style="margin-top:4px; font-family:monospace; font-size:10px; color:#cbd5e1; background:rgba(0,0,0,0.35); padding:4px 6px; border-radius:3px; overflow-x:auto">
                    DBA Read-Only Guidance: ALTER SYSTEM SET logging_collector='on'; ALTER SYSTEM SET log_connections='on'; ALTER SYSTEM SET log_disconnections='on'; ALTER SYSTEM SET log_statement='ddl'; SELECT pg_reload_conf();
                </div>
               </div>`
            : '';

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

        return `<div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.08); border-left:3px solid ${statusColor}; border-radius:6px; padding:12px 14px; margin-bottom:10px">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap">
                    <span style="background:rgba(0,229,255,0.14); color:var(--cyan); border:1px solid rgba(0,229,255,0.3); font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; font-family:monospace">${eng} ${ver}</span>
                    <strong style="font-size:13px; color:var(--text); font-family:monospace">PORT ${port}</strong>
                    <span style="font-size:11px; color:var(--text2)">(${pid} · User: ${user})</span>
                    <span style="background:rgba(16,185,129,0.12); color:#6ee7b7; border:1px solid rgba(16,185,129,0.3); font-size:9.5px; font-weight:700; padding:1px 5px; border-radius:3px">100% READ-ONLY</span>
                </div>
                <span style="background:${statusBg}; color:${statusColor}; border:1px solid ${statusColor}55; font-size:10px; font-weight:700; padding:2px 8px; border-radius:4px">${statusLabel}</span>
            </div>
            <div style="margin-top:6px; font-size:11px; font-family:monospace; color:var(--text2)">
                <div><b>Data Dir:</b> <span style="color:var(--text)">${spEscapeHtmlDb(inst.data_dir || 'N/A')}</span></div>
                <div><b>Active Log:</b> <span style="color:var(--text)">${spEscapeHtmlDb(inst.active_log_file || 'None detected')}</span></div>
            </div>
            ${pgMeta}
            ${risksHtml}
            ${issuesHtml}
        </div>`;
    }).join('');
}

async function spRefreshDbInstances(serverId, containerId = 'i3t-databases-list', countBadgeId = 'i3-db-count', sessionsContainerId = 'i3t-db-sessions-list', sessionsBadgeId = 'i3-db-sessions-count') {
    if (!serverId) return;
    try {
        const [instRes, sessRes] = await Promise.all([
            apiFetch(`/api/servers/${serverId}/db-instances`),
            document.getElementById(sessionsContainerId)
                ? apiFetch(`/api/servers/${serverId}/db-sessions?limit=100`).catch(() => ({ sessions: [] }))
                : Promise.resolve(null),
        ]);
        spRenderDbInstances(containerId, countBadgeId, (instRes && instRes.instances) || []);
        if (sessRes && document.getElementById(sessionsContainerId)) {
            spRenderDbSessions(sessionsContainerId, sessionsBadgeId, sessRes.sessions || []);
        }
    } catch (e) {
        console.warn('Failed to load DB SIEM inventory:', e);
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
    const alertBg = dbAlerts > 0 ? 'rgba(168,85,247,0.22)' : 'rgba(148,163,184,0.12)';
    const alertFg = dbAlerts > 0 ? '#c084fc' : '#94a3b8';
    const alertBdr = dbAlerts > 0 ? 'rgba(168,85,247,0.45)' : 'rgba(148,163,184,0.25)';
    const alertTxt = dbAlerts > 0 ? `${dbAlerts} DB Alert${dbAlerts > 1 ? 's' : ''}` : '0 DB';

    return `<div class="sp-card-db-strip" style="display:flex; align-items:center; justify-content:space-between; gap:6px; margin-top:7px; padding:4px 8px; border-radius:5px; background:rgba(168,85,247,0.08); border:1px solid rgba(168,85,247,0.26); font-size:10px; font-family:var(--font-mono, monospace);">
        <div style="display:flex; align-items:center; gap:5px; min-width:0; overflow:hidden; white-space:nowrap; text-overflow:ellipsis;" title="${_spEsc(dotTitle)}">
            <span style="width:7px; height:7px; border-radius:50%; background:${dotColor}; flex-shrink:0; display:inline-block;"></span>
            <span style="color:#c084fc; font-weight:700;">${_spEsc(engTag + verStr)}</span>
            <span style="color:var(--text-sub, #94a3b8); overflow:hidden; text-overflow:ellipsis;">${_spEsc(portLabel)}</span>
            ${list.length > 1 ? `<span style="color:#a78bfa; font-weight:700;">(${list.length})</span>` : ''}
        </div>
        <span style="background:${alertBg}; color:${alertFg}; border:1px solid ${alertBdr}; padding:1px 5px; border-radius:4px; font-weight:700; flex-shrink:0;">${alertTxt}</span>
    </div>`;
}

function spRenderDbSessions(containerId, countBadgeId, sessions) {
    const box = document.getElementById(containerId);
    const badge = countBadgeId ? document.getElementById(countBadgeId) : null;
    const list = Array.isArray(sessions) ? sessions : [];
    if (badge) badge.textContent = String(list.length);
    if (!box) return;

    if (list.length === 0) {
        box.innerHTML = `<div style="text-align:center; padding:16px; color:var(--text2, #94a3b8); font-size:11.5px; background:rgba(255,255,255,0.02); border:1px dashed rgba(255,255,255,0.08); border-radius:6px">
            No Group C DB login/disconnection sessions recorded yet (requires <code>log_connections = on</code> &amp; <code>log_disconnections = on</code>). Strictly isolated from Linux OS User Audit.
        </div>`;
        return;
    }

    const rowsHtml = list.slice(0, 60).map((r) => {
        const st = String(r.status || 'active').toUpperCase();
        const stBg = st === 'ACTIVE' ? 'rgba(16,185,129,0.16)' : 'rgba(148,163,184,0.16)';
        const stFg = st === 'ACTIVE' ? '#34d399' : '#94a3b8';
        const loginStr = r.login_time ? new Date(r.login_time).toLocaleString() : '--';
        const durStr = r.duration_human || (r.duration_seconds !== null && r.duration_seconds !== undefined ? `${r.duration_seconds}s` : (st === 'ACTIVE' ? 'Active' : '--'));
        return `<tr style="border-bottom:1px solid rgba(255,255,255,0.05);">
            <td style="padding:6px 8px; font-family:monospace; color:#c084fc">${spEscapeHtmlDb((r.db_engine || 'pg').toUpperCase())}${r.port ? ':' + spEscapeHtmlDb(r.port) : ''}</td>
            <td style="padding:6px 8px; font-weight:600; color:var(--text)">${spEscapeHtmlDb(r.db_user || 'unknown')}</td>
            <td style="padding:6px 8px; color:var(--cyan); font-family:monospace">${spEscapeHtmlDb(r.db_name || '--')}</td>
            <td style="padding:6px 8px; font-family:monospace; color:var(--text2)">${spEscapeHtmlDb(r.client_ip || 'local')}</td>
            <td style="padding:6px 8px; font-size:10.5px; color:var(--text2)">${spEscapeHtmlDb(loginStr)}</td>
            <td style="padding:6px 8px; font-family:monospace; font-size:10.5px">${spEscapeHtmlDb(durStr)}</td>
            <td style="padding:6px 8px"><span style="background:${stBg}; color:${stFg}; font-size:9.5px; font-weight:700; padding:1px 6px; border-radius:4px">${st}</span></td>
        </tr>`;
    }).join('');

    box.innerHTML = `<div style="overflow-x:auto; border:1px solid rgba(255,255,255,0.07); border-radius:6px;">
        <table style="width:100%; border-collapse:collapse; font-size:11.5px; text-align:left;">
            <thead style="background:rgba(168,85,247,0.1); color:#d8b4fe; font-size:10px; text-transform:uppercase;">
                <tr>
                    <th style="padding:7px 8px">Engine</th>
                    <th style="padding:7px 8px">DB User</th>
                    <th style="padding:7px 8px">Database</th>
                    <th style="padding:7px 8px">Client IP</th>
                    <th style="padding:7px 8px">Login Time</th>
                    <th style="padding:7px 8px">Duration</th>
                    <th style="padding:7px 8px">Status</th>
                </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
        </table>
    </div>`;
}
