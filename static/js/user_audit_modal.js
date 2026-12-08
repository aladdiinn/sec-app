// Shared Server Asset Modal "User Audit" Tab Controller
(function () {
    const state = {
        serverId: null,
        range: '3d',
        fromDate: '',
        toDate: '',
        expandedUsers: new Set(),
        loading: false,
        data: null,
        pollTimer: null,
    };

    function escHtml(v) {
        return String(v == null ? '' : v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function formatExactDateTime(isoStr) {
        if (!isoStr) return '';
        const d = new Date(isoStr);
        if (isNaN(d.getTime())) return String(isoStr);
        const pad = n => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    }

    function formatRelativeTooltip(isoStr) {
        if (!isoStr) return '';
        const d = new Date(isoStr);
        if (isNaN(d.getTime())) return '';
        const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
        if (diffSec < 60) return `${diffSec}s ago`;
        if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
        if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
        return `${Math.floor(diffSec / 86400)}d ago`;
    }

    function syncRangeInputs(rangeVal, fromDate, toDate) {
        const topSel = document.getElementById('i3-ua-range-select');
        if (topSel) topSel.value = rangeVal;
        const customBox = document.getElementById('i3-ua-custom-dates');
        if (customBox) customBox.style.display = rangeVal === 'custom' ? 'flex' : 'none';
        const fIn = document.getElementById('i3-ua-from');
        const tIn = document.getElementById('i3-ua-to');
        if (fIn && fromDate) fIn.value = fromDate;
        if (tIn && toDate) tIn.value = toDate;
    }

    window.resetModalUserAuditState = function () {
        if (state.pollTimer) {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
        }
        state.serverId = null;
        state.range = '3d';
        state.fromDate = '';
        state.toDate = '';
        state.expandedUsers.clear();
        state.data = null;
        syncRangeInputs('3d', '', '');
        const listEl = document.getElementById('i3-ua-users-list');
        if (listEl) listEl.innerHTML = '';
    };

    window.refreshModalUserAudit = function () {
        if (window.activeModalServerId) {
            window.loadModalUserAudit(window.activeModalServerId, { silent: false });
        }
    };

    function ensureUserAuditAutoRefresh() {
        if (state.pollTimer) return;
        state.pollTimer = setInterval(() => {
            const modal = document.getElementById('i3-modal');
            const tabPane = document.getElementById('i3t-user-audit');
            if (modal && modal.style.display !== 'none' && tabPane && tabPane.style.display !== 'none' && window.activeModalServerId) {
                window.loadModalUserAudit(window.activeModalServerId, { silent: true });
            }
        }, 15000);
    }

    window.onUserAuditRangeChange = function (rangeVal, fromDate, toDate) {
        state.range = rangeVal || '3d';
        if (typeof fromDate === 'string') state.fromDate = fromDate;
        if (typeof toDate === 'string') state.toDate = toDate;
        syncRangeInputs(state.range, state.fromDate, state.toDate);
        if (state.range === 'custom' && (!state.fromDate || !state.toDate)) return;
        if (window.activeModalServerId) {
            window.loadModalUserAudit(window.activeModalServerId);
        }
    };

    window.applyUserAuditCustomDates = function () {
        const fIn = document.getElementById('i3-ua-from');
        const tIn = document.getElementById('i3-ua-to');
        state.range = 'custom';
        state.fromDate = fIn ? fIn.value : '';
        state.toDate = tIn ? tIn.value : '';
        if (!state.fromDate || !state.toDate) {
            if (typeof showToast === 'function') showToast('Please select both From and To dates', 'warning');
            return;
        }
        if (window.activeModalServerId) {
            window.loadModalUserAudit(window.activeModalServerId);
        }
    };

    window.toggleUserAuditRow = function (unameKey) {
        if (state.expandedUsers.has(unameKey)) {
            state.expandedUsers.delete(unameKey);
        } else {
            state.expandedUsers.add(unameKey);
        }
        renderUserAuditList();
    };

    window.loadModalUserAudit = async function (serverId, opts) {
        if (!serverId) return;
        const silent = opts && opts.silent === true && state.serverId === serverId && !!state.data;
        if (state.serverId !== serverId) {
            state.expandedUsers.clear();
            state.serverId = serverId;
            state.data = null;
        }
        ensureUserAuditAutoRefresh();
        const listEl = document.getElementById('i3-ua-users-list');
        if (listEl && !silent) {
            listEl.innerHTML = '<div style="padding:20px; text-align:center; font-size:12px; color:var(--text2);">Loading real OS audit sessions from database...</div>';
        }
        const qs = new URLSearchParams({ range: state.range || '3d' });
        if (state.range === 'custom' && state.fromDate && state.toDate) {
            qs.set('from_date', state.fromDate);
            qs.set('to_date', state.toDate);
        }
        try {
            const res = await apiFetch(`/api/servers/${serverId}/user-audit?${qs.toString()}`);
            state.data = res;
            renderUserAuditList();
        } catch (err) {
            if (listEl && !silent) {
                listEl.innerHTML = `<div style="padding:16px; color:var(--red); font-size:12px;">Failed to load user audit sessions: ${escHtml(err.message || err)}</div>`;
            }
        }
    };

    function renderUserAuditList() {
        const listEl = document.getElementById('i3-ua-users-list');
        const metaEl = document.getElementById('i3-ua-meta');
        if (!listEl || !state.data) return;

        const users = state.data.users || [];
        if (metaEl) {
            metaEl.innerText = `${state.data.range_label || 'Last 3 Days'} · ${state.data.total_users || 0} user(s) · ${state.data.online_users || 0} online · ${state.data.total_sessions || 0} session(s)`;
        }
        if (!users.length) {
            listEl.innerHTML = `<div style="padding:24px; text-align:center; background:var(--bg3); border:1px solid var(--border); border-radius:8px; color:var(--text2); font-size:12.5px;">No recorded audit login/logout sessions found for this server in <strong>${escHtml(state.data.range_label || 'the selected window')}</strong>. Widen the filter window (7 / 30 / 90 days) to query older database records.</div>`;
            return;
        }

        listEl.innerHTML = users.map(u => {
            const uKey = String(u.username || '').toLowerCase();
            const isOpen = state.expandedUsers.has(uKey);
            const isOnline = !!u.is_online;
            const badgeHtml = isOnline
                ? `<span style="background:rgba(16,185,129,0.16); color:#10b981; border:1px solid rgba(16,185,129,0.4); font-size:10px; font-weight:700; padding:2px 8px; border-radius:12px;">ONLINE</span>`
                : `<span style="background:rgba(148,163,184,0.16); color:#94a3b8; border:1px solid rgba(148,163,184,0.35); font-size:10px; font-weight:700; padding:2px 8px; border-radius:12px;">OFFLINE</span>`;

            const loginStr = formatExactDateTime(u.summary_login_time);
            const logoutStr = formatExactDateTime(u.summary_logout_time);
            const loginRel = formatRelativeTooltip(u.summary_login_time);
            const logoutRel = formatRelativeTooltip(u.summary_logout_time);
            const summaryHtml = isOnline
                ? `<span title="${escHtml(loginRel)}">Login time: <strong>${escHtml(loginStr || '—')}</strong></span>`
                : `<span title="${escHtml(loginRel)}">Login time: <strong>${escHtml(loginStr || '—')}</strong></span> &middot; <span title="${escHtml(logoutRel)}">Logout time: <strong>${escHtml(logoutStr || '—')}</strong></span>`;

            const sessRows = (u.sessions || []).map(s => {
                const sIn = formatExactDateTime(s.login_time);
                const sOut = s.logout_time
                    ? `<span title="${escHtml(formatRelativeTooltip(s.logout_time))}">${escHtml(formatExactDateTime(s.logout_time))}</span>`
                    : `<span style="color:#10b981; font-weight:700;">still active</span>`;
                const srcText = [s.source_ip, s.auth_method].filter(Boolean).join(' · ') || '—';
                return `
                    <tr style="border-bottom:1px solid var(--border);">
                        <td style="padding:7px 10px; font-family:monospace; font-size:11.5px;" title="${escHtml(formatRelativeTooltip(s.login_time))}">${escHtml(sIn)}</td>
                        <td style="padding:7px 10px; font-family:monospace; font-size:11.5px;">${sOut}</td>
                        <td style="padding:7px 10px; font-size:11.5px; font-weight:600;">${escHtml(s.duration_display || 'still active')}</td>
                        <td style="padding:7px 10px; font-family:monospace; font-size:11px; color:var(--text2);">${escHtml(srcText)}</td>
                    </tr>
                `;
            }).join('');

            const inlineFilterOptions = [
                ['3d', 'Last 3 Days'],
                ['7d', 'Last 7 Days'],
                ['30d', 'Last 30 Days'],
                ['90d', 'Last 90 Days'],
                ['custom', 'Custom Range'],
            ].map(([val, lbl]) => `<option value="${val}" ${state.range === val ? 'selected' : ''}>${lbl}</option>`).join('');

            const expandedHtml = isOpen ? `
                <div style="border-top:1px solid var(--border); padding:12px 14px; background:var(--bg2);" onclick="event.stopPropagation()">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
                        <div style="font-size:12px; font-weight:700; color:var(--text);">Last logins <span style="font-weight:500; color:var(--text2); font-size:11px;">(${(u.sessions || []).length} session(s) in ${escHtml(state.data.range_label || 'range')})</span></div>
                        <div style="display:flex; align-items:center; gap:6px;">
                            <label style="font-size:11px; color:var(--text2);">Filter:</label>
                            <select class="mono" onchange="onUserAuditRangeChange(this.value)" style="padding:4px 8px; font-size:11px; background:var(--bg3); color:var(--text); border:1px solid var(--border); border-radius:4px;">
                                ${inlineFilterOptions}
                            </select>
                        </div>
                    </div>
                    <div style="max-height:240px; overflow-y:auto; border:1px solid var(--border); border-radius:6px; background:var(--bg);">
                        <table style="width:100%; border-collapse:collapse; text-align:left;">
                            <thead style="position:sticky; top:0; background:var(--bg3); z-index:2;">
                                <tr style="border-bottom:1px solid var(--border); font-size:10.5px; text-transform:uppercase; color:var(--text2);">
                                    <th style="padding:7px 10px;">Login (Timestamp)</th>
                                    <th style="padding:7px 10px;">Logout (Timestamp)</th>
                                    <th style="padding:7px 10px;">Duration</th>
                                    <th style="padding:7px 10px;">Source IP / Auth Method</th>
                                </tr>
                            </thead>
                            <tbody>${sessRows}</tbody>
                        </table>
                    </div>
                </div>
            ` : '';

            return `
                <div style="background:var(--bg3); border:1px solid var(--border); border-radius:8px; margin-bottom:10px; overflow:hidden;">
                    <div onclick="toggleUserAuditRow('${escHtml(uKey)}')" style="display:flex; justify-content:space-between; align-items:center; gap:12px; padding:12px 14px; cursor:pointer; flex-wrap:wrap;">
                        <div style="display:flex; align-items:center; gap:10px; min-width:180px;">
                            <strong style="font-size:13px; color:var(--text);">${escHtml(u.username)}</strong>
                            ${badgeHtml}
                        </div>
                        <div style="display:flex; align-items:center; gap:14px; margin-left:auto;">
                            <span style="font-size:12px; color:var(--text2);">${summaryHtml}</span>
                            <span style="font-size:11px; color:var(--text2); transition:transform 0.15s; display:inline-block; transform:rotate(${isOpen ? '180deg' : '0deg'});">▼</span>
                        </div>
                    </div>
                    ${expandedHtml}
                </div>
            `;
        }).join('');
    }
})();
