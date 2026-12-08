/*
 * PAN-OS and content of the firewalls of a project's Panorama (#page=panw-fleet&pid=<project>, opened from the project):
 * one show devices all with one of the user's API keys (POST panw-data/fleet - PanwFleetReport, the same as type=panw-data
 * fleet), per firewall the advisories of its version and the version that fixes them, end of life, preferred release,
 * content against the newest, HA peers with other versions, the offline update package (download into the viewer) and the
 * report as HTML / CSV (GET panw-data/fleet/export).
 */
'use strict';

async function showPanwFleet(pid) {
    setPlace({ page: 'panw-fleet', pid: pid || '' });
    const o = await api('GET', 'panw-data/fleet?' + new URLSearchParams({ pid: pid || '' }).toString());
    const body = el('div', {});
    const keys = o.keys || [];
    const pick = el('select', {}, keys.map(k => el('option', { value: k.kid, text: k.label + ' - ' + k.target + (k.port ? ':' + k.port : '') + (k.project ? ' (used by this project)' : '') })));
    const state = el('span', {});
    const readBtn = el('button', { type: 'button', class: 'primary', text: 'Read from Panorama', title: 'show devices all with this API key (read only) - and the Updates of the support portal when you are signed in',
        onclick: async () => {
            readBtn.disabled = true;
            state.replaceChildren(el('span', { class: 'panw-row-state', text: 'asking ' + ((keys.find(k => k.kid === pick.value) || {}).target || '') + ' and the support portal …' }));
            try {
                const r = await api('POST', 'panw-data/fleet', { pid: o.pid, kid: pick.value });
                state.replaceChildren(el('span', { class: 'muted', text: 'read ' + fmtTime(r.report.from.at) + (r.report.kept ? ' - PAN-OS kept for ' + r.report.kept + ' device(s) of your copy of the support portal' : '') }));
                render(r.report);
            } catch (e) {
                state.replaceChildren(el('span', { class: 'error', text: (e && e.message) || String(e) }));
            } finally {
                readBtn.disabled = false;
            }
        } });
    const exportLink = (format, text) => el('a', { class: 'button', download: '', text,
        href: API + '/panw-data/fleet/export?' + new URLSearchParams({ pid: o.pid, format }).toString() });
    const sev = { CRITICAL: 'panw-fleet-bad', HIGH: 'panw-fleet-bad' };

    function render(rep) {
        if (!rep) { body.replaceChildren(el('p', { class: 'muted', text: 'No report yet - Read from Panorama.' })); return; }
        const s = rep.summary || {};
        const summary = el('table', { class: 'plain' }, el('tbody', {}, el('tr', {}, Object.keys(s).map(k => el('th', { text: k.replace(/_/g, ' ') }))),
            el('tr', {}, Object.values(s).map(v => el('td', { text: String(v) })))));
        const cols = rep.columns || {};
        const rows = (rep.rows || []).map(r => {
            const cls = sev[r.worst] || (r.recommended || r.content_outdated || r.ha_note ? 'panw-fleet-warn' : 'panw-fleet-ok');
            const adv = el('td', { class: 'wrap' }, (r.advisory_list || []).map(a => el('div', {},
                /^https:\/\//.test(a.url || '') ? el('a', { href: a.url, target: '_blank', rel: 'noopener noreferrer', text: a.id }) : a.id,
                ' ' + a.severity + (a.fix ? ' - ' + a.fix : ' - no fix in the release'))), r.fix_note ? el('div', { class: 'muted', text: r.fix_note }) : null);
            return el('tr', { class: cls }, Object.keys(cols).map(k => el('td', { class: 'wrap', text: String(r[k] === undefined || r[k] === null ? '' : r[k]) })), adv);
        });
        const fw = el('div', { class: 'card' }, el('h3', { text: 'Firewalls (' + rows.length + ')' }),
            el('div', { class: 'panw-fleet-scroll' }, table([...Object.values(cols), 'Advisories (fixed in)'], rows)));
        const ha = (rep.ha || []).length ? el('div', { class: 'card' }, el('h3', { text: 'HA peers with other versions' }),
            table(['Pair', 'Differences'], rep.ha.map(h => el('tr', { class: 'panw-fleet-warn' }, el('td', { text: h.pair }), el('td', { class: 'wrap', text: h.differences }))))) : null;
        // the offline package: each file a download into the viewer (the same as on the Updates page)
        const pkgRows = (rep.package || []).map(p => {
            const tr = el('tr', {});
            const dl = panwDownloads(() => ({ csp: '', kind: p.kind, content: p.content }), null, () => tr.isConnected);
            tr.append(dl.cell(p, tr), el('td', { text: p.kind }), el('td', { text: p.label }), el('td', { text: p.version }), el('td', { class: 'wrap', text: p.file }), el('td', { class: 'wrap', text: p.for }));
            dl.refresh().catch(() => {});
            return tr;
        });
        const pkg = el('div', { class: 'card' }, el('h3', { text: 'Offline update package' }),
            el('p', { class: 'muted', text: 'The files these firewalls need (recommended PAN-OS of their release, newest content) - downloaded into the viewer, then in PANW data, Support portal, Updates, Files for every user.' }),
            pkgRows.length ? table(['', 'Kind', 'Type', 'Version', 'File', 'For'], pkgRows)
                : el('p', { class: 'muted', text: rep.portal ? 'nothing to update' : 'needs the sign-in of the support portal (PANW data, Support portal)' }));
        body.replaceChildren(summary, (rep.notes || []).length ? el('ul', { class: 'muted' }, rep.notes.map(n => el('li', { text: n }))) : null,
            el('div', { class: 'row' }, el('span', { class: 'muted', text: 'Panorama ' + ((rep.from || {}).target || '?') + ', read ' + fmtTime((rep.from || {}).at) }),
                exportLink('html', 'Export HTML'), exportLink('csv', 'Export CSV')), fw, ha, pkg);
    }

    main(el('div', { class: 'row' }, el('h2', { text: 'PAN-OS and content - ' + o.project }),
            el('a', { href: '#' + new URLSearchParams({ project: o.pid }).toString(), text: 'back to the project' })),
        el('div', { class: 'card' },
            el('p', { class: 'muted', text: 'One "show devices all" on the Panorama (read only) against PANW data: advisories of the installed version and the version of its release that fixes them, end of life, preferred release, content, HA peers. With your sign-in of the support portal also the newest releases and content and the offline package.' }),
            keys.length ? el('div', { class: 'row' }, pick, readBtn, state)
                : el('p', { class: 'muted', text: 'no API key of a Panorama of yours - Account, My API keys (management address + key)' })),
        body);
    render(o.report);
}
