/*
 * PAN-OS and content of the firewalls of a project's Panorama (#page=panw-fleet&pid=<project>, opened from the project):
 * one show devices all with one of the user's API keys (POST panw-data/fleet - PanwFleetReport, the same as type=panw-data
 * fleet), per firewall the advisories of its version and the version that fixes them, end of life, preferred release,
 * content against the newest, HA peers with other versions, the offline update package (download into the viewer) and the
 * report as HTML / CSV (GET panw-data/fleet/export).
 * The registered devices of a CSP account with their licences and when they end (#page=panw-expiry&csp=, opened from PANW
 * data, Support portal, Devices): GET panw-data/support/expiry (PanwLicenceReport, the same as type=panw-data
 * source=support-devices expiry) - with a Panorama project the devices it manages against the registered ones.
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

async function showPanwExpiry(csp, pid, days) {
    setPlace({ page: 'panw-expiry', csp: csp || '', pid: pid || '', days: days || '' });
    const q = () => ({ csp: csp || '', days: daysIn.value || '90', pid: prj.value, expired: expired.checked ? '1' : '0' });
    const daysIn = el('input', { type: 'number', min: '1', max: '3650', value: days || '90', style: 'width:6em' });
    const expired = el('input', { type: 'checkbox' }); expired.checked = true;
    const projects = ((await api('GET', 'projects')).projects || []).filter(p => !/^0+$/.test(p.pid));
    const prj = el('select', {}, [el('option', { value: '', text: 'no Panorama' }), ...projects.map(p => el('option', { value: p.pid, text: p.name }))]);
    prj.value = pid || '';
    const body = el('div', {});
    const exportLink = (format, text) => el('a', { class: 'button', download: '', text,
        href: API + '/panw-data/support/expiry/export?' + new URLSearchParams({ ...q(), format }).toString() });
    async function load() {
        setPlace({ page: 'panw-expiry', csp: csp || '', pid: prj.value, days: daysIn.value });
        body.replaceChildren(el('span', { class: 'panw-row-state', text: 'reading your copy …' }));
        let r;
        try { r = await api('GET', 'panw-data/support/expiry?' + new URLSearchParams(q()).toString()); }
        catch (e) { body.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); return; }
        const devLink = (sn) => el('a', { href: '#' + new URLSearchParams({ page: 'panw-device', csp: r.csp, serial: sn }).toString(), target: '_blank', rel: 'noopener', text: sn });
        const cell = (k, v, row) => k === 'serial' ? el('td', {}, devLink(v)) : el('td', { class: 'wrap', text: v === null || v === undefined ? '' : String(v) });
        const stateCls = (st) => st === 'expired' ? 'panw-fleet-bad' : /^ends within/.test(st || '') ? 'panw-fleet-warn' : '';
        const s = r.summary || {};
        body.replaceChildren(
            el('table', { class: 'plain' }, el('tbody', {}, el('tr', {}, Object.keys(s).map(k => el('th', { text: k.replace(/_/g, ' ') }))),
                el('tr', {}, Object.values(s).map(v => el('td', { text: String(v) }))))),
            el('div', { class: 'row' }, el('span', { class: 'muted', text: 'Your copy of account ' + r.csp + (r.synced_at ? ', synced ' + fmtTime(r.synced_at) : '') + ', as of ' + r.today
                + (r.managed_from ? ' - Panorama: ' + r.managed_from : '') }), exportLink('html', 'Export HTML'), exportLink('csv', 'Export CSV')),
            el('div', { class: 'card' }, el('h3', { text: 'Devices (' + r.devices.length + ')' }), el('div', { class: 'panw-fleet-scroll' },
                table(Object.values(r.device_columns), r.devices.map(d => el('tr', { class: d.expired ? 'panw-fleet-bad' : (d.soon || d.in_panorama === 'no' ? 'panw-fleet-warn' : '') },
                    Object.keys(r.device_columns).map(k => cell(k, d[k], d))))))),
            el('div', { class: 'card' }, el('h3', { text: 'Licences - the first to end on top (' + r.rows.length + ')' }), el('div', { class: 'panw-fleet-scroll' },
                table(Object.values(r.columns), r.rows.map(x => el('tr', { class: stateCls(x.state) }, Object.keys(r.columns).map(k => cell(k, x[k], x))))))),
            r.panorama ? el('div', { class: 'card' }, el('h3', { text: 'Managed by the Panorama, not registered in this account (' + r.unregistered.length + ')' }),
                r.unregistered.length ? table(['Serial number', 'Host name'], r.unregistered.map(u => el('tr', { class: 'panw-fleet-warn' }, el('td', { text: u.serial }), el('td', { text: u.hostname }))))
                    : el('p', { class: 'muted', text: 'none' })) : null);
    }
    main(el('h2', { text: 'Licence expiry - CSP account ' + (csp || '') }),
        el('div', { class: 'card' },
            el('p', { class: 'muted', text: 'Every registered device of your copy of the support portal with its licences and when they end (no request to the portal - Devices: Sync now for a new copy). With a Panorama project: which devices it manages (its last PAN-OS and content report, else its newest configuration).' }),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); load(); } },
                el('label', {}, 'Warn ', daysIn, ' days ahead'), el('label', { class: 'chk' }, expired, ' expired licences'), el('label', {}, 'Panorama: ', prj),
                el('button', { type: 'submit', class: 'primary', text: 'Show' }))),
        body);
    await load();
}
