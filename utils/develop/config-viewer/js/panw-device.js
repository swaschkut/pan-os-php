/*
 * The device page (#page=panw-device&csp=<account>&serial=<serial>, opened from PANW data, support portal, Devices): everything
 * about one device of the copy - GET panw-data/support/device (PanwDeviceOverview, the same as type=panw-data
 * source=support-devices device serial=): the device and its licences, the hardware of exactly its model (its row of
 * PANW data, Hardware), its PAN-OS version (end of life, advisories, known issues), the newer releases of its platform (GET
 * panw-data/support-updates?model=, with the sign-in) and the projects it is in (found by serial / host name, linked by hand).
 */
'use strict';

async function showPanwDevice(csp, serial) {
    setPlace({ page: 'panw-device', csp: csp || '', serial: serial || '' });
    const o = await api('GET', 'panw-data/support/device?' + new URLSearchParams({ csp: csp || '', serial: serial || '' }).toString());
    const link = (url, text) => url && /^https:\/\//.test(url) ? el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text }) : null;
    const facts = (list) => list && list.length ? el('table', { class: 'plain objfields' }, el('tbody', {}, list.map(f => el('tr', {}, el('th', { text: f.label }),
        el('td', { class: 'wrap panw-lines' }, f.url ? link(f.url, f.value) : f.value))))) : null;
    const notes = (list) => list && list.length ? el('ul', { class: 'muted' }, list.map(n => el('li', { text: n }))) : null;
    // one row of a source shown as label / value (the hardware of the model: as PANW data, Hardware shows it)
    const record = (rec) => {
        if (!rec || !rec.row) return null;
        const r = rec.row;
        const cell = (k) => {
            const v = r[k];
            if (k === 'picture') return v ? el('td', {}, panwImage(rec.source, v, 'panw-picture')) : null;
            if (k === 'front') return Array.isArray(v) && v.length ? el('td', {}, v.map(n => panwImage(rec.source, n, 'panw-front'))) : null;
            if (k === 'links') return Array.isArray(v) && v.length ? el('td', { class: 'wrap' }, v.map(l => el('div', {}, link(l && l.url, (l && l.text) || 'open')))) : null;
            if (k === 'url') return v ? el('td', {}, link(v, 'open')) : null;
            const text = Array.isArray(v) ? v.join(', ') : String(v === undefined || v === null ? '' : v);
            return text === '' ? null : el('td', { class: 'wrap panw-lines', text });
        };
        return el('table', { class: 'plain objfields' }, el('tbody', {}, Object.entries(rec.columns).map(([k, label]) => {
            const td = cell(k);
            return td ? el('tr', {}, el('th', { text: label }), td) : null;
        }).filter(Boolean)));
    };
    const sourceOf = { advisories: 'security-advisories', known: 'panos-release-notes', device: 'support-devices' };
    // the licence files of the device: Fetch from the portal (now), the zip (the same as in the Devices list)
    const lic = panwLicences(o.csp, o.serial, o.licences_at || '', null, null);
    const cards = o.sections.map(s => el('div', { class: 'card', id: 'panw-device-' + s.id }, el('h3', { text: s.title }), notes(s.notes),
        s.id === 'device' ? el('div', { class: 'row' }, el('b', { text: 'Licence files:' }), lic.node) : null, facts(s.facts),
        s.record ? record(s.record) : null,
        s.table ? (s.table.rows.length ? el('div', { class: 'tablewrap' }, panwRows(s.table, sourceOf[s.id] || '')) : null) : null));

    // the newer releases of the platform of the model (the sign-in of the support portal)
    const relBody = el('div', {}, el('p', { class: 'muted', text: 'needs the sign-in of the support portal' }));
    let relInfo = {};
    // the download of a release into the viewer, its state in its row (the same as on the Updates page)
    const dl = panwDownloads(() => ({ csp: relInfo.csp || o.csp, kind: 'software', content: relInfo.content || '' }), null, () => relBody.isConnected);
    const relSel = el('select', {}, [['base-latest', 'base images + latest of each x.y'], ['latest', 'latest of each x.y'], ['preferred', 'preferred only'], ['all', 'all releases']]
        .map(([k, t]) => el('option', { value: k, text: t })));
    async function releases() {
        relBody.replaceChildren(el('p', { class: 'muted', text: 'loading …' }));
        try {
            const t = await api('GET', 'panw-data/support-updates?' + new URLSearchParams({ csp: o.csp, kind: 'software', model: o.hw_model || o.model, release: relSel.value, limit: '200' }).toString());
            const mine = o.panos;
            relInfo = t.info || {};
            dl.clear();
            relBody.replaceChildren(el('p', { class: 'muted', text: t.total + ' releases - ' + (relInfo.content_label || '') + (mine ? ' - installed: ' + mine : '') }),
                t.rows.length ? el('div', { class: 'tablewrap' }, table(['', 'Version', 'Base / latest', 'Released', 'Release type', 'Release notes', 'File', 'Size'], t.rows.map(r => {
                    const tr = el('tr', {}, el('td', { text: r.version + (r.version === mine ? ' (installed)' : '') }), el('td', { text: r.mark || '' }), el('td', { text: r.released || '' }),
                        el('td', { text: r.release_type || '' }), el('td', {}, r.notes ? link(r.notes, 'Release notes') : null), el('td', { text: r.file || '' }), el('td', { text: r.size || '' }));
                    tr.prepend(dl.cell(r, tr));
                    return tr;
                }))) : null,
                el('p', { class: 'muted' }, 'Download: into this installation, for every user in ', el('a', { href: '#' + new URLSearchParams({ page: 'panw-data', source: 'support-updates', kind: 'software', content: relInfo.content || '' }).toString(), text: 'Updates - Files in this installation', target: '_blank', rel: 'noopener' }), '. The installed version is marked.'));
            dl.refresh().catch(() => {});
        } catch (e) {
            relBody.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) }));
        }
    }
    relSel.addEventListener('change', () => releases());
    const relCard = el('div', { class: 'card', id: 'panw-device-releases' }, el('h3', { text: 'PAN-OS releases for the ' + (o.hw_model || o.model || 'model') }),
        el('div', { class: 'row' }, relSel, el('button', { type: 'button', text: 'Show', onclick: () => releases() })), relBody);

    // the projects: linked by hand, found by serial / host name in the newest version of each project
    const prj = o.projects || { linked: null, found: [], list: [] };
    const projBody = el('div', {});
    function showProjectsPart() {
        const pick = el('select', {}, el('option', { value: '', text: '- no project -' }), prj.list.map(p => el('option', { value: p.pid, text: p.name, selected: prj.linked && prj.linked.pid === p.pid })));
        const state = el('span', { class: 'muted' });
        projBody.replaceChildren(
            el('h4', { text: 'Linked by hand' }),
            prj.linked ? el('p', {}, prj.linked.gone ? el('span', { class: 'error', text: 'the linked project is gone or not yours any more' })
                : el('a', { href: '#' + new URLSearchParams({ project: prj.linked.pid }).toString(), target: '_blank', rel: 'noopener', text: prj.linked.name })) : el('p', { class: 'muted', text: 'none' }),
            el('div', { class: 'row' }, pick, el('button', { type: 'button', text: 'Link', onclick: (ev) => {
                const b = ev.currentTarget; b.disabled = true; state.textContent = 'saving …';
                api('PUT', 'panw-data/support/device/link', { csp: o.csp, serial: o.serial, pid: pick.value }).then(r => { prj.linked = r.linked; showProjectsPart(); })
                    .catch(e => { state.textContent = (e && e.message) || String(e); state.className = 'error'; b.disabled = false; });
            } }), state),
            el('h4', { text: 'Is it this device? (management address + your API key)' }), checkPart(),
            el('h4', { text: 'Found in the newest version of a project' }),
            prj.found.length ? table(['Project', 'Version', 'Found by', ''], prj.found.map(f => el('tr', {}, el('td', { text: f.project }), el('td', { text: f.version + ' (' + fmtTime(f.created) + ')' }),
                el('td', { text: f.how }), el('td', {}, el('a', { href: '#' + new URLSearchParams({ p: f.pid, c: f.cid }).toString(), target: '_blank', rel: 'noopener', text: 'open the version' })))))
                : el('p', { class: 'muted', text: 'no project of yours names its serial number or its device name as host name' }));
    }
    // the check of the serial: show system info with one of the user's API keys (a Panorama: show devices all) - read only
    let checked = null;
    function checkPart() {
        const keys = prj.keys || [];
        if (!keys.length) return el('p', { class: 'muted', text: 'no API key of a firewall / Panorama of yours - Account, My API keys (management address + key)' });
        const pick = el('select', {}, keys.map(k => el('option', { value: k.kid, text: k.label + ' - ' + k.target + (k.port ? ':' + k.port : '') + (k.project ? ' (used by the linked project)' : '') })));
        const out = el('div', { class: 'panw-row-action' + (checked ? (checked.match === 'no' ? ' panw-row-failed' : ' panw-row-done') : '') },
            checked ? el('span', { class: 'panw-row-state', text: (checked.match === 'no' ? '✗ ' : '✓ ') + checked.text + ' (' + fmtTime(checked.at) + ')' }) : null);
        const btn = el('button', { type: 'button', text: 'Check the serial', title: 'show system info with this key (read only); a Panorama: does it manage ' + o.serial + '?', onclick: () => {
            btn.disabled = true;
            out.className = 'panw-row-action panw-row-busy';
            out.replaceChildren(el('span', { class: 'panw-row-state', text: 'asking ' + (keys.find(k => k.kid === pick.value) || {}).target + ' …' }));
            api('POST', 'panw-data/support/device/check', { csp: o.csp, serial: o.serial, kid: pick.value })
                .then(r => { checked = r; if (r.match !== 'no' && r.device && (r.device['sw-version'] || (r.managed && r.managed['sw-version'])) && (r.managed ? r.managed['sw-version'] : r.device['sw-version']) !== o.panos) return showPanwDevice(o.csp, o.serial).then(() => message(r.text)); showProjectsPart(); })
                .catch(e => { out.className = 'panw-row-action panw-row-failed'; out.replaceChildren(el('span', { class: 'error panw-row-state', text: (e && e.message) || String(e) })); btn.disabled = false; });
        } });
        return el('div', {}, el('div', { class: 'row' }, pick, btn), out,
            checked && checked.device ? el('p', { class: 'muted', text: Object.entries(checked.device).map(([k, v]) => k + ' ' + v).join(', ') }) : null);
    }
    showProjectsPart();
    const projCard = el('div', { class: 'card', id: 'panw-device-projects' }, el('h3', { text: 'Projects' }), projBody);

    // the PAN-OS version everything on this page refers to - and where it comes from (the device or the portal)
    const versionLine = el('p', { class: 'panw-row-action ' + (o.panos_from === 'device' ? 'panw-row-done' : 'panw-row-busy') },
        el('b', { text: 'PAN-OS ' + (o.panos || '?') }), ' - ' + (o.panos_from === 'device'
            ? 'read from the device ' + fmtTime(o.live.at) + ' (' + o.live.target + (o.live.how === 'managed' ? ', its Panorama' : '') + '), kept - after an upgrade: Check the serial again' + (o.panos_portal && o.panos_portal !== o.panos ? ' - the portal still says ' + o.panos_portal : '')
            : 'from the support portal (often behind), not read from the device yet - Projects: Is it this device?'));
    const head = el('div', { class: 'card' }, el('h2', { text: [o.model, o.serial].filter(Boolean).join(' - ') + (o.name ? ' (' + o.name + ')' : '') }), versionLine,
        el('p', { class: 'muted' }, 'Everything pan-os-php knows about this device - from your copy of the support portal and the PANW data of this installation. ',
            el('a', { href: '#' + new URLSearchParams({ page: 'panw-data', source: 'support-devices', csp: o.csp }).toString(), text: 'All devices' })),
        el('div', { class: 'row' }, o.sections.map(s => el('a', { href: '#', text: s.title, onclick: (ev) => { ev.preventDefault(); document.getElementById('panw-device-' + s.id).scrollIntoView(); } })),
            el('a', { href: '#', text: 'Releases', onclick: (ev) => { ev.preventDefault(); relCard.scrollIntoView(); } }),
            el('a', { href: '#', text: 'Projects', onclick: (ev) => { ev.preventDefault(); projCard.scrollIntoView(); } })));
    // the sign-in of the support portal (fetch licence files, the releases and their download need it)
    const sso = el('div', { id: 'panw-sso-slot' });
    main(head, sso, cards.slice(0, 2), projCard, cards.slice(2, 3), relCard, cards.slice(3));
    panwSsoCard(() => showPanwDevice(csp, serial), 'support-portal').then(c => sso.replaceWith(c))
        .catch(e => sso.replaceWith(el('div', { class: 'card' }, el('p', { class: 'error', text: 'Palo Alto Networks sign-in not available: ' + ((e && e.message) || e) }))));
    releases();
    // the version of the device is kept in the copy once read (Check the serial); only when it was never read and the
    // linked project has a key, it is read once when the page opens (read only, show system info) - after an upgrade:
    // Check the serial again
    const auto = (prj.keys || []).find(k => k.project);
    if (auto && prj.linked && !prj.linked.gone && !o.live) {
        versionLine.append(el('span', { class: 'muted', text: ' - reading the version from ' + auto.target + ' …' }));
        api('POST', 'panw-data/support/device/check', { csp: o.csp, serial: o.serial, kid: auto.kid }).then(r => {
            const v = r.match === 'managed' ? (r.managed || {})['sw-version'] : (r.device || {})['sw-version'];
            if (r.match !== 'no' && v && v !== o.panos) return showPanwDevice(o.csp, o.serial);
            if (versionLine.isConnected) versionLine.lastChild.textContent = r.match === 'no' ? ' - ' + r.text : ' - read from the device now: ' + (v || '?');
        }).catch(e => { if (versionLine.isConnected) versionLine.lastChild.textContent = ' - could not read the device: ' + ((e && e.message) || e); });
    }
}
