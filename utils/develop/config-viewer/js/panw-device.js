/*
 * The device page (#page=panw-device&csp=<account>&serial=<serial>, opened from PANW data, support portal, Devices): everything
 * about one device of the copy - GET panw-data/support/device (PanwDeviceOverview, the same as type=panw-data
 * source=support-devices device serial=): the device and its licences, the hardware of exactly its model (product
 * comparison), its PAN-OS version (end of life, advisories, known issues), the newer releases of its platform (GET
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
    // the product comparison of the model: one column, pictures and links as on the page Compare
    const compare = (c) => {
        if (!c || !c.rows.length) return null;
        const col = Object.keys(c.columns).find(k => /^p\d+$/.test(k));
        const cell = (v) => {
            if (Array.isArray(v)) {
                if (v.length && v[0] && v[0].image) return el('td', {}, v.map(x => panwImage(x.source, x.image, 'panw-front')));
                if (v.length && v[0] && v[0].url) return el('td', { class: 'wrap' }, v.map(l => el('div', {}, link(l.url, l.text || 'open'))));
                return el('td', { class: 'wrap', text: v.join(', ') });
            }
            return el('td', { class: typeof v === 'string' && v.includes('\n') ? 'wrap panw-lines panw-versions' : 'wrap', text: v === '' || v === null || v === undefined ? '–' : String(v) });
        };
        const rows = [];
        let group = null;
        for (const r of c.rows) {
            if (r.group !== group) { group = r.group; rows.push(el('tr', { class: 'panw-group' }, el('th', { colspan: '2', text: group }))); }
            rows.push(el('tr', {}, el('td', { class: 'wrap', title: r.details || '' }, r.feature), cell(r[col])));
        }
        return el('div', { class: 'tablewrap' }, el('table', { class: 'panw-compare' }, el('tbody', {}, rows)));
    };
    const sourceOf = { advisories: 'security-advisories', known: 'panos-release-notes', device: 'support-devices' };
    const cards = o.sections.map(s => el('div', { class: 'card', id: 'panw-device-' + s.id }, el('h3', { text: s.title }), notes(s.notes), facts(s.facts),
        s.compare ? compare(s.compare) : null,
        s.table ? (s.table.rows.length ? el('div', { class: 'tablewrap' }, panwRows(s.table, sourceOf[s.id] || '')) : null) : null));

    // the newer releases of the platform of the model (the sign-in of the support portal)
    const relBody = el('div', {}, el('p', { class: 'muted', text: 'needs the sign-in of the support portal' }));
    const relSel = el('select', {}, [['base-latest', 'base images + latest of each x.y'], ['latest', 'latest of each x.y'], ['preferred', 'preferred only'], ['all', 'all releases']]
        .map(([k, t]) => el('option', { value: k, text: t })));
    async function releases() {
        relBody.replaceChildren(el('p', { class: 'muted', text: 'loading …' }));
        try {
            const t = await api('GET', 'panw-data/support-updates?' + new URLSearchParams({ csp: o.csp, kind: 'software', model: o.model, release: relSel.value, limit: '200' }).toString());
            const mine = o.panos;
            relBody.replaceChildren(el('p', { class: 'muted', text: t.total + ' releases - ' + ((t.info && t.info.content_label) || '') + (mine ? ' - installed: ' + mine : '') }),
                t.rows.length ? el('div', { class: 'tablewrap' }, table(['Version', 'Base / latest', 'Released', 'Release type', 'Release notes', 'File', 'Size'], t.rows.map(r => el('tr', { class: r.version === mine ? 'panw-row-done' : '' },
                    el('td', { text: r.version + (r.version === mine ? ' (installed)' : '') }), el('td', { text: r.mark || '' }), el('td', { text: r.released || '' }), el('td', { text: r.release_type || '' }),
                    el('td', {}, r.notes ? link(r.notes, 'Release notes') : null), el('td', { text: r.file || '' }), el('td', { text: r.size || '' }))))) : null,
                el('p', { class: 'muted' }, 'Download into the viewer: ', el('a', { href: '#' + new URLSearchParams({ page: 'panw-data', source: 'support-updates', kind: 'software', content: (t.info && t.info.content) || '' }).toString(), text: 'Updates', target: '_blank', rel: 'noopener' })));
        } catch (e) {
            relBody.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) }));
        }
    }
    relSel.addEventListener('change', () => releases());
    const relCard = el('div', { class: 'card', id: 'panw-device-releases' }, el('h3', { text: 'PAN-OS releases for the ' + (o.model || 'model') }),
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
            el('h4', { text: 'Found in the newest version of a project' }),
            prj.found.length ? table(['Project', 'Version', 'Found by', ''], prj.found.map(f => el('tr', {}, el('td', { text: f.project }), el('td', { text: f.version + ' (' + fmtTime(f.created) + ')' }),
                el('td', { text: f.how }), el('td', {}, el('a', { href: '#' + new URLSearchParams({ p: f.pid, c: f.cid }).toString(), target: '_blank', rel: 'noopener', text: 'open the version' })))))
                : el('p', { class: 'muted', text: 'no project of yours names its serial number or its device name as host name' }));
    }
    showProjectsPart();
    const projCard = el('div', { class: 'card', id: 'panw-device-projects' }, el('h3', { text: 'Projects' }), projBody);

    const head = el('div', { class: 'card' }, el('h2', { text: [o.model, o.serial].filter(Boolean).join(' - ') + (o.name ? ' (' + o.name + ')' : '') }),
        el('p', { class: 'muted' }, 'Everything pan-os-php knows about this device - from your copy of the support portal and the PANW data of this installation. ',
            el('a', { href: '#' + new URLSearchParams({ page: 'panw-data', source: 'support-devices', csp: o.csp }).toString(), text: 'All devices' })),
        el('div', { class: 'row' }, o.sections.map(s => el('a', { href: '#', text: s.title, onclick: (ev) => { ev.preventDefault(); document.getElementById('panw-device-' + s.id).scrollIntoView(); } })),
            el('a', { href: '#', text: 'Releases', onclick: (ev) => { ev.preventDefault(); relCard.scrollIntoView(); } }),
            el('a', { href: '#', text: 'Projects', onclick: (ev) => { ev.preventDefault(); projCard.scrollIntoView(); } })));
    main(head, cards.slice(0, 2), projCard, cards.slice(2, 3), relCard, cards.slice(3));
    releases();
}
