/*
 * pan-os-php config viewer - browser part, list of projects, the page of a project (members, versions, runs, project files).
 * Part of app.js in a file of its own: declarations only (functions, constants) - nothing runs when the file is
 * loaded. index.html loads the parts before app.js, which holds the helpers, the viewer / editor and the start.
 */
'use strict';

// ---------------------------------------------------------------- projects
async function showProjects() {
    state.project = null; state.config = null; state.cache.clear();
    setPlace(null);
    const list = (await api('GET', 'projects')).projects;
    const name = el('input', { required: true, maxlength: 80 });
    // many projects: a filter, the ones worked on last first
    const find = el('input', { type: 'search', placeholder: 'part of the name or owner', oninput: () => draw() });
    const body = el('div', {});
    function draw() {
        const w = find.value.trim().toLowerCase(), shown = list.filter(p => (p.name + ' ' + p.owner).toLowerCase().includes(w));
        shown.sort((a, b) => (b.updated || b.created) - (a.updated || a.created));
        body.replaceChildren(shown.length === 0 ? el('p', { class: 'muted', text: 'No project has "' + find.value.trim() + '".' }) :
            table(['Project', 'Versions', 'Last version', 'Owner', 'Your permission'], shown.map(p => el('tr', { title: 'created ' + fmtTime(p.created) },
                el('td', {}, el('button', { class: 'link', type: 'button', text: p.name, onclick: () => run(() => showProject(p.pid)) })),
                el('td', { text: String(p.versions ?? '') }), el('td', { text: p.updated ? fmtTime(p.updated) : '-' }), el('td', { text: p.owner }), el('td', {}, el('span', { class: 'badge', text: p.role }))))));
    }
    main(el('div', { class: 'card' }, el('h2', { text: 'Projects' }),
        el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => { await api('POST', 'projects', { name: name.value }); await showProjects(); }); } },
            field('New project', name), el('button', { class: 'primary', type: 'submit', text: 'Create' }), list.length > 7 ? field('Find', find) : null),
        list.length === 0 ? el('p', { class: 'muted', text: 'No projects yet. A project you create is visible only to you until you add members.' }) : body));
    if (list.length) draw();
}

function names(text) { return text.split(',').map(t => t.trim()).filter(t => t !== ''); }
function table(head, rows) {
    return el('table', { class: 'plain' }, el('thead', {}, el('tr', {}, head.map(h => el('th', { text: h })))), el('tbody', {}, rows));
}

// audit log: of one project (owner) or of everything (admin)
function auditCard(path, title) {
    const body = el('div', {});
    const user = el('input', { autocomplete: 'off', placeholder: 'all users' });
    async function load() {
        const q = new URLSearchParams({ limit: '200' });
        if (user.value.trim() !== '') q.set('user', user.value.trim());
        const lines = (await api('GET', path + '?' + q)).audit;
        body.replaceChildren(lines.length === 0 ? el('p', { class: 'muted', text: 'No entries.' }) :
            el('div', { class: 'tablewrap' }, table(['Time', 'User', 'Token', 'Address', 'Request', 'Status', 'Details'], lines.map(l => el('tr', {},
                el('td', { text: fmtTime(l.ts) }), el('td', { text: l.user || '' }), el('td', { text: l.token || '' }), el('td', { text: l.ip || '' }),
                el('td', { class: 'wrap', text: l.method + ' ' + l.route }), el('td', { text: String(l.status) }),
                el('td', { class: 'wrap', text: l.detail ? JSON.stringify(l.detail) : '' }))))));
    }
    return el('div', { class: 'card' }, el('h2', { text: title }),
        el('p', { class: 'muted', text: 'Logins, every request that is not a plain read (also refused ones) and every download. Newest first, 200 entries.' }),
        el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(load); } }, field('User', user), el('button', { type: 'submit', text: 'Show audit log' })), body);
}

async function showProject(pid) {
    const p = await api('GET', 'projects/' + pid);
    state.project = p; state.config = null; state.cache.clear();
    // the address says where we are (reload): the project and - set by projectTabs - its tab
    setPlace(Object.assign({ project: p.pid }, (state.projectTab || {})[p.pid] ? { tab: state.projectTab[p.pid] } : {}));
    const canWrite = p.role !== 'read', owner = p.role === 'owner';
    // project type of a plug-in: its roles (each bound to a device / tenant) for the forms of runs that read from one
    state.projectRoles = p.type ? p.type.roles : null;
    // access limited to some types / locations: no whole-configuration operations (download, upload, runs)
    const limited = !!(p.types || p.scope);
    const base = 'projects/' + pid;
    const [members, configs, tokens, files, offered, myKeys] = await Promise.all([api('GET', base + '/members'), api('GET', base + '/configs'), api('GET', base + '/tokens'), api('GET', base + '/files'),
        api('GET', 'playbooks').catch(() => ({ playbooks: [] })), api('GET', 'keys').catch(() => ({ keys: [] }))]);

    // ---- versions
    const file = el('input', { type: 'file', accept: '.xml,text/xml,application/xml', required: true });
    const versions = el('div', { class: 'card' }, el('h2', { text: 'Configuration versions' }),
        canWrite && !limited ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const fd = new FormData(); fd.append('config', file.files[0]);
            message('uploading ...'); await api('POST', base + '/configs', fd); await showProject(pid);
        }); } }, field('Upload a PAN-OS / Panorama XML configuration', file), el('button', { class: 'primary', type: 'submit', text: 'Upload' })) : null,
        configs.configs.length === 0 ? el('p', { class: 'muted', text: 'No configuration yet.' }) :
        table(['File', 'Created', 'By', 'Size', 'How it was created', ''], configs.configs.map(c => el('tr', {},
            el('td', {}, el('button', { class: 'link', type: 'button', text: c.name, onclick: () => run(() => showViewer(c)) })),
            el('td', { text: fmtTime(c.created) }), el('td', { text: c.created_by || '' }), el('td', { text: fmtSize(c.size) }), el('td', { class: 'wrap', text: c.note }),
            el('td', {}, limited ? null : el('a', { href: API + '/' + base + '/configs/' + c.cid + '/download', text: 'Download' }), ' ',
                // the XML of the version in a new tab: text with search, and as a tree
                limited ? null : el('a', { href: versionFileLink(pid, c.cid), target: '_blank', rel: 'noopener', title: 'the XML in a new tab: text with a search, and as a tree', text: 'XML' }), ' ',
                // a version saved from changes of the viewer: its changes as a pan-os-php playbook
                c.playbook && !limited ? el('button', { type: 'button', text: 'Playbook', title: 'the changes this version was saved from, as a pan-os-php playbook',
                    onclick: () => run(() => exportPlaybook(pid, c.cid, 'version', canWrite)) }) : null, ' ',
                canWrite && !limited ? el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                    if (!(await ask('Delete this version? Unsaved changes on it are lost.'))) return;
                    await api('DELETE', base + '/configs/' + c.cid); await showProject(pid);
                }) }) : null)))));

    // ---- import from a firewall / Panorama / SCM tenant (download only, with my own API key) -> a new version
    let importCard = null, deviceCard = null;
    if (canWrite && !limited) {
        const my = await api('GET', 'keys').catch(() => ({ keys: [] }));
        // a project bound by its first import: only keys of the same kind (PAN-OS) / of its SCM tenant
        const b = p.binding;
        const usable = my.keys.filter(k => k.import && !k.refused && (!b || (b.kind === 'panos' ? k.kind === 'panos' : k.kind === 'scm' && k.target === b.target)));
        const iRole = roleSelect(null);
        const iKey = el('select', {}, usable.map(k => el('option', { value: k.kid, text: (k.kind === 'scm' ? 'SCM TSG ' : '') + k.target + (k.label && k.label !== k.target ? ' (' + k.label + ')' : '') })));
        const iSource = el('select', {}, el('option', { value: 'candidate', text: 'candidate configuration' }), el('option', { value: 'running', text: 'running configuration' }));
        const sourceField = field('Configuration', iSource);
        // SCM: the scope of the import - chosen at the first import, changed later by the owner
        // not chosen yet: the default of the viewer (objects + policies - the other parts are chosen on purpose)
        const sc = p.import_scope || p.import_scope_default || { kind: 'config', areas: [], egress: false, config_scope: ['objects', 'policies'] };
        // what each part cost at the last import that read it (manifest.json of the SCM export)
        const tm = p.import_timing || null;
        const dur = sec => sec >= 90 ? Math.round(sec / 60) + ' min' : Math.round(sec) + ' s';
        const costOf = x => x ? ' – last time ' + dur(x.seconds) : (tm ? ' – not measured yet' : '');
        const isNew = a => !!(tm && tm.known_areas && tm.known_areas.length && !tm.known_areas.includes(a));
        const scopeLocked = !!p.import_scope && !owner;
        const AREA_LABEL = { infra: 'Infrastructure', 'service-connections': 'Service connections', 'remote-networks': 'Remote networks', 'mobile-users': 'Mobile users',
            'explicit-proxy': 'Explicit proxy', 'prisma-browser': 'Prisma Browser', iam: 'Identity & Access' };
        const sKind = el('select', { 'aria-label': 'scope of the SCM import', disabled: scopeLocked },
            [['config', 'configuration only'], ['areas', 'configuration + selected areas'], ['all', 'all (the areas of today)'], ['future', 'all, also future areas']]
                .map(([v, t]) => el('option', { value: v, text: t, selected: sc.kind === v })));
        const box = (v, label, on) => { const c = el('input', { type: 'checkbox', value: v, checked: on, disabled: scopeLocked }); return [c, el('label', { class: 'chk' }, c, ' ' + label)]; };
        const areaBoxes = (p.scm_areas || []).map(a => box(a, (AREA_LABEL[a] || a) + (isNew(a) ? ' (new)' : '') + costOf(tm && tm.areas ? tm.areas[a] : null),
            (sc.areas || p.scm_areas).includes(a)));
        const egressBox = box('egress', 'egress IPs (needs Infrastructure: its API key)', sc.egress !== false);
        const cfgBoxes = (p.scm_config_groups || []).map(g => box(g, g + (tm && tm.groups && tm.groups[g] ? ' (' + tm.groups[g].types + ' types)' : '') + costOf(tm && tm.groups ? tm.groups[g] : null),
            !sc.config_scope || sc.config_scope.length === 0 || sc.config_scope.includes(g)));
        const areaRow = el('div', { class: 'row scopeareas' }, ...areaBoxes.map(x => x[1]), egressBox[1]);
        // at least one group of the configuration: an empty list meant "all" and read the whole configuration unasked
        const scopeChecked = () => { if (!cfgBoxes.some(x => x[0].checked)) throw new Error('tick at least one group of the configuration (all five = the whole configuration)'); };
        const scopeOf = () => ({ kind: sKind.value, areas: areaBoxes.filter(x => x[0].checked).map(x => x[0].value), egress: egressBox[0].checked,
            config_scope: cfgBoxes.filter(x => x[0].checked).map(x => x[0].value) });
        // what the import reads and what it leaves out - with the time each part cost last time
        const scopeSummary = el('p', { class: 'muted scopesummary' });
        const summarize = () => {
            const s2 = scopeOf();
            if (!s2.config_scope.length) { scopeSummary.className = 'error scopesummary'; scopeSummary.textContent = 'No group of the configuration ticked - tick at least one (all five = the whole configuration).'; return; }
            scopeSummary.className = 'muted scopesummary';
            const groups = s2.config_scope;
            const areas = s2.kind === 'config' ? [] : s2.kind === 'areas' ? s2.areas : (p.scm_areas || []);
            const skipGroups = (p.scm_config_groups || []).filter(g => !groups.includes(g));
            const skipAreas = (p.scm_areas || []).filter(a => !areas.includes(a));
            let sec = 0, known = true;
            groups.forEach(g => { const x = tm && tm.groups && tm.groups[g]; if (x) sec += x.seconds; else known = false; });
            areas.forEach(a => { const x = tm && tm.areas && tm.areas[a]; if (x) sec += x.seconds; else known = false; });
            scopeSummary.textContent = 'The import reads: configuration (' + groups.join(', ') + ')' + (areas.length ? ', ' + areas.map(a => AREA_LABEL[a] || a).join(', ') : '')
                + (s2.kind !== 'config' && s2.egress ? ', egress IPs' : '')
                + (tm ? (known ? ' – last time about ' + dur(sec) : ' – last time at least ' + dur(sec) + ' (not every part measured yet)') : '')
                + '. Not read: ' + ([...skipGroups, ...skipAreas.map(a => AREA_LABEL[a] || a)].join(', ') || 'nothing') + '.';
        };
        [sKind, egressBox[0], ...areaBoxes.map(x => x[0]), ...cfgBoxes.map(x => x[0])].forEach(c => c.addEventListener('change', summarize));
        sKind.addEventListener('change', () => { areaRow.hidden = sKind.value !== 'areas'; });
        // the egress IPs need Infrastructure (the API key comes from its settings)
        const infraBox = areaBoxes.find(x => x[0].value === 'infra');
        if (infraBox) {
            egressBox[0].addEventListener('change', () => { if (egressBox[0].checked) infraBox[0].checked = true; });
            infraBox[0].addEventListener('change', () => { if (!infraBox[0].checked) egressBox[0].checked = false; });
        }
        areaRow.hidden = sc.kind !== 'areas';
        const scopeHint = el('span', { class: 'muted', text: p.import_scope ? '' : 'not chosen yet: the default reads objects + policies of the configuration only (until 2.1.63 an import without a chosen scope read everything) - saved with the first SCM import (or here)' });
        const scopeField = el('div', { class: 'scmscope' }, el('h3', { text: 'SCM import: scope' }), el('div', { class: 'row' }, field('Scope of the SCM import' + (scopeLocked ? ' (the owner changes it)' : ''), sKind),
            scopeHint,
            scopeLocked ? null : el('button', { type: 'button', text: 'Save scope', onclick: () => run(async () => {
                // saved without drawing the project again: the key chosen above stays
                scopeChecked();
                const x = await api('PUT', base + '/import-scope', scopeOf());
                p.import_scope = x.import_scope; scopeHint.textContent = 'saved'; scopeHint.className = 'ok';
                message('scope of the SCM import saved'); }) })), areaRow,
            el('div', { class: 'row' }, el('span', { class: 'muted', text: 'configuration:' }), ...cfgBoxes.map(x => x[1]), el('span', { class: 'muted', text: '(at least one)' })),
            scopeSummary);
        summarize();
        const importStatus = el('span', { class: 'muted' });
        const importBtn = el('button', { class: 'primary', type: 'submit', text: 'Import' });
        // while an import runs: the button is off and the state next to it (one import of a project at a time)
        const watchImport = (job) => {
            importBtn.disabled = true;
            const t = setInterval(async () => {
                const x = await api('GET', base + '/runs/' + job.jid).catch(() => null);
                if (!x) return;
                if (x.state === 'queued' || x.state === 'running') { importStatus.className = 'muted'; importStatus.textContent = 'import ' + x.state + ' …'; return; }
                clearInterval(t); importBtn.disabled = false;
                if (x.state === 'done') { importStatus.className = 'ok'; importStatus.textContent = 'import done - a new version'; const note = 'import done - a new version' + (x.error ? '. Attention: ' + x.error : ''); await showProject(pid); message(note, x.error ? 'error' : undefined); }
                else { importStatus.className = 'error'; importStatus.textContent = 'import ' + x.state + ': ' + (x.error || 'see Runs and project files'); }
            }, 2000);
            state.timers.push(t);
        };
        const keyChanged = () => { const k = usable.find(x => x.kid === iKey.value); sourceField.hidden = !k || k.kind === 'scm'; importStatus.textContent = ''; };
        iKey.addEventListener('change', keyChanged); keyChanged();
        const netOn = el('input', { type: 'checkbox', checked: p.network, disabled: !owner, onchange: (ev) => run(async () => {
            await api('PUT', base + '/network', { enabled: ev.target.checked }); await showProject(pid);
        }) });
        const why = !p.network_global ? 'Network for runs is off (an administrator turns it on under Account).'
            : !p.network ? 'Network is off for this project' + (owner ? ' - turn it on above.' : ' (the owner turns it on).')
            : usable.length === 0 ? (b ? 'You have no API key for ' + (b.kind === 'scm' ? 'the SCM tenant TSG ' + b.target : 'a firewall / Panorama') + ' (this project is bound to it) that may be used now - add one under Account, My API keys.'
                : 'You have no API key that may be used now - add one under Account, My API keys (and check the allow list of the administrator).') : null;
        importCard = el('div', { class: 'card' }, el('h2', { text: 'Import from a device' }),
            el('p', { class: 'muted', text: 'Downloads the configuration of a firewall / Panorama (XML API) or an SCM tenant - read only, nothing is written to the device - with your own API key. The result becomes a new version (see Runs and project files for the run).' }),
            el('div', { class: 'row' }, field('Network for this project' + (owner ? '' : ' (owner)'), netOn)),
            why ? el('p', { class: 'muted', text: why }) :
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const k = usable.find(x => x.kid === iKey.value);
                if (k && k.kind === 'scm' && !scopeLocked) {
                    try { scopeChecked(); } catch (e) { importStatus.className = 'error'; importStatus.textContent = e.message; throw e; }
                }
                importStatus.className = 'muted'; importStatus.textContent = 'starting …';
                let job;
                try {
                    job = await api('POST', base + '/import/runs', Object.assign(k && k.kind === 'panos' ? { kid: iKey.value, source: iSource.value } : Object.assign({ kid: iKey.value }, scopeLocked ? {} : { scope: scopeOf() }),
                        iRole && iRole.value ? { role: iRole.value } : {}));
                } catch (e) { importStatus.className = 'error'; importStatus.textContent = e.message; throw e; }
                if (k && k.kind === 'scm' && !scopeLocked) { p.import_scope = scopeOf(); scopeHint.textContent = ''; }
                importStatus.className = 'ok'; importStatus.textContent = 'import queued - it becomes a new version when it is done (Runs and project files)';
                message('import queued - it becomes a new version when it is done (Runs and project files)');
                watchImport(job);
            }); } }, field('From (my API key)', iKey), iRole ? field('Role', iRole) : null, sourceField, importBtn, importStatus),
            // the scope also without an import now (network off, no key yet): shown, saved by its own button
            !(p.binding && p.binding.kind === 'panos') ? scopeField : null);
        // an import of this project still queued / running (another page, another member): the button stays off
        const allRuns = why ? [] : ((await api('GET', base + '/runs').catch(() => ({ runs: [] }))).runs || []);
        if (!why) {
            const active = allRuns.find(r => r.type === 'import' && (r.state === 'queued' || r.state === 'running'));
            if (active) { importStatus.textContent = 'import ' + active.state + ' …'; watchImport(active); }
        }
        deviceCard = deviceWriteCard({ pid, base, p, owner, why, keys: usable.filter(k => k.kind === 'panos'), configs: configs.configs, runs: allRuns });
    }

    // ---- App-ID database of the project (its own, else the one of the installation)
    let appidCard = null;
    if (!limited) {
        const ai = await api('GET', base + '/appid');
        const pFile = el('input', { type: 'file', accept: '.xml', required: true });
        const my = canWrite ? (await api('GET', 'keys').catch(() => ({ keys: [] }))).keys.filter(k => k.kind === 'panos' && !k.refused) : [];
        const pKey = el('select', {}, my.map(k => el('option', { value: k.kid, text: k.target })));
        appidCard = el('div', { class: 'card' }, el('h2', { text: 'App-ID database' }),
            el('p', { text: (ai.from === 'project' ? 'own of this project' : ai.from === 'installation' ? 'the one of the installation' : 'the one of the image') + ': version ' + ((ai.meta && ai.meta.version) || '?')
                + (ai.meta && ai.meta.source && ai.from === 'project' ? ' (' + ai.meta.source + ', ' + ai.meta.user + ', ' + fmtTime(ai.meta.time) + ')' : '') }),
            canWrite ? el('div', { class: 'row' },
                p.network && my.length ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                    await api('POST', base + '/appid/runs', { kid: pKey.value }); message('App-ID download queued - Runs and project files');
                }); } }, field('From a firewall (my API key)', pKey), el('button', { type: 'submit', text: 'Download' }))
                    : el('span', { class: 'muted', text: !p.network ? 'Download from a firewall: network for this project is off (Import from a device).' : 'Download from a firewall: an own API key of a firewall is needed (Account, My API keys).' }),
                el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                    const fd = new FormData(); fd.append('file', pFile.files[0]); message('uploading ...'); await api('POST', base + '/appid', fd); await showProject(pid); message('App-ID database of the project installed');
                }); } }, field('Upload predefined.xml', pFile), el('button', { type: 'submit', text: 'Upload' })),
                ai.from === 'project' ? el('button', { class: 'danger', type: 'button', text: 'Use the one of the installation', onclick: () => run(async () => { await api('DELETE', base + '/appid'); await showProject(pid); }) }) : null) : null);
    }

    // ---- members with their grants (types, locations); the owner chooses the user from the users of the viewer
    const cands = owner ? (await api('GET', base + '/members/candidates').catch(() => ({ users: [] }))).users : [];
    const mUser = el('select', { required: true, 'aria-label': 'user' }, el('option', { value: '', text: cands.length ? '- choose a user -' : '(no other users)' }),
        cands.map(u => el('option', { value: u.name, text: u.name + (u.role ? ' (member: ' + u.role + ')' : '') })));
    // a member chosen: its permission in the form (to change it)
    mUser.addEventListener('change', () => { const m = members.members.find(x => x.user === mUser.value); if (m && m.role !== 'owner') mRole.value = m.role; });
    const mRole = el('select', {}, el('option', { value: 'read', text: 'read' }), el('option', { value: 'write', text: 'write (change and save)' }));
    const mTypes = el('input', { autocomplete: 'off', placeholder: 'all types' });
    const mScope = el('input', { autocomplete: 'off', placeholder: 'whole configuration' });
    const memberCard = el('div', { class: 'card' }, el('h2', { text: 'Members' }),
        owner ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const body = { user: mUser.value, role: mRole.value };
            if (names(mTypes.value).length) body.types = names(mTypes.value);
            if (names(mScope.value).length) body.scope = names(mScope.value);
            await api('PUT', base + '/members', body); await showProject(pid);
        }); } }, field('User name', mUser), field('Permission', mRole),
            el('label', { class: 'grow' }, 'Only these types (comma separated, e.g. address,service,rule)', mTypes),
            el('label', { class: 'grow' }, 'Only these locations (comma separated, e.g. shared,DG-Berlin)', mScope),
            el('button', { class: 'primary', type: 'submit', text: 'Add / change' })) : null,
        owner ? el('p', { class: 'muted', text: 'A member limited to types or locations must name one of its locations for every read and change, and can not download, upload or delete whole versions or start runs.' }) : null,
        table(['User', 'Permission', 'Types', 'Locations', ''], members.members.map(m => el('tr', {}, el('td', { text: m.user }), el('td', {}, el('span', { class: 'badge', text: m.role })),
            el('td', { class: 'wrap', text: m.role === 'owner' ? 'all' : (m.types ? m.types.join(', ') : 'all') }),
            el('td', { class: 'wrap', text: m.role === 'owner' ? 'whole configuration' : (m.scope ? m.scope.join(', ') : 'whole configuration') }),
            el('td', {}, m.role !== 'owner' && (owner || m.user === state.user) ? el('button', { class: 'danger', type: 'button', text: owner ? 'Remove' : 'Leave project', onclick: () => run(async () => {
                await api('DELETE', base + '/members/' + encodeURIComponent(m.user));
                if (owner) await showProject(pid); else await showProjects();
            }) }) : null)))));

    // ---- API tokens (scripts)
    const tLabel = el('input', { required: true, maxlength: 80, autocomplete: 'off' });
    const tRole = el('select', {}, el('option', { value: 'read', text: 'read' }), canWrite ? el('option', { value: 'write', text: 'write' }) : null);
    const tDays = el('input', { type: 'number', min: 1, max: 365, value: 30, required: true });
    const tokenOnce = el('div', {});
    // my API keys for the token (todo/mcp-server.md, step 4): only the keys I unlock for tokens (Account, My API keys)
    const keysForTokens = (myKeys.keys || []).filter(k => k.import && (k.token_unlocked || []).includes('read'));
    // the levels of the chain read -> write -> commit -> push -> push-unapproved that any of my keys unlocks
    const tChain = ['read', 'write', 'commit', 'push', 'push-unapproved'];
    const tMax = Math.max(-1, ...keysForTokens.map(k => (k.token_unlocked || []).length - 1));
    const tKeyRead = el('select', { disabled: keysForTokens.length === 0 }, el('option', { value: '', text: 'none' }),
        tChain.slice(0, tMax + 1).map(c => el('option', { value: c, text: c === 'read' ? 'read (import, dry run)' : '+ ' + c })));
    const tKeys = el('select', { disabled: keysForTokens.length === 0 }, el('option', { value: '', text: 'all keys I unlock' }),
        keysForTokens.map(k => el('option', { value: k.kid, text: (k.kind === 'scm' ? 'SCM TSG ' : '') + k.target + (k.label && k.label !== k.target ? ' (' + k.label + ')' : '') })));
    const mcpOn = el('input', { type: 'checkbox', checked: !!p.mcp, disabled: !owner, onchange: (ev) => run(async () => {
        await api('PUT', base + '/mcp', { enabled: ev.target.checked }); await showProject(pid);
    }) });
    const tokenCard = el('div', { class: 'card' }, el('h2', { text: 'API tokens' }),
        el('p', { class: 'muted', text: 'For scripts: "Authorization: Bearer <token>" instead of a login. A token works for this project only, with at most the chosen permission, and follows your own types and locations.' }),
        el('div', { class: 'row' }, field('MCP for this project' + (owner ? '' : ' (owner)'), mcpOn)),
        el('p', { class: 'muted', text: 'MCP: an AI assistant (e.g. Claude) uses this project with an API token (api.php/mcp, help page API). Off by default. With it on, the content of the configuration goes to the provider of the assistant.' }),
        el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const body = { label: tLabel.value, role: tRole.value, days: parseInt(tDays.value, 10) };
            if (tKeyRead.value) { body.key_perms = tChain.slice(0, tChain.indexOf(tKeyRead.value) + 1); if (tKeys.value) body.key_kids = [tKeys.value]; }
            const r = await api('POST', base + '/tokens', body);
            await showProject(pid);
            // shown once: the server keeps only a hash
            document.getElementById('token-once').replaceChildren(el('p', { text: 'New token "' + r.label + '" - copy it now, it is not shown again:' }),
                el('input', { class: 'token', readonly: true, value: r.token, onfocus: (e) => e.target.select() }));
        }); } }, field('Label', tLabel), field('Permission', tRole), field('Valid for (days)', tDays),
            field('May use my API keys', tKeyRead), field('Keys', tKeys), el('button', { class: 'primary', type: 'submit', text: 'Create token' })),
        el('p', { class: 'muted', text: keysForTokens.length === 0 ? 'API keys for the token: you have not unlocked any of your keys of firewalls / Panoramas / SCM tenants for API tokens (Account, My API keys).'
            : 'API keys for the token: an import with a key (run_import, a new version) needs the permission write and network on for the project. The secret of a key is never given to the token; what you take back under Account, My API keys stops at once.' }),
        Object.assign(tokenOnce, { id: 'token-once' }),
        tokens.tokens.length === 0 ? el('p', { class: 'muted', text: 'No tokens.' }) :
        table(['Label', 'User', 'Permission', 'My API keys', 'Created', 'Expires', 'Last used', ''], tokens.tokens.map(t => el('tr', {},
            el('td', { text: t.label }), el('td', { text: t.user }), el('td', {}, el('span', { class: 'badge', text: t.role })),
            el('td', { class: 'wrap', text: (t.key_perms || []).length === 0 ? '-' : t.key_perms.join(', ') + (t.key_kids ? ' (' + t.key_kids.length + ' key' + (t.key_kids.length === 1 ? '' : 's') + ')' : ' (all unlocked)') }),
            el('td', { text: fmtTime(t.created) }),
            el('td', { text: fmtTime(t.expires) + (t.expires * 1000 < Date.now() ? ' (expired)' : '') }), el('td', { text: fmtTime(t.last_used) }),
            el('td', {}, el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                if (!(await ask('Delete the token "' + t.label + '"? Scripts that use it stop working.'))) return;
                await api('DELETE', base + '/tokens/' + t.tid); await showProject(pid);
            }) }))))));

    // ---- what the project uses on the disk; the stage files of finished runs (a copy of the configuration after every
    // step of a playbook) can go - the results stay
    const storageCard = limited ? null : el('div', { class: 'card' }, el('h2', { text: 'Storage' }), el('p', { class: 'muted', text: 'loading…' }));
    const drawStorage = async () => {
        if (!storageCard) return;
        const s = await api('GET', base + '/storage');
        storageCard.replaceChildren(el('h2', { text: 'Storage' }),
            el('p', { class: 'muted', text: 'What this project uses on the disk. A playbook run keeps a copy of the configuration after every step (stage files, stage/) - for a large configuration that is most of it. Nothing needs them once the run is finished: its result (out.xml), run.log, set commands, exports and stats stay. "Remove stage files" in the settings of a playbook run (or of a page of a plug-in) keeps them small from the start.' }),
            table(['', 'Size', ''], [
                el('tr', {}, el('td', { text: 'Configuration versions (' + s.versions_count + ')' }), el('td', { text: fmtSize(s.versions) }), el('td', {})),
                el('tr', {}, el('td', { text: 'Project files (' + s.files_count + ')' }), el('td', { text: fmtSize(s.files) }), el('td', {})),
                el('tr', {}, el('td', { text: 'Runs (' + s.runs_count + ')' }), el('td', { text: fmtSize(s.runs) }), el('td', { class: 'muted', text: 'Delete runs in the list above (a page of a plug-in may offer it for many)' })),
                el('tr', {}, el('td', { text: '… of that: stage files of finished runs (' + s.stage_runs + ')' }), el('td', { text: fmtSize(s.stage) }),
                    el('td', {}, canWrite && s.stage_runs ? el('button', { type: 'button', class: 'danger', text: 'Remove stage files', onclick: () => run(async () => {
                        if (!(await ask('Remove the stage files of ' + s.stage_runs + ' finished run(s) (' + fmtSize(s.stage) + ')? The results of the runs stay.'))) return;
                        const r = await api('POST', base + '/storage/stage-files');
                        message('stage files of ' + r.runs + ' run(s) removed (' + fmtSize(r.bytes) + ')'); await drawStorage();
                    }) }) : null))]));
    };
    if (storageCard) run(drawStorage);

    // ---- project files: playbook JSON, BP JSON
    const plug = state.meta.plugins || { runs: {}, kinds: {}, plugins: [] };
    const fKind = el('select', {}, el('option', { value: 'playbook', text: 'playbook JSON' }), el('option', { value: 'bp', text: 'BP JSON' }),
        el('option', { value: 'difffilter', text: 'diff filter JSON (type=diff)' }),
        el('option', { value: 'validation', text: 'validation rules JSON (type=config-validation)' }),
        Object.entries(plug.kinds).map(([k, title]) => el('option', { value: k, text: title })));
    const fFile = el('input', { type: 'file', required: true });
    const filesCard = el('div', { class: 'card' }, el('h2', { text: 'Project files' }),
        el('p', { class: 'muted', text: 'Playbooks and BP JSON files for runs, for the checks of a read (?bp=) and for alert-only-set / best-practice-set. A playbook is checked when it is uploaded: only steps that work on the configuration and write plain file names.' }),
        canWrite && !limited ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const fd = new FormData(); fd.append('file', fFile.files[0]);
            await api('POST', base + '/files?kind=' + fKind.value, fd); await showProject(pid);
        }); } }, field('Kind', fKind), field('File', fFile), el('button', { class: 'primary', type: 'submit', text: 'Upload' })) : null,
        canWrite && !limited ? el('div', { class: 'row' },
            el('button', { type: 'button', text: 'New playbook (editor)', onclick: () => openEditor('playbook', pid, null, () => showProject(pid)) }),
            el('button', { type: 'button', text: 'New BP JSON (editor)', onclick: () => openEditor('bp', pid, null, () => showProject(pid)) }),
            el('button', { type: 'button', text: 'New validation rules: device (editor)', title: 'a copy of the device rules shipped with pan-os-php (type=config-validation)', onclick: () => openEditor('validation', pid, null, () => showProject(pid), 'device') }),
            el('button', { type: 'button', text: 'New validation rules: network (editor)', title: 'a copy of the network rules shipped with pan-os-php (type=config-validation)', onclick: () => openEditor('validation', pid, null, () => showProject(pid), 'network') })) : null,
        files.files.length === 0 ? el('p', { class: 'muted', text: 'No files.' }) :
        table(['File', 'Kind', 'Created', 'By', 'Size', ''], files.files.map(f => el('tr', {},
            el('td', { text: f.name }), el('td', {}, el('span', { class: 'badge', text: f.kind })), el('td', { text: fmtTime(f.created) }), el('td', { text: f.created_by || '' }),
            el('td', { text: fmtSize(f.size) }),
            el('td', {}, el('a', { href: API + '/' + base + '/files/' + f.fid + '/download', text: 'Download' }), ' ',
                canWrite && !limited && (f.kind === 'playbook' || f.kind === 'bp' || f.kind === 'validation') ? el('button', { type: 'button', text: 'Edit', title: 'open a copy in the editor - saving makes a new file',
                    onclick: () => openEditor(f.kind, pid, f, () => showProject(pid)) }) : null, ' ',
                canWrite && !limited ? el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                    if (!(await ask('Delete the file "' + f.name + '"?'))) return;
                    await api('DELETE', base + '/files/' + f.fid); await showProject(pid);
                }) }) : null)))));

    // ---- runs (jobs): stats, playbook
    let runsCard = null;
    if (!limited) {
        // a version in a list: name, time and its note - results of runs have the same name as the version they come
        // from, the note says which run (and which pan-os-php image) made them
        const versionText = c => c.name + ' - ' + fmtTime(c.created) + (c.note ? ' - ' + (c.note.length > 70 ? c.note.slice(0, 69) + '…' : c.note) : '');
        const rVersion = el('select', { required: true }, configs.configs.map(c => el('option', { value: c.cid, text: versionText(c), title: c.note || null })));
        const rType = el('select', {}, el('option', { value: 'stats', text: 'stats (BPA figures)' }), el('option', { value: 'playbook', text: 'playbook' }),
            el('option', { value: 'diff', text: 'diff (compare two versions)' }),
            el('option', { value: 'config-validation', text: 'config validation (device / network settings)' }),
            canWrite ? el('option', { value: 'psk-list', text: 'IKE gateways / PSK list' }) : null,
            Object.entries(plug.runs).map(([k, r]) => el('option', { value: k, text: r.title })));
        // predefined playbooks (shipped with pan-os-php, turned on by an administrator) and the playbook files of the project
        const ownPb = files.files.filter(f => f.kind === 'playbook');
        const rPlaybook = el('select', {}, el('option', { value: '', text: '- choose a playbook -' }),
            offered.playbooks.length ? el('optgroup', { label: 'predefined (pan-os-php)' }, offered.playbooks.map(p => el('option', { value: 'predefined:' + p.name, text: p.name + ' (' + p.steps + ' steps)' }))) : null,
            ownPb.length ? el('optgroup', { label: 'project files' }, ownPb.map(f => el('option', { value: f.fid, text: f.name }))) : null);
        if (offered.playbooks.length) rPlaybook.value = 'predefined:' + (offered.playbooks.find(p => p.name === 'visibility.json') || offered.playbooks[0]).name;
        const rBp = el('select', {}, el('option', { value: '', text: 'BP JSON shipped with pan-os-php' }), files.files.filter(f => f.kind === 'bp').map(f => el('option', { value: f.fid, text: f.name })));
        const rLocation = el('input', { value: 'any', maxlength: 63 });
        // playbook options for large configurations (type=playbook: subprocess, memorythreshold, debugmemory, removestagefiles)
        const oSub = el('input', { type: 'checkbox' }), oThr = el('input', { type: 'number', min: 64, max: 1048576, step: 64, placeholder: 'MB', class: 'narrow' });
        const oDbg = el('input', { type: 'checkbox' }), oRm = el('input', { type: 'checkbox' });
        // inmemory: one process holds the configuration - not together with a process per step
        const oMem = el('input', { type: 'checkbox', onchange: () => { if (oMem.checked) oSub.checked = false; } });
        oSub.addEventListener('change', () => { if (oSub.checked) oMem.checked = false; });
        const pbOpts = el('details', { class: 'pbopts' }, el('summary', { text: 'Options for large configurations' }),
            el('div', { class: 'row' }, field('Configuration in memory (inmemory)', oMem), field('Every step its own process (subprocess)', oSub), field('Own process above (memorythreshold, MB)', oThr),
                field('Memory use in run.log (debugmemory)', oDbg), field('Remove stage files (removestagefiles)', oRm)),
            el('p', { class: 'muted', text: 'inmemory: the configuration is loaded once and every step works on it in memory, it is saved once at the end - much faster on a large configuration, the same result (it needs the memory of one loaded configuration, with set commands of a second copy of its XML). '
                + 'subprocess: every step runs as its own PHP process, its memory is free again afterwards - slower, needs least memory. memorythreshold: only steps that start while the run uses more than this many MB run as their own process. The memory a run may use at all is set by the administrator of the computer (VIEWER_RUN_MEMORY).' }));
        // a second playbook whose steps run after the first, in the same run (e.g. stats and security profile overviews of the result)
        const rThen = el('select', { title: 'the steps of this playbook run after the first one, in the same run - e.g. the stats and the security profile overviews of the result' },
            el('option', { value: '', text: '- none -' }), ownPb.map(f => el('option', { value: f.fid, text: f.name })));
        const thenField = field('Then (second playbook)', rThen);
        // diff: this version (file1, the original) against another one (file2); set commands from file1 to file2
        const dOther = el('select', {}, configs.configs.map(c => el('option', { value: c.cid, text: versionText(c), title: c.note || null })));
        if (configs.configs.length > 1) dOther.value = configs.configs[0].cid;
        if (configs.configs.length > 1) rVersion.value = configs.configs[1].cid;
        const dSet = el('input', { type: 'checkbox', checked: true }), dOrder = el('input', { type: 'checkbox' });
        const dXpath = el('input', { maxlength: 2000, placeholder: "optional, e.g. /config/devices/entry[@name='localhost.localdomain']/device-group" });
        const dFilter = el('select', {}, el('option', { value: '', text: '(none)' }), files.files.filter(f => f.kind === 'difffilter').map(f => el('option', { value: f.fid, text: f.name })));
        // … or two parts of this version: device groups / vsys / templates by name ({{name}} in the XPath, name1 = file1, name2 = file2)
        const D_PARTS = { dg: ['device groups (Panorama)', "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{{name}}']"],
            vsys: ['vsys (firewall)', "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{{name}}']"],
            tpl: ['templates (Panorama)', "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='{{name}}']"],
            own: ['own XPath with {{name}}', ''] };
        const dMode = el('select', {}, el('option', { value: 'versions', text: 'another version' }), el('option', { value: 'names', text: 'two parts of this version (by name)' }));
        const dPart = el('select', {}, Object.entries(D_PARTS).map(([k, v]) => el('option', { value: k, text: v[0] })));
        const dName1 = el('input', { maxlength: 63, placeholder: 'e.g. DG-old' }), dName2 = el('input', { maxlength: 63, placeholder: 'e.g. DG-new' });
        const dTpl = el('input', { maxlength: 2000, value: D_PARTS.dg[1] });
        dPart.addEventListener('change', () => { if (D_PARTS[dPart.value][1]) dTpl.value = D_PARTS[dPart.value][1]; dTpl.readOnly = dPart.value !== 'own'; });
        dTpl.readOnly = true;
        const otherFields = el('span', { class: 'row' }, field('Compare with (file2, the newer one)', dOther), el('label', { class: 'grow' }, 'Only this part (XPath)', dXpath),
            field('Diff filter (JSON)', dFilter));
        const nameFields = el('span', { class: 'row', hidden: true }, field('Part', dPart), field('Name 1 (file1)', dName1), field('Name 2 (file2)', dName2),
            el('label', { class: 'grow' }, 'XPath ({{name}} = the name)', dTpl));
        dMode.addEventListener('change', () => { otherFields.hidden = dMode.value !== 'versions'; nameFields.hidden = dMode.value !== 'names'; });
        const diffFields = el('span', { class: 'row' }, field('Compare', dMode), otherFields, nameFields, field('Set commands file1 → file2', dSet),
            field('No rule order check', dOrder));
        // config validation: the settings of the version against a rule set - of the firewall / Panorama itself, a template,
        // a template stack (the effective value) or the stack of a firewall
        const vTarget = el('input', { value: 'device', maxlength: 80, list: 'cvTargets', title: 'device (the firewall / Panorama itself) | template:<name> | template-stack:<name> | template-stack:any | firewall:<serial>' });
        const vTargets = el('datalist', { id: 'cvTargets' }, ['device', 'template-stack:any', 'template-stack:', 'template:', 'firewall:'].map(v => el('option', { value: v })));
        const vArea = el('select', {}, el('option', { value: '', text: 'device + network' }), el('option', { value: 'device', text: 'device' }), el('option', { value: 'network', text: 'network' }));
        const vRules = el('select', {}, el('option', { value: '', text: 'the rules shipped with pan-os-php' }), files.files.filter(f => f.kind === 'validation').map(f => el('option', { value: f.fid, text: f.name })));
        const vAll = el('input', { type: 'checkbox' });
        const validationFields = el('span', { class: 'row' }, field('Target', vTarget), vTargets, field('Area', vArea), field('Rules', vRules), field('Also list what is fulfilled / off', vAll),
            el('span', { class: 'muted', text: 'Read only. Result files: config-validation.html, config-validation.json. Panorama: "device" is Panorama itself - the settings of the firewalls are in the template stacks.' }));
        const pbField = field('Playbook', rPlaybook), locField = field('Location', rLocation), bpField = field('BP JSON', rBp), versionField = field('Version', rVersion);
        // another pan-os-php image for a stats / playbook run (e.g. the same playbook with an older release): the names
        // the installation lists - no field when it lists none
        const runImages = (plug.images || []);
        const rImage = el('select', { title: 'run with another pan-os-php image of this installation - it may not know every option of this viewer' }, el('option', { value: '', text: 'the image of the viewer' }), runImages.map(v => el('option', { value: v, text: v })));
        const imageField = field('pan-os-php image', rImage);
        // PSK list: this version and / or - with an SCM key of mine - the firewalls managed by SCM (newest local
        // configuration), both compared by the SHA-1 of the pre-shared key; the PSK lists are sensitive (download once)
        // only SCM keys the project may use: bound to a tenant - only that one; bound to a firewall / Panorama - none; a
        // project type with roles - the tenants of its SCM roles (a free SCM role: any)
        const pskRoles = (state.projectRoles || []).filter(r => r.kind === 'scm');
        const pskFits = k => p.binding && !pskRoles.length ? p.binding.kind === 'scm' && (!p.binding.target || p.binding.target === k.target)
            : !pskRoles.length || pskRoles.some(r => !r.target || r.target === k.target);
        const pskKeys = canWrite ? (await api('GET', 'keys').catch(() => ({ keys: [] }))).keys.filter(k => k.kind === 'scm' && !k.refused && pskFits(k)) : [];
        const pskNoVersion = el('option', { value: '', text: '- no version (only the firewalls of SCM) -' });
        const pskKey = el('select', {}, el('option', { value: '', text: '- none (only the version) -' }),
            pskKeys.map(k => el('option', { value: k.kid, text: 'SCM TSG ' + k.target + (k.label && k.label !== k.target ? ' (' + k.label + ')' : '') })));
        const pskRole = roleSelect('scm');
        const pskFields = el('span', { class: 'row' }, field('Firewalls managed by SCM (my SCM key)', pskKey), pskRole ? field('Role', pskRole) : null,
            el('span', { class: 'muted', text: 'PSK lists (clear text): sensitive, download once. Comparison and SHA-1 lists: result files.' }));
        // run types of plug-ins: the fields the plug-in declares (text, location, a project file of a kind)
        const plugFields = el('span', { class: 'row' });
        let plugInputs = [];
        const typeChanged = () => {
            const pr = plug.runs[rType.value];
            pbField.hidden = pbOpts.hidden = rType.value !== 'playbook'; locField.hidden = rType.value !== 'stats';
            thenField.hidden = rType.value !== 'playbook' || ownPb.length === 0;
            diffFields.hidden = rType.value !== 'diff';
            validationFields.hidden = rType.value !== 'config-validation';
            imageField.hidden = !runImages.length || (rType.value !== 'stats' && rType.value !== 'playbook');
            pskFields.hidden = rType.value !== 'psk-list';
            if (rType.value === 'psk-list') { if (!pskNoVersion.parentNode) rVersion.prepend(pskNoVersion); }
            else if (pskNoVersion.parentNode) { if (rVersion.value === '') rVersion.selectedIndex = 1; pskNoVersion.remove(); }
            versionField.firstChild.textContent = rType.value === 'diff' ? 'Version (file1, the original)' : 'Version';
            bpField.hidden = (!!pr && !pr.bp) || rType.value === 'diff' || rType.value === 'psk-list' || rType.value === 'config-validation';
            // a run type without a version (its input is a project file)
            versionField.hidden = !!pr && pr.input === 'none';
            rVersion.required = !versionField.hidden && rType.value !== 'psk-list';
            plugInputs = (pr ? pr.fields : []).map(f => {
                const kind = f.kind.startsWith('file:') ? f.kind.slice(5) : null;
                const opts = Object.entries(f.options || {});
                // a field 'secret': a file uploaded only for this run (never a project file) - sent when the run starts
                const input = f.kind === 'secret' ? Object.assign(el('input', { type: 'file', title: 'sensitive: only for this run - never a project file, removed when the run ends' }), { isSecret: true })
                    : kind ? el('select', {}, el('option', { value: '', text: '- choose a file -' }), files.files.filter(x => x.kind === kind).map(x => el('option', { value: x.fid, text: x.name })))
                    : f.kind === 'select' ? el('select', {}, el('option', { value: '', text: '- choose -' }), opts.map(([v, label]) => { const o = el('option', { value: v, text: label }); o.selected = v === f.default; return o; }))
                    // another pan-os-php image for this run: the names the installation allows
                    : f.kind === 'image' ? el('select', {}, el('option', { value: '', text: 'the image of the viewer' }), ((state.meta.plugins || {}).images || []).map(v => { const o = el('option', { value: v, text: v }); o.selected = v === f.default; return o; }))
                    : f.kind === 'multi' ? Object.assign(el('select', { multiple: true, size: Math.min(6, opts.length) }, opts.map(([v, label]) => el('option', { value: v, text: label }))), { isMulti: true })
                    : el('input', { value: f.default || '', maxlength: 200 });
                return { f, input };
            });
            plugFields.replaceChildren(...plugInputs.map(x => field(x.f.label, x.input)));
        };
        rType.addEventListener('change', typeChanged); typeChanged();
        const runsBody = el('div', {});
        // projects the result of a run can go to
        const writable = (await api('GET', 'projects')).projects.filter(x => x.role !== 'read');
        const openFiles = new Set();
        // diff of the results of two runs: the two runs picked in the list (first picked = file1), in the order they were picked
        const diffPick = [];
        let refreshRuns = async () => {};
        async function drawRuns() {
            // exports have a tab of their own (js/exports.js)
            const runs = (await api('GET', base + '/runs')).runs.filter(r => r.type !== 'export');
            const details = new Map();
            const sensitive = new Map();
            for (const r of runs) if (openFiles.has(r.jid)) { const x = await api('GET', base + '/runs/' + r.jid); details.set(r.jid, x.files); sensitive.set(r.jid, x.sensitive || []); }
            // runs that are gone are not picked any more
            for (let i = diffPick.length - 1; i >= 0; i--) if (!runs.some(r => r.jid === diffPick[i] && r.has_result)) diffPick.splice(i, 1);
            const pickLabel = jid => { const r = runs.find(x => x.jid === jid); return r.type + (r.image ? ' (image ' + r.image + ')' : '') + ' ' + fmtTime(r.finished); };
            const diffBar = canWrite && diffPick.length ? el('p', { class: 'row' },
                el('span', { class: 'muted', text: 'Diff of two results: file1 = ' + pickLabel(diffPick[0]) + (diffPick[1] ? ', file2 = ' + pickLabel(diffPick[1]) : ' - pick a second run') }),
                diffPick.length === 2 ? el('button', { type: 'button', class: 'primary', text: 'Start diff', onclick: () => run(async () => {
                    const r1 = runs.find(x => x.jid === diffPick[0]);
                    await api('POST', base + '/configs/' + r1.cid + '/diff/runs', { run1: diffPick[0], run2: diffPick[1], setcommands: true });
                    diffPick.length = 0; message('run queued'); await drawRuns();
                }) }) : null,
                el('button', { type: 'button', text: 'Clear', onclick: () => run(async () => { diffPick.length = 0; await drawRuns(); }) })) : null;
            runsBody.replaceChildren(...(diffBar ? [diffBar] : []), runs.length === 0 ? el('p', { class: 'muted', text: 'No runs yet.' }) :
                table(['Run', 'Version', 'State', 'By', 'Started', 'Finished', ''], runs.flatMap(r => {
                    const open = r.state === 'waiting' || r.state === 'queued' || r.state === 'running';
                    const row = el('tr', {}, el('td', { text: r.type + (r.image ? ' (image ' + r.image + ')' : ''), title: r.image ? 'run with the pan-os-php image "' + r.image + '" of this installation' : null }), el('td', { text: r.type === 'appid' ? 'App-ID from ' + ((r.args || []).find(a => a.startsWith('x-appid-target=')) || '').slice(15)
                            : r.type === 'ldap-discover' ? 'LDAP servers of ' + ((r.args || []).find(a => a.startsWith('x-ldap-discover-target=')) || '').slice(23)
                            : r.type === 'ldap' ? 'LDAP ' + ((r.args || []).find(a => a.startsWith('x-ldap-target=')) || '').slice(14).replace(/^auto:/, 'automatic: ')
                            : r.type === 'import' ? 'from ' + ((r.args || []).find(a => a.startsWith('x-import-target=')) || '').slice(16).replace(/^panos:/, '').replace(/^scm:/, 'SCM TSG ')
                                + ((r.args || []).some(a => a.startsWith('x-import-sync=')) ? ' - sync of ' + ((r.args || []).find(a => a.startsWith('x-import-sync=')) || '').slice(14)
                                    + ((r.args || []).some(a => a.startsWith('x-import-syncloc=')) ? ' of ' + ((r.args || []).find(a => a.startsWith('x-import-syncloc=')) || '').slice(17) : '') : '')
                            : r.type === 'psk-list' ? [r.cid ? (configs.configs.find(c => c.cid === r.cid) || { name: '(deleted version)' }).name : null,
                                (r.args || []).some(a => a.startsWith('x-psk-target=')) ? 'firewalls of SCM TSG ' + ((r.args || []).find(a => a.startsWith('x-psk-target=')) || '').slice(17) : null].filter(Boolean).join(' + ')
                            : !r.cid ? '-' : (configs.configs.find(c => c.cid === r.cid) || { name: '(deleted version)' }).name }),
                        el('td', { class: 'wrap' }, el('span', { class: 'badge' + (open ? ' dirty' : '') + (r.reason === 'memory' ? ' oom' : ''), text: r.reason === 'memory' ? 'out of memory' : r.state }),
                            r.error ? el('span', { class: r.reason === 'memory' ? 'error' : 'muted', text: ' ' + (r.reason === 'memory' ? r.error.replace(/^out of memory: /, '') : r.error) }) : null),
                        el('td', { text: r.user || '' }), el('td', { text: fmtTime(r.started) }), el('td', { text: fmtTime(r.finished) }),
                        // the buttons of a run: the cell is as wide as they need and wraps - never cut off (Delete is the last one)
                        el('td', { class: 'runactions' },
                            open ? null : el('button', { type: 'button', text: openFiles.has(r.jid) ? 'Hide files' : 'Result files', onclick: () => run(async () => {
                                if (openFiles.has(r.jid)) openFiles.delete(r.jid); else openFiles.add(r.jid);
                                await drawRuns();
                            }) }), ' ',
                            // an SCM import: its whole export (JSON), run.log and out.xml as one zip - as long as the run exists
                            r.type === 'import' && r.state === 'done' && (r.args || []).some(a => a.startsWith('x-import-target=scm:'))
                                ? [el('a', { class: 'button', href: API + '/' + base + '/runs/' + r.jid + '/zip', title: 'all files of this SCM export (JSON), run.log and the converted configuration as one zip', text: 'Download zip' }), ' '] : null,
                            // the figures of this stats run compared with another one (e.g. the same playbook with two images)
                            // the result configuration of this run in a diff with the one of another run (pick two)
                            canWrite && r.has_result && r.cid && runs.filter(x => x.has_result).length > 1
                                ? [el('button', { type: 'button', class: diffPick.includes(r.jid) ? 'primary' : null, title: 'diff between the result configurations of two runs: pick two runs (the first is file1)',
                                    text: diffPick.includes(r.jid) ? 'Picked for diff (' + (diffPick.indexOf(r.jid) + 1) + ')' : 'Diff result', onclick: () => run(async () => {
                                        const i = diffPick.indexOf(r.jid);
                                        if (i >= 0) diffPick.splice(i, 1); else { if (diffPick.length === 2) diffPick.shift(); diffPick.push(r.jid); }
                                        await drawRuns();
                                    }) }), ' '] : null,
                            // the differences of a diff run by object, in a new tab
                            r.type === 'diff' && (r.state === 'done' || r.state === 'failed')
                                ? [el('a', { class: 'button', href: diffViewLink(pid, r.jid), target: '_blank', rel: 'noopener', title: 'the differences by object, in a new tab', text: 'Diff view' }), ' '] : null,
                            r.has_stats && runs.filter(x => x.has_stats).length > 1
                                ? [el('a', { class: 'button', href: statsCompareLink(pid, r.jid), target: '_blank', rel: 'noopener', title: 'compare the figures of this run with another one, in a new tab', text: 'Compare stats' }), ' '] : null,
                            // the result configuration as a new version: once per run in this project (r.saved - again when that
                            // version was deleted); into another project it stays possible
                            canWrite && (r.type === 'playbook' || r.type === 'object-merger' || r.type === 'rule-merger' || (r.type === 'ldap-users' && (r.args || []).includes('out=%JOB%/out.xml')) || (plug.runs[r.type] && plug.runs[r.type].result)) && r.state === 'done' ? (() => {
                                const targets = writable.filter(x => !(r.saved && x.pid === pid));
                                const isVersion = r.saved ? el('span', { class: 'muted', title: 'the result of this run is a version of this project already (Configuration versions)', text: 'is a version ' }) : null;
                                if (!targets.length) return isVersion;
                                return el('span', {}, isVersion, el('button', { type: 'button', text: 'Result as new version', onclick: (ev) => run(async () => {
                                    const to = ev.target.parentNode.querySelector('select').value;
                                    await api('POST', base + '/runs/' + r.jid + '/save', to === pid ? {} : { project: to });
                                    await showProject(pid); message(to === pid ? 'the result configuration of the run is a new version' : 'the result configuration of the run is a new version of the other project');
                                }) }), ' in ', el('select', { 'aria-label': 'project for the result' }, targets.map(x => { const o = el('option', { value: x.pid, text: x.pid === pid ? 'this project' : x.name }); o.selected = x.pid === pid; return o; })));
                            })() : null, ' ',
                            canWrite && r.type === 'import' && (r.state === 'failed' || r.state === 'done') && (r.args || []).some(a => a.startsWith('x-import-target=scm:')) ? el('button', { type: 'button', text: 'Convert again', title: 'only the conversion to XML (scm-export-xml) on the export this run has already downloaded - no download, no network; a new version (e.g. after an update of pan-os-php that converts more)', onclick: () => run(async () => {
                                if (r.state === 'done' && !(await ask('Convert the export of this import again? The result becomes a new version (no download, no network).'))) return;
                                await api('POST', base + '/runs/' + r.jid + '/convert');
                                message('conversion queued - the configuration becomes a new version when it is done'); await refreshRuns();
                            }) }) : null, ' ',
                            el('button', { class: 'danger', type: 'button', text: open ? 'Cancel' : 'Delete', onclick: () => run(async () => {
                                if (!open && !(await ask('Delete this run with its result files' + (r.type === 'import' && r.state === 'failed' ? ' (also a downloaded SCM export: Convert again is then not possible)' : '') + '?'))) return;
                                await api('DELETE', base + '/runs/' + r.jid); openFiles.delete(r.jid); await refreshRuns();
                            }) })));
                    if (!details.has(r.jid)) return [row];
                    const fl = details.get(r.jid);
                    // sensitive results (e.g. the PSK list for the customer): downloadable once, then removed
                    const sl = sensitive.get(r.jid) || [];
                    const sens = sl.length ? el('div', { class: 'sensitive' }, el('strong', { text: 'Sensitive - download once: ' }),
                        sl.map(f => el('span', { class: 'filelink' }, el('a', { href: API + '/' + base + '/runs/' + r.jid + '/sensitive/' + encodeURIComponent(f.name), text: f.name,
                            onclick: (ev) => {
                                ev.preventDefault();
                                const href = ev.currentTarget.href;
                                run(async () => { if (!(await ask(f.name + ' can be downloaded ONCE - it is removed afterwards. Keep it safe. Download now?'))) return; location.assign(href); setTimeout(() => refreshRuns(), 1500); });
                            } }),
                            el('span', { class: 'muted', text: ' ' + fmtSize(f.size) + ', until ' + fmtTime(f.expires) })))) : null;
                    return [row, el('tr', {}, el('td', { colspan: 7, class: 'wrap' }, sens,
                        fl.length > 1 ? el('p', {}, el('a', { class: 'button', href: API + '/' + base + '/runs/' + r.jid + '/zip', text: 'Download all as zip' }),
                            el('span', { class: 'muted', text: ' ' + fl.length + ' files, ' + fmtSize(fl.reduce((n, f) => n + f.size, 0)) + ' before compression' })) : null,
                        fl.length === 0 ? el('span', { class: 'muted', text: 'no files' }) :
                        // a text file opens in a tab of its own (js/run-file.js), with its download next to it; other files download
                        fl.map(f => { const dl = API + '/' + base + '/runs/' + r.jid + '/files/' + f.name.split('/').map(encodeURIComponent).join('/');
                            return el('span', { class: 'filelink' },
                                runFileViewable(f.name) ? el('a', { href: runFileLink(pid, r.jid, f.name), target: '_blank', rel: 'noopener', title: 'show the file in a new tab', text: f.name }) : el('a', { href: dl, text: f.name }),
                                el('span', { class: 'muted', text: ' ' + fmtSize(f.size) }),
                                runFileViewable(f.name) ? el('a', { class: 'filedl', href: dl, title: 'download ' + f.name, text: 'download' }) : null,
                                // a large file: also as a zip
                                f.size > RUN_FILE_ZIP_FROM ? el('a', { class: 'filedl', href: dl + '?zip=1', title: 'download ' + f.name + '.zip - the same file, compressed', text: 'zip' }) : null); }))) ];
                })));
            return runs.some(r => r.state === 'waiting' || r.state === 'queued' || r.state === 'running');
        }
        runsCard = el('div', { class: 'card' }, el('h2', { text: 'Runs' }),
            el('p', { class: 'muted', text: 'A run works on one version in its own folder; exports, set commands and the result configuration are its result files. Nothing changes a version - the result of a playbook run can be taken as a new version. diff compares two versions: the differences are in run.log, the set commands (file1 → file2) in set-commands.txt.' }),
            configs.configs.length === 0 && !Object.values(plug.runs).some(r => r.input === 'none') ? el('p', { class: 'muted', text: 'Upload a configuration first.' }) :
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const body = {};
                if (rBp.value) body.bp = rBp.value;
                if (!imageField.hidden && rImage.value) body.image = rImage.value;
                if (rType.value === 'playbook') {
                    if (!rPlaybook.value) throw new Error('choose a playbook (upload one under "Project files")');
                    if (rPlaybook.value.startsWith('predefined:')) body.predefined = rPlaybook.value.slice(11); else body.playbook = rPlaybook.value;
                    if (rThen.value) body.then = rThen.value;
                    if (oMem.checked) body.inmemory = true;
                    if (oSub.checked) body.subprocess = true;
                    if (oThr.value) body.memorythreshold = oThr.value;
                    if (oDbg.checked) body.debugmemory = true;
                    if (oRm.checked) body.removestagefiles = true;
                }
                else if (rType.value === 'diff') {
                    delete body.bp;
                    body.setcommands = dSet.checked;
                    if (dOrder.checked) body.noruleordercheck = true;
                    if (dMode.value === 'names') {
                        if (!dName1.value.trim() || !dName2.value.trim()) throw new Error('two names - e.g. two device groups');
                        if (!dTpl.value.includes('{{name}}')) throw new Error('the XPath needs {{name}}');
                        body.name1 = dName1.value.trim(); body.name2 = dName2.value.trim(); body.xpath = dTpl.value.trim();
                    } else {
                        if (dOther.value === rVersion.value) throw new Error('choose two different versions');
                        body.other = dOther.value;
                        if (dXpath.value.trim()) body.xpath = dXpath.value.trim();
                        if (dFilter.value) { if (body.xpath) throw new Error('either a diff filter or an XPath'); body.filter = dFilter.value; }
                    }
                }
                else if (rType.value === 'config-validation') {
                    delete body.bp;
                    body.target = vTarget.value.trim() || 'device';
                    if (vArea.value) body.area = vArea.value;
                    if (vRules.value) body.rules = vRules.value;
                    if (vAll.checked) body.all = true;
                }
                else if (rType.value === 'psk-list') {
                    delete body.bp;
                    if (!rVersion.value && !pskKey.value) throw new Error('choose a version and / or an SCM key');
                    if (pskKey.value) body.kid = pskKey.value;
                    if (pskKey.value && pskRole && pskRole.value) body.role = pskRole.value;
                }
                else if (plug.runs[rType.value]) {
                    if (!plug.runs[rType.value].bp) delete body.bp;
                    for (const x of plugInputs) {
                        if (x.input.isSecret) {
                            if (!x.input.files.length) { if (x.f.required) throw new Error(x.f.label + ' is needed'); continue; }
                            const fd = new FormData(); fd.append('file', x.input.files[0]);
                            body[x.f.name] = (await api('POST', base + '/secret-uploads', fd)).token;
                            continue;
                        }
                        const v = x.input.isMulti ? Array.from(x.input.selectedOptions).map(o => o.value) : x.input.value.trim();
                        if (v.length === 0 && x.f.required) throw new Error(x.f.label + ' is needed');
                        if (v.length !== 0) body[x.f.name] = v;
                    }
                }
                else body.location = rLocation.value.trim() || 'any';
                const noVersion = (plug.runs[rType.value] && plug.runs[rType.value].input === 'none') || (rType.value === 'psk-list' && !rVersion.value);
                await api('POST', base + (noVersion ? '' : '/configs/' + rVersion.value) + '/' + rType.value + '/runs', body);
                message('run queued');
                await refreshRuns();
            }); } }, field('Run', rType), versionField, diffFields, validationFields, pskFields, pbField, thenField, locField, plugFields, bpField, imageField, el('button', { class: 'primary', type: 'submit', text: 'Start run' }), pbOpts),
            runsBody);
        // while a run is open: refresh the list
        let openRuns = await drawRuns();
        refreshRuns = async () => { openRuns = await drawRuns(); };
        state.pendingTimers = [setInterval(() => { if (openRuns) refreshRuns().catch(() => {}); }, 4000)];
    }

    // ---- LDAP: my saved queries (personal) against the LDAP / AD of the customer, with my own bind account (key store
    // entry ldap_user<user>); and the check of the users of the security rules of a version (user-check-ldap)
    let ldapCard = null;
    if (canWrite && !limited) ldapCard = await ldapTab(base, pid, p, owner, configs.configs);
    // ---- Merger: object-merger / rule-merger / merger-possible-report as runs, their report as tables
    const mergerCard = !limited && configs.configs.length ? await mergerTab(base, pid, canWrite, configs.configs) : null;
    // the SCM tab: not for a project bound to PAN-OS
    const scmCard = !limited && !(p.binding && p.binding.kind === 'panos') ? await scmTab(base, pid, canWrite, p) : null;
    const supportCardEl = canWrite && !limited && configs.configs.length ? await supportCard(base, configs.configs) : null;
    // exports of the lists of the versions (js/exports.js): need the whole configuration, like every run
    const exportsCard = !limited && configs.configs.length ? await exportsTab(base, pid, configs.configs) : null;

    // pages of plug-ins (interface 2): one card per page, drawn from the description the server gives - a tab per plug-in
    // (its title), with the pages of that plug-in
    const pagesByPlugin = new Map();
    if (!limited) for (const [k, pg] of Object.entries(plug.pages || {})) {
        if (pg.scope === 'global') continue;
        if (pg.types && pg.types.length && !(p.type && pg.types.includes(p.type.key))) continue;
        if (!pagesByPlugin.has(pg.plugin)) pagesByPlugin.set(pg.plugin, []);
        pagesByPlugin.get(pg.plugin).push(pluginPageCard(base, k, pg));
    }
    const pluginTabs = [...pagesByPlugin].map(([name, cards]) => ['plugin-' + name, ((plug.plugins || []).find(x => x.name === name) || {}).title || name, cards]);
    // a place saved before the tabs per plug-in (#…&tab=plugin-pages): the first plug-in
    if (state.projectTab && state.projectTab[pid] === 'plugin-pages' && pluginTabs.length) state.projectTab[pid] = pluginTabs[0][0];
    // approvals of plug-in pages: the owner decides whether the person who made a plan may approve it (four eyes) - a
    // setting of the project about people: with the members
    let fourEyesCard = null;
    if (pluginTabs.length && owner) {
        const fe = el('input', { type: 'checkbox' }); fe.checked = !!p.four_eyes;
        fe.addEventListener('change', () => run(async () => { await api('PUT', base + '/approvals', { four_eyes: fe.checked }); await showProject(pid); }));
        fourEyesCard = el('div', { class: 'card' }, el('label', { class: 'chk' }, fe, ' Approvals of plug-in pages: four eyes - an area of a plan is approved by another person than the one who made the plan'));
    }

    const overview = overviewTab({ pid, base, configs: configs.configs, limited, canWrite, merger: !!mergerCard });
    const deleteCard = owner ? el('div', { class: 'card' }, el('h2', { text: 'Delete this project' }), el('p', { class: 'muted', text: 'With all configurations, runs and files, for every member.' }), el('button', { class: 'danger', type: 'button', text: 'Delete project', onclick: () => run(async () => {
            if (!(await ask('Delete project "' + p.name + '" with all configurations?', { careful: true }))) return;
            await api('DELETE', base); await showProjects();
        }) })) : null;

    main(el('div', { class: 'row projecthead' }, el('h2', { text: p.name }),
        owner ? el('button', { type: 'button', class: 'small', text: 'Rename', title: 'give the project another name', onclick: () => run(async () => {
            const name = await askText('New name of the project', p.name);
            if (name === null || name.trim() === '' || name.trim() === p.name) return;
            await api('PUT', base, { name: name.trim() }); await showProject(pid); message('project renamed');
        }) }) : null,
        el('span', { class: 'badge', text: 'your permission: ' + p.role }),
        limited ? el('span', { class: 'badge', text: 'limited to ' + [p.types ? 'types ' + p.types.join(', ') : null, p.scope ? 'locations ' + p.scope.join(', ') : null].filter(x => x).join('; ') }) : null,
        // bound by the first import / read from an API: PAN-OS or one SCM tenant (an administrator can release it)
        p.binding ? el('span', { class: 'badge', title: 'set by the first import from an API; imports and SCM reads of another kind / tenant are refused', text: p.binding.kind === 'scm' ? 'SCM tenant TSG ' + p.binding.target : 'PAN-OS (firewall / Panorama)' }) : null,
        // project type of a plug-in: its roles, each bound by its first import / read; the owner sets the type before that
        p.type ? el('span', { class: 'badge', title: 'project type of a plug-in', text: ((plug.projectTypes || {})[p.type.key] || {}).title || p.type.key }) : null,
        ...(p.type ? p.type.roles.map(r => el('span', { class: 'badge' + (r.write ? ' ok' : ''), title: r.write ? 'written to by the runs of the plug-in' : 'read only',
            text: r.title + ': ' + (r.target ? (r.kind === 'scm' ? 'TSG ' : '') + r.target : 'not bound yet') + (r.write ? ' (write)' : '') })) : []),
        owner && !p.binding && Object.keys(plug.projectTypes || {}).length && !(p.type && p.type.roles.some(r => r.target)) ? (() => {
            const sel = el('select', { 'aria-label': 'project type' }, el('option', { value: '', text: 'standard project' }),
                Object.entries(plug.projectTypes).map(([k, t]) => { const o = el('option', { value: k, text: t.title }); o.selected = p.type && p.type.key === k; return o; }));
            return el('span', { class: 'row' }, field('Project type', sel), el('button', { type: 'button', text: 'Set', onclick: () => run(async () => {
                await api('PUT', base + '/type', { type: sel.value || null }); await showProject(pid); }) }));
        })() : null,
        (p.binding || (p.type && p.type.roles.some(r => r.target))) && state.admin ? el('button', { type: 'button', text: 'Release binding', title: 'administrator: the next import / read binds the project again', onclick: () => run(async () => {
            if (!(await ask('Release the binding of this project (' + (p.binding ? (p.binding.kind === 'scm' ? 'TSG ' + p.binding.target : 'PAN-OS') : 'all roles') + ')?'))) return;
            await api('DELETE', base + '/binding'); await showProject(pid); }) }) : null,
        canWrite && !limited ? el('span', { class: 'row projectactions' }, el('button', { type: 'button', text: 'Import from a device', onclick: () => { openProjectTab('versions'); if (importCard) importCard.scrollIntoView(); } }),
            el('button', { type: 'button', text: 'Upload XML', onclick: () => { openProjectTab('versions'); file.click(); } })) : null),
        el('p', { class: 'muted projectsub', text: configs.configs.length + (configs.configs.length === 1 ? ' version, ' : ' versions, ') + members.members.length + (members.members.length === 1 ? ' member' : ' members') }),
        projectTabs(pid, [
            ['overview', 'Overview', overview.cards],
            ['versions', 'Configuration versions (' + configs.configs.length + ')', [versions, importCard, deviceCard, appidCard]],
            ['runs', 'Runs and project files', [runsCard, filesCard, storageCard]],
            exportsCard ? ['exports', 'Exports', [exportsCard]] : null,
            mergerCard ? ['merger', 'Config merger', [mergerCard]] : null,
            scmCard ? ['scm', 'SCM', [scmCard]] : null,
            ldapCard ? ['ldap', 'LDAP', [ldapCard]] : null,
            ...pluginTabs,
            supportCardEl ? ['support', 'Support file', [supportCardEl]] : null,
            ['access', 'Members, API tokens' + (owner ? ', audit log' : ''), [memberCard, fourEyesCard, tokenCard, owner ? auditCard(base + '/audit', 'Audit log of this project') : null, deleteCard]]],
            // a project without a configuration starts where one is uploaded
            configs.configs.length ? 'overview' : 'versions'));
    // main() clears the timers of the page before - the ones of this page start now
    if (state.pendingTimers) { state.timers.push(...state.pendingTimers); state.pendingTimers = null; }
    overview.start();
}

// ---- write to a firewall / Panorama with my own API key (todo/mcp-server.md, step 4a): the changes of a version saved from
// changes of the viewer - dry run (set commands, nothing written), into the candidate (after a dry run of the last
// 30 minutes), commit, push (Panorama: device groups). A person starts them with his own key without an approval; a run of
// an API token that waits for the approval of its user shows Approve / Refuse here as well (and under Account).
function deviceWriteCard(o) {
    const { pid, base, p, why, keys, configs, runs } = o;
    const DRY_MAX = 30 * 60 * 1000;
    const xArg = (r, k) => { const a = (r.args || []).find(a => typeof a === 'string' && a.startsWith('x-device-' + k + '=')); return a ? a.slice(('x-device-' + k + '=').length) : null; };
    const devRuns = runs.filter(r => ['device-write', 'device-commit', 'device-push'].includes(r.type));
    const withChanges = configs.filter(c => c.playbook);
    const nameOf = Object.fromEntries(configs.map(c => [c.cid, c.name]));
    const card = el('div', { class: 'card' }, el('h2', { text: 'Write to a device' }));
    const intro = el('p', { class: 'muted', text: 'The changes of a version saved from changes of the viewer, to a firewall / Panorama with your own API key (XML API; SCM later). '
        + 'Dry run: the candidate of the device is downloaded and the changes run on that copy - the result are the set commands (also to enter them by hand); nothing is written. '
        + 'Write into the candidate: only after a dry run of the same version and device of the last 30 minutes. Commit and push are separate steps. '
        + 'Runs of your API tokens wait for your approval (below and under Account).' });
    card.append(intro);
    if (why || keys.length === 0) {
        card.append(el('p', { class: 'muted', text: why || 'You have no API key of a firewall / Panorama that may be used now (Account, My API keys).' }));
        return devRuns.length ? (card.append(deviceRunTable()), card) : card;
    }
    const dKey = el('select', {}, keys.map(k => el('option', { value: k.kid, text: k.target + (k.label && k.label !== k.target ? ' (' + k.label + ')' : '') })));
    const dVer = el('select', {}, withChanges.length ? withChanges.map(c => el('option', { value: c.cid, text: c.name + ' - ' + fmtTime(c.created) })) : el('option', { value: '', text: '(no version saved from changes)' }));
    const dDgs = el('input', { value: 'all', size: 22, autocomplete: 'off', placeholder: 'all or DG1,DG2' });
    const status = el('span', { class: 'muted' });
    const lastDry = () => devRuns.find(r => r.type === 'device-write' && r.state === 'done' && xArg(r, 'mode') === 'dry-run' && xArg(r, 'key') === dKey.value
        && r.cid === dVer.value && r.user === state.user && r.finished && Date.now() - r.finished * 1000 < DRY_MAX);
    const bDry = el('button', { class: 'primary', type: 'button', text: 'Dry run (set commands)' });
    const bApply = el('button', { type: 'button', text: 'Write into the candidate' });
    const bCommit = el('button', { type: 'button', text: 'Commit' });
    const bPush = el('button', { type: 'button', text: 'Push (Panorama)' });
    const all = [bDry, bApply, bCommit, bPush];
    // one run per device at a time - also while one waits for an approval
    const openOn = () => devRuns.find(r => ['queued', 'running', 'waiting', 'approval'].includes(r.state) && xArg(r, 'key') === dKey.value);
    const refresh = () => {
        const d = lastDry(), open = openOn();
        bDry.disabled = !dVer.value || !!open;
        bApply.disabled = !d || !!open;
        bCommit.disabled = bPush.disabled = !!open;
        bApply.title = d ? 'after the dry run of ' + fmtTime(d.finished) : 'first a dry run of this version on this device (at most 30 minutes old)';
        if (open && open.state === 'approval') { status.className = 'muted'; status.textContent = 'a run on this device waits for approval (below) - approve or refuse it first'; }
        else if (!open && status.textContent.startsWith('a run on this device')) status.textContent = '';
    };
    dKey.addEventListener('change', refresh); dVer.addEventListener('change', refresh); refresh();
    const watch = (job, what) => {
        all.forEach(b => { b.disabled = true; });
        status.className = 'muted'; status.textContent = what + ' ' + job.state + ' …';
        const t = setInterval(async () => {
            const x = await api('GET', base + '/runs/' + job.jid).catch(() => null);
            if (!x || x.state === 'queued' || x.state === 'running' || x.state === 'waiting') { if (x) status.textContent = what + ' ' + x.state + ' …'; return; }
            clearInterval(t);
            if (x.state === 'done') message(what + ' done'); else if (x.state !== 'approval') message(what + ' ' + x.state + (x.error ? ': ' + x.error : ''), 'error');
            await showProject(pid);
        }, 2000);
        state.timers.push(t);
    };
    const start = (what, path, body, question) => run(async () => {
        if (question && !(await ask(question))) return;
        status.className = 'muted'; status.textContent = 'starting …';
        let job;
        try { job = await api('POST', base + path, Object.assign({ kid: dKey.value }, body)); }
        catch (e) { status.className = 'error'; status.textContent = e.message; throw e; }
        watch(job, what);
    });
    const target = () => (keys.find(k => k.kid === dKey.value) || {}).target || '';
    bDry.addEventListener('click', () => start('dry run', '/configs/' + dVer.value + '/device-write/runs', { mode: 'dry-run' }));
    bApply.addEventListener('click', () => { const d = lastDry(); if (d) start('write', '/configs/' + dVer.value + '/device-write/runs', { mode: 'apply', dry_run: d.jid },
        'Write the changes of version ' + (nameOf[dVer.value] || '') + ' into the CANDIDATE of ' + target() + ' now? (not committed)'); });
    bCommit.addEventListener('click', () => start('commit', '/device-commit/runs', {}, 'Commit the candidate of ' + target() + ' now?'));
    bPush.addEventListener('click', () => {
        const dgs = dDgs.value.split(',').map(x => x.trim()).filter(x => x);
        start('push', '/device-push/runs', { devicegroups: dgs.length === 1 && dgs[0] === 'all' ? ['all'] : dgs },
            'Push from ' + target() + ' to ' + (dgs.join(', ') || '?') + ' now?');
    });
    card.append(el('div', { class: 'row' }, field('Device (my API key)', dKey), field('Version with changes', dVer), bDry, bApply),
        el('div', { class: 'row' }, bCommit, field('Device groups', dDgs), bPush, status));
    const busy = devRuns.find(r => ['queued', 'running', 'waiting'].includes(r.state));
    if (busy) watch(busy, busy.type === 'device-write' ? (xArg(busy, 'mode') === 'apply' ? 'write' : 'dry run') : busy.type.replace('device-', ''));
    if (devRuns.length) card.append(deviceRunTable());
    return card;

    function deviceRunTable() {
        const what = (r) => r.type === 'device-write' ? (xArg(r, 'mode') === 'apply' ? 'write into candidate' : 'dry run') : r.type === 'device-commit' ? 'commit' : 'push ' + (xArg(r, 'dgs') || '');
        const fileOf = (jid, f) => el('a', { href: runFileLink(pid, jid, f), target: '_blank', rel: 'noopener', text: f });
        const file = (r, f) => fileOf(r.jid, f);
        const decide = (r, decision) => run(async () => {
            if (decision === 'approve' && !(await ask('Approve: ' + what(r) + ' on ' + (xArg(r, 'target') || '').replace(/^panos:/, '') + ' now?'))) return;
            await api('POST', base + '/runs/' + r.jid + '/approval', { decision }); await showProject(pid);
        });
        return el('div', {}, el('h3', { text: 'Runs on devices' }), table(['When', 'What', 'Device', 'Version', 'By', 'State', 'Results', ''], devRuns.slice(0, 15).map(r => el('tr', {},
            el('td', { text: fmtTime(r.created) }), el('td', { text: what(r) + (xArg(r, 'token') ? ' (API token)' : '') }),
            el('td', { text: (xArg(r, 'target') || '').replace(/^panos:/, '') }), el('td', { text: r.cid ? (nameOf[r.cid] || r.cid.slice(0, 8)) : '' }), el('td', { text: r.user || '' }),
            el('td', { class: 'wrap' }, el('span', { class: 'badge', text: r.state === 'approval' ? 'waits for approval' : r.state }), r.error ? el('div', { class: 'muted', text: r.error }) : null),
            el('td', {}, r.type === 'device-push' && r.state === 'approval' ? (xArg(r, 'commitrun') ? ['last commit: ', fileOf(xArg(r, 'commitrun'), 'set-commands.txt')] : el('span', { class: 'muted', text: 'no commit run to show' }))
                : r.state === 'done' || r.state === 'approval' ? [file(r, 'set-commands.txt'), ' ', file(r, 'run.log')] : r.state === 'failed' ? file(r, 'run.log') : null),
            el('td', {}, r.state === 'approval' && r.user === state.user ? el('div', { class: 'row' },
                el('button', { class: 'primary', type: 'button', text: 'Approve', onclick: () => decide(r, 'approve') }),
                el('button', { class: 'danger', type: 'button', text: 'Refuse', onclick: () => decide(r, 'refuse') })) : null)))));
    }
}
