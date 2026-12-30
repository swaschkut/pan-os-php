/*
 * pan-os-php config viewer - browser part, login, account of the user, help pages (Markdown, shipped in docs/).
 * Part of app.js in a file of its own: declarations only (functions, constants) - nothing runs when the file is
 * loaded. index.html loads the parts before app.js, which holds the helpers, the viewer / editor and the start.
 */
'use strict';

// ---------------------------------------------------------------- login / account
// ---------------------------------------------------------------- help pages (Markdown, shipped in docs/)
// A small Markdown renderer: headings, paragraphs, lists, code blocks, tables, **bold**, `code`, links
// (download:<name> = a file of the help pages, api.php/docs-files/<name>).
// Everything becomes DOM nodes with textContent - nothing of a page is taken as HTML.
function mdInline(text) {
    const out = [];
    const re = /(\*\*([^*]+)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\))/g;
    let last = 0, m;
    while ((m = re.exec(text)) !== null) {
        if (m.index > last) out.push(document.createTextNode(text.slice(last, m.index)));
        if (m[2] !== undefined) out.push(el('strong', { text: m[2] }));
        else if (m[3] !== undefined) out.push(el('code', { text: m[3] }));
        else {
            const href = m[5];
            // other help pages open here, web addresses in a new tab, anything else stays text
            if (/^[a-z0-9-]+\.md$/.test(href)) out.push(el('a', { href: '#', text: m[4], onclick: (ev) => { ev.preventDefault(); run(() => showDoc(href.slice(0, -3))); } }));
            else if (/^https:\/\//.test(href)) out.push(el('a', { href, text: m[4], target: '_blank', rel: 'noopener noreferrer' }));
            else if (/^download:[a-z0-9-]+$/.test(href)) out.push(el('a', { href: API + '/docs-files/' + href.slice(9), text: m[4], download: true }));
            else out.push(document.createTextNode(m[4]));
        }
        last = re.lastIndex;
    }
    if (last < text.length) out.push(document.createTextNode(text.slice(last)));
    return out;
}
function markdown(md) {
    const root = el('div', { class: 'md' });
    const lines = md.replace(/\r/g, '').split('\n');
    let i = 0;
    while (i < lines.length) {
        const line = lines[i];
        if (/^```/.test(line)) {
            const code = [];
            for (i++; i < lines.length && !/^```/.test(lines[i]); i++) code.push(lines[i]);
            root.append(el('pre', {}, el('code', { text: code.join('\n') })));
            i++; continue;
        }
        const h = /^(#{1,4})\s+(.*)$/.exec(line);
        if (h) { root.append(el('h' + Math.min(6, h[1].length + 1), {}, mdInline(h[2]))); i++; continue; }
        if (/^\s*\|/.test(line)) {
            const rows = [];
            for (; i < lines.length && /^\s*\|/.test(lines[i]); i++)
                if (!/^\s*\|[\s:|-]+\|\s*$/.test(lines[i])) rows.push(lines[i].trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map(c => c.trim().replace(/\\\|/g, '|')));
            root.append(el('table', { class: 'plain' }, rows.map((r, n) => el('tr', {}, r.map(c => el(n === 0 ? 'th' : 'td', {}, mdInline(c)))))));
            continue;
        }
        if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
            const ordered = /^\s*\d+\./.test(line);
            const list = el(ordered ? 'ol' : 'ul', {});
            for (; i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i]); i++)
                list.append(el('li', {}, mdInline(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, ''))));
            root.append(list);
            continue;
        }
        if (line.trim() === '') { i++; continue; }
        const para = [];
        for (; i < lines.length && lines[i].trim() !== '' && !/^(#{1,4}\s|```|\s*\||\s*([-*]|\d+\.)\s+)/.test(lines[i]); i++) para.push(lines[i].trim());
        root.append(el('p', {}, mdInline(para.join(' '))));
    }
    return root;
}
async function docsCard(current) {
    const list = (await api('GET', 'docs')).docs;
    const body = el('div', {});
    const card = el('div', { class: 'card docs' }, el('h2', { text: 'Help' }),
        el('div', { class: 'row' }, Object.entries(list).map(([name, title]) => el('button', { class: 'link', type: 'button', text: title, onclick: () => run(() => showDoc(name)) }))), body);
    const name = current || Object.keys(list)[0];
    if (name) body.replaceChildren(markdown((await api('GET', 'docs/' + name)).markdown));
    return card;
}
async function showDoc(name) {
    const card = await docsCard(name);
    const old = document.querySelector('.card.docs');
    if (old) old.replaceWith(card); else main(card);
}

async function showLogin() {
    const setup = await api('GET', 'setup').catch(() => ({ first_admin: false }));
    const user = el('input', { name: 'user', autocomplete: 'username', required: true });
    const pass = el('input', { name: 'password', type: 'password', autocomplete: setup.first_admin ? 'new-password' : 'current-password', required: true, minlength: setup.first_admin ? 10 : 1 });
    let form;
    if (setup.first_admin) {
        // a new installation: the first administrator, with the one-time code from ./panosphp-viewer start
        const code = el('input', { name: 'code', autocomplete: 'off', required: true, placeholder: 'XXXX-XXXX-XXXX-XXXX', spellcheck: false });
        const pass2 = el('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
        user.value = 'admin';
        form = el('form', { class: 'card login', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            if (pass.value !== pass2.value) throw new Error('the two passwords differ');
            const r = await api('POST', 'setup', { code: code.value, user: user.value, password: pass.value });
            pass.value = pass2.value = '';
            message('administrator ' + r.user + ' created');
            await entered(r);
        }); } }, el('h2', { text: 'New installation: create the administrator' }),
            el('p', { class: 'muted', text: 'The one-time code is shown on the computer the viewer runs on by ./panosphp-viewer start (or ./panosphp-viewer status).' }),
            field('One-time code', code), field('User name', user), field('Password (10+ characters)', pass), field('Password again', pass2),
            el('button', { class: 'primary', type: 'submit', text: 'Create administrator' }));
    } else {
        form = el('form', { class: 'card login', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const r = await api('POST', 'login', { user: user.value, password: pass.value });
            pass.value = '';
            await entered(r);
        }); } }, el('h2', { text: 'Log in' }), field('User', user), field('Password', pass), el('button', { class: 'primary', type: 'submit', text: 'Log in' }),
            el('p', { class: 'muted', text: 'Forgot the password? An administrator gives you a new one (Account, Users).' }));
    }
    const docs = await docsCard().catch(() => null);
    main(el('div', { class: 'loginpage' }, form, docs));
    (setup.first_admin ? form.querySelector('input[name=code]') : user).focus();
}
async function entered(r, deep) {
    state.user = r.user; state.admin = r.admin; state.csrf = r.csrf;
    document.getElementById('nav').hidden = false;
    document.getElementById('who').textContent = r.user + (r.admin ? ' (admin)' : '');
    versionBadge();
    if (!state.meta) state.meta = await api('GET', 'meta');
    // a link into a version (reference "Open"): no project list first
    if (deep) return;
    // a link into a version, opened before the login: there after the login
    if (!(window.location.hash.length > 1 && await openFromHash())) await showProjects();
    if (r.notices && r.notices.length) cliNoticeCard(r.notices);
}
// ---- version and update (lib/ViewerAppUpdate.php): the version in the header for everybody, "new version" when the
// registry has a newer image; Account, Version: details, "Check now" for everybody, "Update now" for an administrator
// and the users an administrator allows it (Account, Users)
function versionText(u) {
    return 'pan-os-php ' + u.version + (u.release ? ' (' + u.release + ')' : '');
}
const UPDATE_STATES = { requested: 'requested - the job runner starts it', waiting: 'waiting for the runs that run', pulling: 'downloading the new image',
    updating: 'the viewer is updated and restarts', done: 'done', failed: 'failed', idle: '' };
function versionBadge(u) {
    const span = document.getElementById('version');
    if (!span) return;
    const show = (x) => {
        state.update = x;
        if (x.offline_set !== undefined) state.offlineSet = x.offline_set;
        const m = x.maintenance;
        // (null is no node: replaceChildren would show the text "null")
        span.replaceChildren(...[el('span', { text: versionText(x) }), m ? el('button', { type: 'button', class: 'small badge dirty', text: 'maintenance',
            title: 'maintenance mode since ' + fmtTime(m.at) + (m.reason ? ' (' + m.reason + ')' : '') + ': runs you start wait in the queue and start when it ends',
            onclick: () => run(showAccount) }) : null, offlineButton(x, show), x.check && x.check.state === 'new'
            ? el('button', { type: 'button', class: 'small badge dirty', text: 'new version', title: 'the registry has a newer image' + (x.check.remote && x.check.remote.created ? ' (built ' + new Date(x.check.remote.created).toLocaleString() + ')' : '') + ' - Account, Version',
                onclick: () => run(showAccount) }) : null].filter(Boolean));
    };
    if (u) { show(u); return; }
    api('GET', 'update').then(show).catch(() => {});
}
// offline mode (no internet): the badge "offline" for everybody; an administrator turns it on / off with this button
function offlineButton(x, show) {
    const o = x.offline || {};
    const may = state.offlineSet && !o.fixed;
    if (!o.on && !state.offlineSet) return null;
    const what = 'update check, PANW data, Threat Vault, Palo Alto Networks sign-in, SCM / TSG, MaxMind';
    return el('button', { type: 'button', class: 'small badge' + (o.on ? ' dirty' : ''), text: o.on ? 'offline' : 'online', disabled: o.on && !may,
        title: o.on ? 'offline mode' + (o.fixed ? ' (VIEWER_OFFLINE=yes on the computer of the viewer)' : (o.by ? ' since ' + fmtTime(o.at) + ' by ' + o.by : '')) + ': nothing goes to the internet (' + what + '); firewalls / Panoramas are reached as before' + (may ? ' - click: internet again' : '')
            : 'the viewer uses the internet (' + what + ') - click: offline mode (no internet, no waiting for time-outs; firewalls / Panoramas are reached as before)',
        onclick: () => run(async () => {
            if (!(await ask(o.on ? 'Use the internet again (update check, PANW data, Threat Vault, SCM)?' : 'Offline mode: nothing goes to the internet any more (update check, PANW data, Threat Vault, SCM / TSG, MaxMind) - for all users. Firewalls / Panoramas are reached as before.'))) return;
            show(await api('PUT', 'offline', { on: !o.on }));
        }) });
}
// diagnostics (administrators, lib/ViewerAppDiagnostics.php): the problems found (job runner, queue, maintenance, update,
// offline, disk), the details, and the file for the support (encrypted with the support key)
function diagnosticsCard() {
    const card = el('div', { class: 'card', id: 'diagnostics-card' });
    const note = el('input', { type: 'text', maxlength: '500', placeholder: 'what happens (optional)', 'aria-label': 'note for the support' });
    const ago = s => s === null || s === undefined ? '?' : s < 120 ? s + ' s' : s < 7200 ? Math.round(s / 60) + ' min' : s < 172800 ? (s / 3600).toFixed(1) + ' h' : (s / 86400).toFixed(1) + ' days';
    const table = rows => el('table', { class: 'plain' }, el('tbody', {}, rows.filter(Boolean).map(([k, v]) => el('tr', {}, el('th', { scope: 'row', text: k }), el('td', { class: 'wrap', text: v })))));
    const render = (d) => {
        const r = d.runner || {}, q = d.queue || { counts: {} }, mo = d.modes || {};
        const probs = d.problems || [];
        card.replaceChildren(...[el('h2', { text: 'Diagnostics (admin)' }),
            el('p', { class: 'muted', text: 'Made here, not as a run - it works while runs wait in the queue. The file for the support is encrypted (only the support of pan-os-php can open it); no API keys, passwords or sessions. Without the browser: ./panosphp-viewer diagnostics (with the state and logs of the containers).' }),
            probs.length ? el('ul', {}, probs.map(p => el('li', { class: p.level === 'error' ? 'error' : (p.level === 'warning' ? 'dirty' : 'muted'), text: p.level + ': ' + p.text })))
                : el('p', { text: 'No problem found.' }),
            table([
                ['Job runner', r.reported ? (r.state || '?') + ', last report ' + ago(r.age) + ' ago' + (r.parallel ? ', ' + r.parallel + ' parallel' : '') + (r.hold ? ', holds for ' + r.hold : '') + (r.started ? ', started ' + fmtTime(r.started) : '') : 'never reported'],
                ['Queue', (q.counts.queued || 0) + ' queued, ' + (q.counts.running || 0) + ' running, ' + (q.counts.waiting || 0) + ' waiting' + (q.oldest_queued !== null && q.oldest_queued !== undefined ? ' - the oldest queued for ' + ago(q.oldest_queued) : '')],
                ['Modes', 'maintenance ' + (mo.maintenance ? 'on' : 'off') + ', update ' + ((mo.update || {}).state || '?') + ', offline ' + ((mo.offline || {}).on ? 'on' : 'off') + ', network for runs ' + ((mo.network || {}).enabled ? 'on' : 'off')],
                d.disk && d.disk.free !== null ? ['Disk (data)', (d.disk.free / 1073741824).toFixed(1) + ' GB free' + (d.disk.database ? ', database ' + fmtSize(d.disk.database) : '')] : null,
                ['Made', d.created + ' - pan-os-php ' + (d.viewer || {}).version]]),
            (q.runs || []).length ? el('details', {}, el('summary', { text: 'Runs in the queue / running (' + q.runs.length + ')' }),
                el('table', { class: 'plain' }, el('tbody', {}, q.runs.map(x => el('tr', {}, el('td', { text: x.jid.slice(0, 8) }), el('td', { text: x.state }), el('td', { text: x.type }),
                    el('td', { text: 'project ' + x.pid.slice(0, 8) }), el('td', { text: 'waits ' + ago(x.waits) + (x.runs_for !== null ? ', runs ' + ago(x.runs_for) : '') })))))) : null,
            (d.conntests || []).length ? el('details', {}, el('summary', { text: 'Last connection tests (' + d.conntests.length + ')' }),
                el('ul', {}, d.conntests.map(t => el('li', { class: t.ok ? '' : 'error', text: fmtTime(t.at) + ' ' + t.target + (t.port ? ':' + t.port : '') + ' (' + t.mode + '): ' + (t.ok ? 'OK' : 'FAILED') + (t.summary.length ? ' - ' + t.summary.join('; ') : '') })))) : null,
            (d.failed_runs || []).length ? el('details', {}, el('summary', { text: 'Failed runs, 24 hours (' + d.failed_runs.length + ')' }),
                el('ul', {}, d.failed_runs.map(f => el('li', { text: fmtTime(f.finished) + ' ' + f.type + ' ' + f.jid.slice(0, 8) + ': ' + (f.error || '') })))) : null,
            (d.jobs_log || []).length ? el('details', {}, el('summary', { text: 'Log of the job runner (last ' + d.jobs_log.length + ' lines)' }), el('pre', { class: 'log', text: d.jobs_log.join('\n') })) : null,
            el('div', { class: 'row' }, el('button', { type: 'button', text: 'Refresh', onclick: () => run(load) }), note,
                el('button', { type: 'button', class: 'primary', text: 'File for the support', title: 'download the diagnostics encrypted for the support of pan-os-php',
                    onclick: () => { window.location.href = API + '/diagnostics/file?note=' + encodeURIComponent(note.value); } }))].filter(Boolean));
    };
    const load = async () => render(await api('GET', 'diagnostics'));
    card.replaceChildren(el('h2', { text: 'Diagnostics (admin)' }), el('p', { class: 'muted', text: 'loading ...' }));
    load().catch(e => card.replaceChildren(el('h2', { text: 'Diagnostics (admin)' }), el('p', { class: 'error', text: e.message })));
    return card;
}
async function versionCard() {
    const card = el('div', { class: 'card', id: 'version-card' });
    let timer = null;
    const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
    const render = (u) => {
        versionBadge(u);
        const c = u.check || {};
        const checkText = {
            current: 'current - the registry has no newer image',
            new: 'a new version is available' + (c.remote && c.remote.created ? ' (built ' + new Date(c.remote.created).toLocaleString() + ')' : ''),
            other: 'the registry has another image of this name, built before this one',
            off: 'not checked automatically (VIEWER_UPDATE_CHECK=no)',
            offline: 'not checked - offline mode (no internet)',
            unknown: 'not known',
        }[c.state] || c.state;
        const rows = [['Version', versionText(u)], ['Image', (u.image.name || '?') + (u.image.id ? ' - ' + u.image.id : '')],
            ['Built', u.image.created ? new Date(u.image.created).toLocaleString() : '?'],
            ['Newer version', checkText + (c.checked ? ' - checked ' + fmtTime(c.checked) : '')]];
        if (c.error) rows.push(['Check', c.error + (c.tried ? ' (' + fmtTime(c.tried) + ')' : '')]);
        const nodes = [el('h2', { text: 'Version' }), el('table', { class: 'plain' }, el('tbody', {}, rows.map(([k, v]) => el('tr', {}, el('th', { text: k, scope: 'row' }), el('td', { class: 'wrap', text: v })))))];
        const up = u.update;
        const checkNow = busy => el('button', { type: 'button', text: 'Check now', disabled: busy, title: 'ask the registry now whether there is a newer image',
            onclick: () => run(async () => { render(await api('POST', 'update/check')); }) });
        if (!up) nodes.push(el('div', { class: 'row' }, checkNow(false)));
        if (up) {
            const st = up.state || { state: 'idle' };
            const busy = ['requested', 'waiting', 'pulling', 'updating'].includes(st.state);
            if (st.state && st.state !== 'idle')
                nodes.push(el('p', { class: st.state === 'failed' ? 'error' : 'muted', text: (st.channel ? 'Change to the channel ' + st.channel : 'Update') + (st.by ? ' by ' + st.by : '') + (st.at ? ', ' + fmtTime(st.at) : '') + ': ' + UPDATE_STATES[st.state]
                    + (st.state === 'waiting' && st.runs ? ' (' + st.runs + ')' : '') + (st.message ? ' - ' + st.message : '') }));
            if (busy) nodes.push(el('p', { class: 'muted', text: 'The viewer restarts during the update: runs started meanwhile wait, and you log in again afterwards.' }));
            const start = (force) => run(async () => {
                if (!(await ask(force ? 'Update now and stop the runs that run? They have to be started again.' : 'Update the viewer now? It downloads the new image and restarts (about a minute). Runs that run are waited for; you log in again afterwards.'))) return;
                render(await api('POST', 'update', { force }));
                poll();
            });
            nodes.push(el('div', { class: 'row' },
                checkNow(busy),
                up.possible ? el('button', { type: 'button', class: 'primary', text: 'Update now', disabled: busy, onclick: () => start(false) }) : null,
                up.possible && st.state === 'waiting' && !st.force ? el('button', { type: 'button', class: 'danger', text: 'Update now - stop the runs', onclick: () => start(true) }) : null),
                up.possible ? null : el('p', { class: 'muted', text: 'Update from the browser not possible here: ' + up.why + '. On the computer of the viewer: ./panosphp-viewer update' }),
                el('p', { class: 'muted', text: 'The same as ./panosphp-viewer update on the computer of the viewer: newer images, the files of the installation from the new image (settings, plug-ins and data stay), restart; the replaced image is removed.' }));
            nodes.push(...maintenanceNodes(u));
            nodes.push(...channelNodes(u, busy));
            if (up.log) nodes.push(el('details', { open: busy || st.state === 'failed' }, el('summary', { text: 'Log of the update' }), el('pre', { class: 'log', text: up.log })));
            if ((busy || u.maintenance) && !timer) poll();
            if (!busy && !u.maintenance) stop();
        }
        card.replaceChildren(...nodes.filter(Boolean));
    };
    // the channel of the installation (administrator): alpha, beta, ... - which one runs, which ones it could change to
    // The change (an administrator): the job runner runs ./panosphp-viewer channel <name> - checks first, then the update.
    const channelNodes = (u, busy) => {
        const c = u.channel;
        if (!c) return [];
        const up = u.update || {};
        const change = (ch) => run(async () => {
            if (!(await ask('Change this installation to the channel ' + ch.name + ' (image tag ' + ch.tag + ')?\n\n'
                + 'The image of the channel is downloaded and checked first: if its viewer can not read the data of this installation, nothing is changed. '
                + 'Then the viewer restarts with the other version of pan-os-php (runs that run are waited for; you log in again afterwards). '
                + 'Settings, plug-ins and data stay. If the viewer does not come up on the new channel, the channel before is started again.'))) return;
            render(await api('POST', 'update/channel', { channel: ch.name }));
            poll();
        });
        return [el('h3', { text: 'Channel' }),
            el('p', { class: 'muted', text: 'A channel is a branch of pan-os-php with its image. This installation: ' + (c.current || 'an image of its own (' + (c.image || 'not set') + ')')
                + '. Data schema: this viewer ' + c.schema.viewer + ', the data ' + c.schema.data + ' - a channel whose viewer has a smaller number than the data can not open them.' }),
            el('table', { class: 'plain' }, el('tbody', {}, c.channels.map(ch => el('tr', {},
                el('th', { scope: 'row', text: ch.name }),
                el('td', { text: 'image tag ' + ch.tag }),
                el('td', { class: 'wrap', text: ch.current ? 'this installation' : (ch.viewer ? 'available' + (ch.note ? ' - ' + ch.note : '') : ch.note) }),
                el('td', {}, ch.selectable && up.possible ? el('button', { type: 'button', class: 'small', text: 'Change to ' + ch.name, disabled: busy, onclick: () => change(ch) }) : null))))),
            up.possible ? null : el('p', { class: 'muted', text: 'Change from the browser not possible here: ' + (up.why || 'see above') + '.' }),
            el('p', { class: 'muted', text: 'The same on the computer of the viewer: ./panosphp-viewer channel <name> (help page "Installation", "Change the channel of an installation"). The change is written into the audit log.' })];
    };
    // maintenance mode (administrator, user allowed to update): on / off, the runs that still run
    const maintenanceNodes = (u) => {
        const m = u.maintenance;
        const st = (u.update.state || {}).state;
        const updating = ['requested', 'waiting', 'pulling', 'updating'].includes(st);
        if (!m) {
            const reason = el('input', { type: 'text', maxlength: '200', placeholder: 'reason (optional)', 'aria-label': 'reason of the maintenance' });
            return [el('h3', { text: 'Maintenance mode' }),
                el('p', { class: 'muted', text: 'Before an update: no new runs start from the queue (runs can still be started, they wait); you see the runs that still run. A successful update ends it.' }),
                el('div', { class: 'row' }, reason, el('button', { type: 'button', text: 'Maintenance mode on', onclick: () => run(async () => {
                    render(await api('POST', 'update/maintenance', { on: true, reason: reason.value }));
                }) }))];
        }
        const out = [el('h3', { text: 'Maintenance mode on' }),
            el('p', { class: 'muted', text: 'Since ' + fmtTime(m.at) + (m.by ? ' by ' + m.by : '') + (m.reason ? ' - ' + m.reason : '') + '. No new runs start; '
                + m.queued + ' run(s) wait in the queue. ' + (updating ? 'It ends with the update.' : 'It ends with a successful update or here.') })];
        if (m.idle) out.push(el('p', {}, el('span', { class: 'ok', text: 'All runs are finished - the update can start.' })));
        else out.push(el('p', { text: (m.running || []).length + ' run(s) still run:' }),
            table(['Run', 'Type', 'User', 'Project', 'Since'], (m.running || []).map(r => el('tr', {}, el('td', { text: r.jid }), el('td', { text: r.type }),
                el('td', { text: r.user || '' }), el('td', { text: r.project }), el('td', { text: r.started ? fmtTime(r.started) : '' })))));
        if (!updating) out.push(el('div', { class: 'row' }, el('button', { type: 'button', text: 'Maintenance mode off - the queue goes on', onclick: () => run(async () => {
            if (!(await ask('End the maintenance mode? The runs of the queue start again.'))) return;
            render(await api('POST', 'update/maintenance', { on: false }));
        }) })));
        return out;
    };
    // while an update runs (or the maintenance mode is on: the runs that still run): every 3 seconds; the viewer is away for a moment while it restarts
    const poll = () => {
        stop();
        timer = setInterval(async () => {
            if (!document.body.contains(card)) { stop(); return; }
            let res;
            try { res = await fetch(API + '/update', { credentials: 'same-origin' }); } catch (e) { res = null; }
            if (!res || res.status >= 500) {
                const p = card.querySelector('p.restarting') || card.appendChild(el('p', { class: 'muted restarting' }));
                p.textContent = 'the viewer restarts …';
                return;
            }
            // a new start of the viewer ended the session
            if (res.status === 401) { stop(); leave(); showLogin(); message('the viewer was updated and restarted - please log in again'); return; }
            if (res.ok) render(await res.json());
        }, 3000);
        state.timers.push(timer);
    };
    render(await api('GET', 'update'));
    card.poll = () => { const st = state.update && state.update.update && state.update.update.state; if ((st && ['requested', 'waiting', 'pulling', 'updating'].includes(st.state)) || (state.update && state.update.maintenance)) poll(); };
    return card;
}
// administrators: use of the command line since the last login - a refused try can mean someone tried to get in
function cliNoticeCard(list) {
    const refused = list.some(n => n.refused);
    const what = n => n.what + (n.detail && n.detail.user ? ' ' + n.detail.user : '') + (n.detail && n.detail.admin ? ' (admin)' : '');
    const card = el('div', { class: 'card notice' + (refused ? ' warn' : '') }, el('h2', { text: refused ? 'Refused on the command line since your last login' : 'Done on the command line since your last login' }),
        el('p', { class: 'muted', text: refused ? 'Someone on the computer the viewer runs on tried to change users, passwords or tokens. This is only allowed in the browser. Details: Account, audit log.' : 'Shown once. Details: Account, audit log.' }),
        table(['When', 'Command', 'Result'], list.map(n => el('tr', {}, el('td', { text: fmtTime(n.ts) }), el('td', { text: what(n) }), el('td', { text: n.refused ? 'refused' : 'done' })))),
        el('button', { type: 'button', text: 'OK', onclick: () => card.remove() }));
    const m = document.getElementById('main');
    m.insertBefore(card, m.firstChild);
}
// change an entry of my key store in its row: the label (and port), optionally a new secret (empty = the stored one stays)
function keyEdit(k, tr) {
    const label = el('input', { value: k.label, maxlength: 80, autocomplete: 'off' });
    const port = el('input', { type: 'number', min: 1, max: 65535, value: k.port || '', placeholder: '443', class: 'narrow' });
    const key = el('input', { type: 'password', autocomplete: 'new-password', placeholder: 'empty = keep' });
    const cid = el('input', { autocomplete: 'off', spellcheck: false, placeholder: 'client id (empty = keep)' });
    const sec = el('input', { type: 'password', autocomplete: 'new-password', placeholder: 'client secret' });
    const uiHost = el('input', { autocomplete: 'off', spellcheck: false, value: k.ui_host || '', placeholder: 'empty = found automatically' });
    const form = el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
        const body = { label: label.value.trim() };
        if (k.kind === 'panos' || k.kind === 'ssh') body.port = port.value;
        if (k.kind === 'scm') { body.ui_host = uiHost.value.trim(); if (cid.value.trim() || sec.value) { body.client_id = cid.value.trim(); body.client_secret = sec.value; } }
        else if (key.value) body.key = k.kind === 'named' || k.kind === 'other' || k.kind === 'ldap' || k.kind === 'ssh' ? key.value : key.value.trim();
        await api('PUT', 'keys/' + k.kid, body);
        await showAccount(); message('key changed');
    }); } }, field('Label', label), k.kind === 'panos' || k.kind === 'ssh' ? field('Port', port) : null,
        k.kind === 'scm' ? [field('New client id', cid), field('New client secret', sec), field('UI API host (optional)', uiHost)] : field('New ' + (k.kind === 'ldap' || k.kind === 'ssh' ? 'password' : k.kind === 'named' || k.kind === 'other' ? 'value' : 'API key') + ' (optional)', key),
        el('button', { class: 'primary', type: 'submit', text: 'Save' }), el('button', { type: 'button', text: 'Cancel', onclick: () => run(showAccount) }));
    tr.replaceChildren(el('td', { text: k.target }), el('td', { colspan: 7 }, form));
    label.focus();
}
/**
 * the connection test (Account): fixed fields instead of a command line - one call to a firewall / Panorama, the
 * result as curl -v would show it (DNS, TCP, TLS, certificate chain, HTTP) and the curl line to do the same elsewhere
 */
function connTestWindow(keys) {
    const box = el('div', { class: 'objwin explainwin', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'connection test' });
    const overlay = el('div', { class: 'objoverlay', onclick: (ev) => { if (ev.target === overlay) close(); } }, box);
    const onKey = (ev) => { if (ev.key === 'Escape') close(); };
    function close() { document.removeEventListener('keydown', onKey); overlay.remove(); }
    const host = el('input', { required: true, autocomplete: 'off', placeholder: '192.0.2.10 / fw1.example.com', size: 24 });
    const port = el('input', { inputmode: 'numeric', size: 5, placeholder: '443' });
    const mode = el('select', {}, el('option', { value: 'reach', text: 'reach the device (HTTPS)' }), keys.length ? el('option', { value: 'api', text: 'XML API with my key (show system info)' }) : null);
    const path = el('select', {}, ['/api/', '/', '/php/login.php'].map(p => el('option', { value: p, text: p })));
    const kid = el('select', {}, keys.map(k => el('option', { value: k.kid, text: k.target + (k.label ? ' (' + k.label + ')' : '') })));
    const verify = el('input', { type: 'checkbox' }), proxy = el('input', { type: 'checkbox', checked: true });
    const tls = el('select', {}, el('option', { value: '', text: 'auto' }), el('option', { value: '1.2', text: 'TLS 1.2 only' }), el('option', { value: '1.3', text: 'TLS 1.3' }));
    const sni = el('input', { autocomplete: 'off', size: 22, placeholder: 'optional: fw1.example.com' });
    const fKid = field('My API key', kid), fPath = field('Path', path);
    const modeChanged = () => { fKid.hidden = mode.value !== 'api'; fPath.hidden = mode.value === 'api'; if (mode.value === 'api' && kid.selectedOptions[0] && !host.value) host.value = kid.selectedOptions[0].text.split(' ')[0]; };
    mode.addEventListener('change', modeChanged);
    const out = el('div', {});
    const form = el('form', { onsubmit: (ev) => { ev.preventDefault(); run(async () => {
        out.replaceChildren(el('p', { class: 'muted', text: 'testing ...' }));
        const body = { target: host.value.trim(), mode: mode.value, path: path.value, verify: verify.checked, proxy: proxy.checked, tls: tls.value, servername: sni.value.trim() };
        if (port.value.trim()) body.port = port.value.trim();
        if (mode.value === 'api') body.kid = kid.value;
        try {
            const r = await api('POST', 'conntest', body);
            out.replaceChildren(el('div', { class: 'card notice' }, el('strong', { class: r.ok ? '' : 'warn', text: r.ok ? 'OK' : 'FAILED' }), ...r.summary.flatMap(l => [el('br'), l])),
                el('p', {}, 'same with curl: ', el('code', { text: r.curl })),
                el('details', { open: !r.ok }, el('summary', { text: 'Debug output' }), el('pre', { class: 'log', text: r.debug })));
        } catch (e) { out.replaceChildren(el('p', { class: 'warn', text: e.message })); throw e; }
    }); } },
        el('div', { class: 'row' }, field('Firewall / Panorama (IP or name)', host), field('Port', port), field('Test', mode), fKid, fPath),
        el('div', { class: 'row' }, field('Check the TLS certificate', verify), field('TLS version', tls), field('Use the proxy of the server', proxy), field('Certificate name (SNI)', sni),
            el('button', { class: 'primary', type: 'submit', text: 'Run test' })));
    box.append(el('div', { class: 'objhead' }, el('h3', { text: 'Connection test' }), el('button', { type: 'button', class: 'objclose', text: '✕', 'aria-label': 'close', onclick: close })),
        el('p', { class: 'muted', text: 'From the server of the viewer to the device, for the hosts you may reach. Only HTTPS / HTTP with these fields - no command line, no files. API keys, cookies and passwords are never shown.' }),
        form, out);
    modeChanged();
    document.addEventListener('keydown', onKey);
    document.body.append(overlay);
    host.focus();
}

// the CSV of an SCM service account: header client_id,client_secret (also ; / quoted / BOM / CRLF) - the rows
function parseServiceAccountCsv(text) {
    const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim() !== '');
    if (!lines.length) throw new Error('the CSV is empty');
    const sep = lines[0].includes(';') && !lines[0].includes(',') ? ';' : ',';
    const cells = (l) => { const out = []; let cur = '', q = false;
        for (let i = 0; i < l.length; i++) { const c = l[i];
            if (q) { if (c === '"' && l[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
            else if (c === '"') q = true; else if (c === sep) { out.push(cur.trim()); cur = ''; } else cur += c; }
        out.push(cur.trim()); return out; };
    const head = cells(lines[0]).map(h => h.toLowerCase().replace(/[\s-]+/g, '_'));
    const iId = head.indexOf('client_id'), iSec = head.indexOf('client_secret');
    if (iId < 0 || iSec < 0) throw new Error('not the CSV of a service account: the first line must name client_id and client_secret');
    const rows = lines.slice(1).map(cells).filter(c => c[iId] && c[iSec]).map(c => ({ client_id: c[iId], client_secret: c[iSec] }));
    if (!rows.length) throw new Error('the CSV has no service account (client_id / client_secret empty)');
    return rows;
}

// the sections of the page: [id, title of the card, section of the menu]; one is shown at a time (menu in the bar on the left)
const ACCOUNT_SECTIONS = [['keys', 'My API keys', 'My account'], ['tokens', 'API tokens without project', 'My account'], ['network', 'Network access and requests', 'My account'],
    ['panw', 'Palo Alto Networks sign-in', 'My account'], ['password', 'Change password', 'My account'],
    ['version', 'Version', 'Installation'], ['users', 'Users', 'Administration'], ['requests', 'Requests', 'Administration'], ['licence', 'Licence', 'Administration'],
    ['plugins', 'Plug-ins', 'Administration'], ['runs-network', 'Network for runs', 'Administration'], ['playbooks', 'Predefined playbooks', 'Administration'],
    ['databases', 'App-ID and MaxMind', 'Administration'], ['diagnostics', 'Diagnostics', 'Administration'], ['audit', 'Audit log', 'Administration']];
/** the sections this user has */
const accountSections = () => ACCOUNT_SECTIONS.filter(s => s[2] !== 'Administration' || state.admin);
/** draws the page of the cards: approvals that wait stay above every section */
function accountPage(nodes) {
    const titleOf = n => { const h = n.querySelector('h2'); return h ? h.textContent : ''; };
    const above = [], found = new Map();
    for (const n of nodes.filter(x => x)) {
        const s = ACCOUNT_SECTIONS.find(x => titleOf(n) === x[1] || titleOf(n).startsWith(x[1] + ' ('));
        if (s) found.set(s[0], n); else above.push(n);
    }
    const list = accountSections().filter(s => found.has(s[0]));
    const box = el('div', {}), menu = el('nav', { class: 'vmenu', 'aria-label': 'sections of the account' });
    const show = id => {
        const cur = list.find(s => s[0] === id) || list[0];
        state.accountSection = cur[0];
        setPlace({ page: 'account', section: cur[0] });
        box.replaceChildren(found.get(cur[0]));
        menu.replaceChildren(...[...new Set(list.map(s => s[2]))].map(group => el('div', { class: 'vsec' }, el('div', { class: 'vsechead', text: group }),
            list.filter(s => s[2] === group).map(s => {
                const open = / - (\d+) open/.exec(titleOf(found.get(s[0])));
                return el('button', { type: 'button', class: 'ventry' + (s === cur ? ' on' : ''), 'aria-current': s === cur ? 'page' : null, onclick: () => { message(''); show(s[0]); } },
                    el('span', { text: s[1] }), open ? el('span', { class: 'vcount', text: open[1] + ' open' }) : null);
            }))));
    };
    main(above, box);
    document.getElementById('navsub').replaceChildren(menu);
    show(state.accountSection);
}
async function showAccount(section) {
    if (typeof section === 'string') state.accountSection = section;
    setPlace(Object.assign({ page: 'account' }, state.accountSection ? { section: state.accountSection } : {}));
    const versionNode = await versionCard().catch(() => null);
    const oldPw = el('input', { type: 'password', autocomplete: 'current-password', required: true });
    const newPw = el('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
    const nodes = [el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
        await api('POST', 'password', { old: oldPw.value, new: newPw.value });
        oldPw.value = newPw.value = '';
        message('password changed');
    }); } }, el('h2', { text: 'Change password' }), el('div', { class: 'row' }, field('Current password', oldPw), field('New password (10+ characters)', newPw),
        el('button', { class: 'primary', type: 'submit', text: 'Change' })))];
    if (versionNode) nodes.unshift(versionNode);
    // ---- commits / pushes of my API tokens waiting for my approval (todo/mcp-server.md, step 4a): the diff, approve / refuse
    {
        const ap = await api('GET', 'approvals').catch(() => ({ approvals: [] }));
        if (ap.approvals.length) nodes.unshift(el('div', { class: 'card' }, el('h2', { text: 'Waiting for your approval (' + ap.approvals.length + ')' }),
            el('p', { class: 'muted', text: 'An API token wants to commit / push to one of your devices. Check what it changes - approved, the run does it now; refused, nothing happens. Without a decision it expires after 24 h.' }),
            ...ap.approvals.map(a => el('div', { class: 'card' },
                el('h3', { text: (a.type === 'device-push' ? 'Push to device groups ' + (a.devicegroups || []).join(', ') : 'Commit') + ' on ' + a.target + ' - project ' + a.project }),
                el('p', { class: 'muted', text: 'since ' + fmtTime(a.since) + ', expires ' + fmtTime(a.expires) + (a.type === 'device-push' ? (a.diff_run ? ' - the changes of the last commit run (' + a.diff_run.slice(0, 8) + ')' : ' - no commit run of this key to show') : ' - running against candidate') }),
                a.set_commands ? el('details', { open: true }, el('summary', { text: 'Set commands' }), el('pre', { class: 'log', text: a.set_commands })) : el('p', { class: 'muted', text: 'no set commands' }),
                a.diff ? el('details', {}, el('summary', { text: 'Differences (XPath)' }), el('pre', { class: 'log', text: a.diff })) : null,
                el('div', { class: 'row' },
                    el('button', { class: 'primary', type: 'button', text: 'Approve', onclick: () => run(async () => {
                        if (!(await ask((a.type === 'device-push' ? 'Push' : 'Commit') + ' on ' + a.target + ' now?'))) return;
                        await api('POST', 'projects/' + a.pid + '/runs/' + a.jid + '/approval', { decision: 'approve' }); await showAccount(); message('approved - the run does it now');
                    }) }),
                    el('button', { class: 'danger', type: 'button', text: 'Refuse', onclick: () => run(async () => {
                        await api('POST', 'projects/' + a.pid + '/runs/' + a.jid + '/approval', { decision: 'refuse' }); await showAccount(); message('refused');
                    }) }))))));
    }
    // ---- my API keys: the entries of my pan-os-php key store (personal: only I use them; the secret is never shown again)
    {
        const ks = await api('GET', 'keys');
        const kKind = el('select', {}, Object.entries(ks.kinds).map(([k, t]) => el('option', { value: k, text: t })));
        const kTarget = el('input', { autocomplete: 'off', spellcheck: false });
        const kNamed = el('select', {}, ks.named.map(n => el('option', { value: n, text: n })));
        const kPort = el('input', { type: 'number', min: 1, max: 65535, placeholder: '443', class: 'narrow' });
        const kLabel = el('input', { autocomplete: 'off', maxlength: 80, placeholder: 'optional' });
        const kKey = el('input', { type: 'password', autocomplete: 'new-password' });
        const kId = el('input', { autocomplete: 'off', spellcheck: false }), kSecret = el('input', { type: 'password', autocomplete: 'new-password' });
        // SCM: the host of the internal UI API of the tenant region (AV decoder actions, inline ML, ... of the security
        // profiles) - empty: found with the run (Subscription Service)
        const kUiHost = el('input', { autocomplete: 'off', spellcheck: false, placeholder: 'empty = found automatically' });
        const fUiHost = field('UI API host (optional)', kUiHost);
        const fTarget = field('Host name / IP address', kTarget), fNamed = field('Entry', kNamed), fPort = field('Port', kPort);
        const fKey = field('API key', kKey), fId = field('Client id', kId), fSecret = field('Client secret', kSecret);
        // SCM: the CSV of a service account (download in SCM: client_id,client_secret) - read here in the browser only (the
        // file is not uploaded): client id + secret into the form, the TSG id from the client id
        // (name@<TSG id>.iam.panserviceaccount.com); saved with "Save key" as any key
        const kCsv = el('input', { type: 'file', accept: '.csv,text/csv', 'aria-label': 'CSV of an SCM service account' });
        const fCsv = field('or the CSV of the service account (client_id,client_secret)', kCsv);
        kCsv.addEventListener('change', () => run(async () => {
            const f = kCsv.files[0];
            kCsv.value = '';
            if (!f) return;
            if (f.size > 20000) throw new Error('the CSV of a service account is a few lines - this file is too big');
            const rows = parseServiceAccountCsv(await f.text());
            let row = rows[0];
            if (rows.length > 1) {
                row = rows[await askChoice('Which of the ' + rows.length + ' service accounts of the file?', rows.map(r => r.client_id))];
                if (!row) return;
            }
            kId.value = row.client_id; kSecret.value = row.client_secret;
            const tsg = /@([0-9]{1,20})\.iam\./.exec(row.client_id);
            if (tsg) kTarget.value = tsg[1];
            message('service account ' + row.client_id + ' taken from the CSV' + (tsg ? ' (TSG ' + tsg[1] + ')' : ' - enter the TSG id') + ' - check and "Save key"');
        }));
        const kindChanged = () => {
            const k = kKind.value;
            fTarget.hidden = k === 'named'; fNamed.hidden = k !== 'named'; fPort.hidden = k !== 'panos' && k !== 'ssh';
            kPort.placeholder = k === 'ssh' ? '22' : '443';
            fKey.hidden = k === 'scm'; fId.hidden = fSecret.hidden = fCsv.hidden = fUiHost.hidden = k !== 'scm';
            fTarget.firstChild.textContent = { panos: 'Host name / IP address', scm: 'TSG id', egressip: 'TSG id', ldap: 'Bind user (UPN or DOMAIN\\user)', ssh: 'user@host (SSH login)', other: 'Entry name' }[k] || '';
            fKey.firstChild.textContent = k === 'ldap' || k === 'ssh' ? 'Password' : k === 'named' || k === 'other' ? 'Value (password / key)' : 'API key';
        };
        kKind.addEventListener('change', kindChanged); kindChanged();
        // the key from the device: management address + administrator + password (XML API keygen, as key-manager add=<host>)
        const gHost = el('input', { required: true, autocomplete: 'off', placeholder: '192.0.2.10 / fw1.example.com', size: 24 });
        const gPort = el('input', { inputmode: 'numeric', size: 5, placeholder: '443' });
        const gLabel = el('input', { size: 14 });
        const gUser = el('input', { required: true, autocomplete: 'off', size: 14 });
        const gPw = el('input', { type: 'password', required: true, autocomplete: 'new-password', size: 14 });
        const gVerify = el('input', { type: 'checkbox' });
        // debug output of the last attempt (the call, TLS / certificate, curl, the answer - never the password)
        const gDebug = el('details', { class: 'keygendebug', hidden: true }, el('summary', { text: 'Debug output' }), el('pre', { class: 'log' }));
        const showDebug = (text, failed) => { gDebug.hidden = !text; gDebug.open = !!failed; gDebug.lastChild.textContent = text || ''; };
        const genForm = el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            const body = { target: gHost.value.trim(), username: gUser.value, password: gPw.value, label: gLabel.value.trim(), verify: gVerify.checked };
            if (gPort.value.trim()) body.port = gPort.value.trim();
            showDebug('', false);
            try {
                const k = await api('POST', 'keys/generate', body);
                gPw.value = '';
                await showAccount();
                message('API key of ' + k.target + ' received and saved (…' + String(k.hint).replace(/^…/, '') + ')');
                // the page is drawn again: the debug output of the success below the new form
                const d = document.querySelector('details.keygendebug');
                if (d && k.debug) { d.hidden = false; d.lastChild.textContent = k.debug; }
            }
            catch (e) { showDebug(e.details || '', true); throw e; }
            finally { gPw.value = ''; }
        }); } }, field('Firewall / Panorama (management IP or name)', gHost), field('Port', gPort), field('Label', gLabel), field('Administrator', gUser), field('Password', gPw),
            field('Check the TLS certificate', gVerify), el('button', { class: 'primary', type: 'submit', text: 'Get API key' }));
        const ksFile = el('input', { type: 'file', required: true });
        const ksResult = el('div', {});
        const kindName = { panos: 'PAN-OS', scm: 'SCM', egressip: 'egress IP', ldap: 'LDAP account', ssh: 'SSH login', named: 'named', other: 'other' };
        // API tokens (MCP, scripts) and these keys: what a token may do with them - in general and per key; a token gets at
        // most this (and only what it was given when it was made). Now only "read": a config import as a new version.
        const ta = ks.token_access || { perms: [] };
        // the chain read -> write -> commit -> push -> push-unapproved: one level = it and all before it
        const chain = ['read', 'write', 'commit', 'push', 'push-unapproved'];
        const permText = { '': 'off', read: 'read (config import, dry run / set commands)', write: '+ write (into the candidate)', commit: '+ commit (with your approval)',
            push: '+ push (with your approval)', 'push-unapproved': '+ commit / push WITHOUT your approval' };
        const levelOf = (perms) => perms && perms.length ? perms[perms.length - 1] : '';
        const permsOf = (level) => level ? chain.slice(0, chain.indexOf(level) + 1) : [];
        const taSel = el('select', { 'aria-label': 'What API tokens may do with my API keys' }, ['', ...chain].map(v => el('option', { value: v, text: permText[v], selected: levelOf(ta.perms) === v })));
        taSel.addEventListener('change', () => run(async () => {
            if (taSel.value === 'push-unapproved' && !(await ask('API tokens may then commit / push to your firewalls / Panoramas without your approval in the viewer. Sure?'))) { await showAccount(); return; }
            await api('PUT', 'keys/token-access', { perms: permsOf(taSel.value) });
            await showAccount(); message('API tokens: ' + permText[taSel.value] + ' for your keys of firewalls / Panoramas / SCM tenants');
        }));
        const tokenAccessForm = el('div', {}, el('h3', { text: 'API tokens and my keys' }),
            el('p', { class: 'muted', text: 'An API token (MCP, scripts) of a project may use your keys of firewalls / Panoramas / SCM tenants only as far as you allow it here - in general, and per key in the column API tokens (general = this setting). A token also needs the permission when it is made (project page, API tokens). Taking it back here works at once, also for runs that have not started yet. The secret of a key is never given to a token. Each level includes the ones before it: read -> write -> commit -> push. A commit / push of a token waits for your approval (card "Waiting for your approval") unless you choose "without your approval". Writing: firewall / Panorama only (SCM later).' }),
            el('div', { class: 'row' }, field('In general', taSel)));
        const keyTokenSelect = (k) => {
            const cur = k.token_perms === null ? 'general' : levelOf(k.token_perms);
            const s = el('select', { 'aria-label': 'API tokens for ' + k.target }, [['general', 'general (' + permText[levelOf(ta.perms)] + ')'], ['', 'off'], ...chain.map(c => [c, permText[c]])]
                .map(([v, t]) => el('option', { value: v, text: t, selected: cur === v })));
            s.addEventListener('change', () => run(async () => {
                if (s.value === 'push-unapproved' && !(await ask('API tokens may then commit / push to ' + k.target + ' without your approval in the viewer. Sure?'))) { await showAccount(); return; }
                await api('PUT', 'keys/' + k.kid, { token_perms: s.value === 'general' ? null : permsOf(s.value) });
                await showAccount(); message('API tokens for ' + k.target + ': ' + s.options[s.selectedIndex].text);
            }));
            return el('div', {}, s, el('div', { class: 'muted', text: k.token_unlocked && k.token_unlocked.length ? 'tokens: ' + k.token_unlocked.join(', ') : 'tokens: nothing' }));
        };
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'My API keys' }),
            el('p', { class: 'muted', text: 'The entries of your pan-os-php key store (.panconfkeystore): keys of firewalls / Panoramas and SCM tenants for imports into your projects, and the other entries pan-os-php uses (LDAP accounts = bind user + password, BPA / licence / MaxMind key, egress-IP key, …). Only you can use them - nobody else, also no administrator. After saving, a key is never shown again (only its last 4 characters); it stays until you delete it.' + (ks.network ? '' : ' Network for runs is off at the moment (administrator).') }),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const k = kKind.value, body = { kind: k, label: kLabel.value.trim(), target: k === 'named' ? kNamed.value : kTarget.value.trim() };
                if (k === 'scm') { body.client_id = kId.value.trim(); body.client_secret = kSecret.value; body.ui_host = kUiHost.value.trim(); } else body.key = k === 'named' || k === 'other' || k === 'ldap' || k === 'ssh' ? kKey.value : kKey.value.trim();
                if ((k === 'panos' || k === 'ssh') && kPort.value) body.port = kPort.value;
                await api('POST', 'keys', body);
                kKey.value = kSecret.value = kId.value = kUiHost.value = '';
                await showAccount(); message('key saved');
            }); } }, field('Kind', kKind), fTarget, fNamed, fPort, field('Label', kLabel), fKey, fId, fSecret, fCsv, fUiHost, el('button', { class: 'primary', type: 'submit', text: 'Save key' })),
            el('h3', { text: 'Get the API key from a firewall / Panorama' }),
            el('p', { class: 'muted', text: 'As pan-os-php key-manager add=<host>: the viewer asks the firewall / Panorama for the API key of the administrator (XML API keygen) and saves it as your key of kind PAN-OS. The password is only sent to the device - it is not saved and not logged. The host must be allowed by the administrator (Network for runs).' + (ks.network ? '' : ' Network for runs is off at the moment - this does not work now.') }),
            genForm, gDebug,
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const fd = new FormData(); fd.append('keystore', ksFile.files[0]);
                const r = await api('POST', 'keys/import', fd);
                await showAccount();
                message(r.imported.length + ' entr' + (r.imported.length === 1 ? 'y' : 'ies') + ' taken' + (r.skipped.length ? ', ' + r.skipped.length + ' line(s) skipped: ' + r.skipped.map(x => 'line ' + x.line + ' (' + x.reason + ')').join('; ') : ''), r.skipped.length ? 'error' : undefined);
            }); } }, field('Take over an existing .panconfkeystore (an entry of the same kind and target is replaced)', ksFile), el('button', { type: 'submit', text: 'Import key store' })),
            ksResult,
            tokenAccessForm,
            ks.keys.length === 0 ? el('p', { class: 'muted', text: 'No keys.' }) :
            table(['Kind', 'Target', 'Label', 'Key', 'Saved', 'Last used', 'Import', 'API tokens', ''], ks.keys.map(k => el('tr', {},
                el('td', { text: kindName[k.kind] || k.kind }),
                el('td', {}, (k.kind === 'scm' || k.kind === 'egressip' ? 'TSG ' : '') + k.target + (k.port ? ':' + k.port : ''),
                    k.kind === 'scm' ? el('div', { class: 'muted', text: 'UI API: ' + (k.ui_host || 'automatic') }) : null), el('td', { text: k.label }),
                el('td', { text: k.hint }), el('td', { text: fmtTime(k.created) }), el('td', { text: fmtTime(k.last_used) }),
                el('td', { class: 'wrap' }, !k.import ? el('span', { class: 'muted', text: 'stored (not for imports)' }) : k.refused ? el('span', { class: 'muted', text: k.refused }) : el('span', { class: 'badge', text: 'yes' })),
                el('td', {}, k.import ? keyTokenSelect(k) : el('span', { class: 'muted', text: '-' })),
                el('td', {}, el('div', { class: 'row' },
                    el('button', { type: 'button', text: 'Edit', onclick: (ev) => keyEdit(k, ev.target.closest('tr')) }),
                    el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                        if (!(await ask('Delete the key ' + k.target + '?'))) return;
                        await api('DELETE', 'keys/' + k.kid); await showAccount();
                    }) }))))))));
    }
    // ---- API tokens without project (todo/mcp-server.md, step 4b): the CSP data (own and shared with me) and the public
    // PANW data - for MCP / scripts; never a project, never an API key
    {
        const ut = await api('GET', 'user-tokens');
        const uLabel = el('input', { required: true, maxlength: 80, autocomplete: 'off' });
        const uDays = el('input', { type: 'number', min: 1, max: 365, value: 30, required: true, class: 'narrow' });
        const uPerm = el('select', {}, el('option', { value: 'read', text: 'read' }), el('option', { value: 'sync', text: 'read + sync' }), el('option', { value: '', text: 'none (public PANW data only)' }));
        const uIds = el('input', { autocomplete: 'off', placeholder: 'all (or CSP ids, comma separated)', size: 28 });
        const uOnce = el('div', {});
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'API tokens without project' }),
            el('p', { class: 'muted', text: 'For MCP and scripts ("Authorization: Bearer <token>", api.php/mcp): your copy of the support portal and the CSP accounts other users share with you (read, sync - at most what the share allows), and the public PANW data. Such a token reaches no project and none of your API keys.' }),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const body = { label: uLabel.value, days: parseInt(uDays.value, 10), csp_perms: uPerm.value === 'sync' ? ['read', 'sync'] : uPerm.value ? ['read'] : [] };
                const ids = uIds.value.split(',').map(x => x.trim()).filter(x => x);
                if (ids.length) body.csp_ids = ids;
                const r = await api('POST', 'user-tokens', body);
                await showAccount();
                const once = document.getElementById('user-token-once');
                if (once) once.replaceChildren(el('p', { text: 'New token "' + r.label + '" - copy it now, it is not shown again:' }),
                    el('input', { class: 'token', readonly: true, value: r.token, onfocus: (e) => e.target.select() }));
            }); } }, field('Label', uLabel), field('CSP data', uPerm), field('CSP accounts', uIds), field('Valid for (days)', uDays), el('button', { class: 'primary', type: 'submit', text: 'Create token' })),
            Object.assign(uOnce, { id: 'user-token-once' }),
            ut.tokens.length === 0 ? el('p', { class: 'muted', text: 'No tokens.' }) :
            table(['Label', 'CSP data', 'CSP accounts', 'Created', 'Expires', 'Last used', ''], ut.tokens.map(t => el('tr', {},
                el('td', { text: t.label }), el('td', { text: t.csp_perms.length ? t.csp_perms.join(', ') : 'none' }), el('td', { class: 'wrap', text: t.csp_ids ? t.csp_ids.join(', ') : 'all' }),
                el('td', { text: fmtTime(t.created) }), el('td', { text: fmtTime(t.expires) + (t.expires * 1000 < Date.now() ? ' (expired)' : '') }), el('td', { text: fmtTime(t.last_used) }),
                el('td', {}, el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                    if (!(await ask('Delete the token "' + t.label + '"?'))) return;
                    await api('DELETE', 'user-tokens/' + t.tid); await showAccount();
                }) })))))));
    }
    // ---- the sign-in at Palo Alto Networks (Threat Vault website, later the support portal)
    // (an error is shown in the card - never a missing card)
    nodes.push(await panwSsoCard().catch(e => el('div', { class: 'card', id: 'panw-sso-card' }, el('h2', { text: 'Palo Alto Networks sign-in' }),
        el('p', { class: 'error', text: 'not available: ' + ((e && e.message) || e) }))));
    // ---- network access and requests (every user): what I may, ask the administrators for more, the connection test
    {
        const ks = await api('GET', 'keys');
        const acc = ks.access || {};
        const mine = (await api('GET', 'requests')).requests || [];
        const rHosts = el('textarea', { rows: 3, spellcheck: false, placeholder: 'one per line: fw1.example.com, 192.168.10.155, 10.1.0.0/16, *.example.com, tsg:1234567890' });
        const rReason = el('input', { size: 50, maxlength: 1000, placeholder: 'why - e.g. import of the customer firewall for the as-is report' });
        const rKind = el('select', {}, el('option', { value: 'network', text: 'Network to these hosts' }), el('option', { value: 'conntest', text: 'Connection test (hosts optional)' }));
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'Network access and requests' }),
            el('p', {}, 'Network: ', el('strong', { text: !ks.network ? 'off for the installation' : acc.network ? 'allow list of the administrator' : 'only own hosts' }),
                ' - own hosts: ', el('strong', { text: (acc.hosts || []).join(', ') || 'none' }),
                ' - connection test: ', el('strong', { text: acc.conntest ? 'allowed' : 'not allowed' })),
            acc.conntest ? el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Connection test', onclick: () => connTestWindow(ks.keys.filter(k => k.kind === 'panos')) }),
                el('span', { class: 'muted', text: 'one call to a firewall / Panorama with everything curl -v shows (DNS, TLS, certificate, HTTP) - no command line' })) : null,
            el('h3', { text: 'Ask the administrators' }),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                await api('POST', 'requests', { kind: rKind.value, hosts: rHosts.value, reason: rReason.value });
                await showAccount(); message('request sent to the administrators');
            }); } }, field('Request', rKind), el('label', { class: 'grow' }, 'Hosts / networks', rHosts), field('Reason', rReason), el('button', { class: 'primary', type: 'submit', text: 'Send request' })),
            mine.length ? table(['Sent', 'Request', 'Hosts', 'Reason', 'State', 'Note of the administrator', ''], mine.map(r => el('tr', {},
                el('td', { text: fmtTime(r.created) }), el('td', { text: r.kind === 'conntest' ? 'connection test' : 'network' }), el('td', { class: 'wrap', text: r.hosts.join(', ') }),
                el('td', { class: 'wrap', text: r.reason }), el('td', {}, el('span', { class: 'badge' + (r.state === 'rejected' ? ' dirty' : ''), text: r.state })),
                el('td', { class: 'wrap', text: (r.note || '') + (r.decided_by ? ' (' + r.decided_by + ', ' + fmtTime(r.decided) + ')' : '') }),
                el('td', {}, r.state === 'open' ? el('button', { type: 'button', class: 'small', text: 'Withdraw', onclick: () => run(async () => { await api('DELETE', 'requests/' + r.rid); await showAccount(); }) }) : null))))
                : el('p', { class: 'muted', text: 'No requests.' })));
    }
    if (state.admin) {
        const users = (await api('GET', 'users')).users;
        const name = el('input', { required: true, autocomplete: 'off' });
        const pw = el('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
        const adm = el('input', { type: 'checkbox' });
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'Users (admin)' }),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                await api('POST', 'users', { user: name.value, password: pw.value, admin: adm.checked });
                await showAccount(); message('user created');
            }); } }, field('User name', name), field('Initial password', pw), field('Admin', adm), el('button', { class: 'primary', type: 'submit', text: 'Create user' })),
            el('table', { class: 'plain' }, el('thead', {}, el('tr', {}, el('th', { text: 'User' }), el('th', { text: 'Admin' }), el('th', { text: 'Created' }),
                    el('th', { text: 'Network', title: 'may use the allow list (when it is for selected users)' }), el('th', { text: 'Conn. test' }),
                    el('th', { text: 'Update', title: 'may start the update of the viewer (Account, Version: Update now)' }),
                    el('th', { text: 'PANW data', title: 'may update the data of PANW data (Update all, update / upload per source)' }),
                    el('th', { text: 'SSH', title: 'may use the SSH console (tab SSH) - on for every user, switch it off here' }), el('th', { text: 'Own hosts' }), el('th', {}))),
                el('tbody', {}, users.map(u => el('tr', {}, el('td', { text: u.name }), el('td', {}, u.name === state.user ? el('span', { text: u.admin ? 'yes' : '' })
                        : el('input', { type: 'checkbox', checked: !!u.admin, 'aria-label': 'administrator ' + u.name,
                            onchange: (ev) => run(async () => {
                                const on = ev.target.checked;
                                if (!(await ask(on ? 'Make "' + u.name + '" an administrator? An administrator manages users, network and the installation.' : 'Take the administrator role from "' + u.name + '"?'))) { ev.target.checked = !on; return; }
                                try { await api('PUT', 'users/' + encodeURIComponent(u.name), { admin: on }); } catch (e) { ev.target.checked = !on; throw e; }
                                await showAccount(); message(u.name + (on ? ' is administrator now' : ' is no administrator any more'));
                            }) })),
                    el('td', { text: fmtTime(u.created) }),
                    el('td', {}, u.admin ? el('span', { class: 'muted', text: 'admin' }) : el('input', { type: 'checkbox', checked: u.network, 'aria-label': 'network for ' + u.name,
                        onchange: (ev) => run(async () => { await api('PUT', 'users/' + encodeURIComponent(u.name), { network: ev.target.checked }); message('saved'); }) })),
                    el('td', {}, u.admin ? el('span', { class: 'muted', text: 'admin' }) : el('input', { type: 'checkbox', checked: u.conntest, 'aria-label': 'connection test for ' + u.name,
                        onchange: (ev) => run(async () => { await api('PUT', 'users/' + encodeURIComponent(u.name), { conntest: ev.target.checked }); message('saved'); }) })),
                    el('td', {}, u.admin ? el('span', { class: 'muted', text: 'admin' }) : el('input', { type: 'checkbox', checked: u.update, 'aria-label': 'update of the viewer for ' + u.name,
                        onchange: (ev) => run(async () => { await api('PUT', 'users/' + encodeURIComponent(u.name), { update: ev.target.checked }); message('saved'); }) })),
                    el('td', {}, u.admin ? el('span', { class: 'muted', text: 'admin' }) : el('input', { type: 'checkbox', checked: !!u.panw, 'aria-label': 'update of PANW data for ' + u.name,
                        onchange: (ev) => run(async () => { await api('PUT', 'users/' + encodeURIComponent(u.name), { panw: ev.target.checked }); message('saved'); }) })),
                    el('td', {}, el('input', { type: 'checkbox', checked: u.ssh !== false, 'aria-label': 'SSH console for ' + u.name,
                        onchange: (ev) => run(async () => { await api('PUT', 'users/' + encodeURIComponent(u.name), { ssh: ev.target.checked }); message('saved'); }) })),
                    el('td', { class: 'wrap' }, el('span', { text: (u.hosts || []).join(', ') || '-' }), ' ', el('button', { type: 'button', class: 'small', text: 'Edit', onclick: (ev) => {
                        const ta = el('textarea', { rows: 3, spellcheck: false, placeholder: 'one per line' }); ta.value = (u.hosts || []).join('\n');
                        ev.target.parentNode.replaceChildren(ta, el('button', { type: 'button', class: 'small primary', text: 'Save', onclick: () => run(async () => {
                            await api('PUT', 'users/' + encodeURIComponent(u.name), { hosts: ta.value }); await showAccount(); message('own hosts of ' + u.name + ' saved'); }) }));
                    } })),
                    el('td', {}, u.name === state.user ? null : el('div', { class: 'row' },
                        el('button', { type: 'button', text: 'New password', onclick: (ev) => run(async () => {
                            if (!(await ask('Give "' + u.name + '" a new password? The old one stops working.'))) return;
                            const r = await api('POST', 'users/' + encodeURIComponent(u.name) + '/password');
                            ev.target.replaceWith(el('span', {}, el('span', { class: 'muted', text: 'new password (shown only now): ' }), el('code', { text: r.password })));
                        }) }),
                        el('button', { class: 'danger', type: 'button', text: 'Delete', onclick: () => run(async () => {
                            if (!(await ask('Delete user "' + u.name + '" and all projects this user owns?', { careful: true }))) return;
                            await api('DELETE', 'users/' + encodeURIComponent(u.name)); await showAccount();
                        }) })))))))));
    }
    // ---- requests of all users (administrator): approve (hosts as asked or changed) / reject with a note
    if (state.admin) {
        const all = (await api('GET', 'requests?all=1')).requests || [];
        const open = all.filter(r => r.state === 'open');
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'Requests (admin)' + (open.length ? ' - ' + open.length + ' open' : '') }),
            all.length ? table(['Sent', 'User', 'Request', 'Hosts', 'Reason', 'State / decision'], all.slice(0, 100).map(r => {
                const h = el('textarea', { rows: 2, spellcheck: false }); h.value = r.hosts.join('\n');
                const note = el('input', { size: 24, maxlength: 1000, placeholder: 'note for the user' });
                const decide = (decision) => run(async () => { await api('PUT', 'requests/' + r.rid, { decision, note: note.value, hosts: h.value }); await showAccount(); message('request ' + (decision === 'approve' ? 'approved' : 'rejected')); });
                return el('tr', { class: r.state === 'open' ? 'warnrow' : '' }, el('td', { text: fmtTime(r.created) }), el('td', { text: r.user }),
                    el('td', { text: r.kind === 'conntest' ? 'connection test' : 'network' }),
                    el('td', { class: 'wrap' }, r.state === 'open' ? h : el('span', { text: r.hosts.join(', ') })), el('td', { class: 'wrap', text: r.reason }),
                    el('td', {}, r.state === 'open' ? el('div', { class: 'row' }, note, el('button', { type: 'button', class: 'small primary', text: 'Approve', onclick: () => decide('approve') }),
                        el('button', { type: 'button', class: 'small danger', text: 'Reject', onclick: () => decide('reject') }))
                        : el('span', {}, el('span', { class: 'badge' + (r.state === 'rejected' ? ' dirty' : ''), text: r.state }), ' ' + (r.decided_by || '') + ' ' + (r.note || ''))));
            })) : el('p', { class: 'muted', text: 'No requests.' })));
    }
    if (state.admin) {
        const pl = (await api('GET', 'meta')).plugins || { plugins: [], errors: {} };
        const errs = Object.entries(pl.errors || {});
        // licence: what is installed, install a new one (paste the text or choose the file), remove it
        const lic = await api('GET', 'license');
        const licText = el('textarea', { rows: 6, placeholder: 'paste the licence here (the whole text with -----BEGIN PAN-OS-PHP LICENSE-----)' });
        const licFile = el('input', { type: 'file', accept: '.lic,.txt,text/plain' });
        licFile.addEventListener('change', () => { if (licFile.files[0]) licFile.files[0].text().then(t => { licText.value = t; }); });
        const L = lic.licence;
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'Licence (admin)' }),
            L ? table(['Customer', 'Licence', 'Valid until', 'Features', 'State'], [el('tr', {}, el('td', { text: L.customer }), el('td', { text: L.id }),
                el('td', { text: L.valid_until + (L.grace_days ? ' (+' + L.grace_days + ' days grace)' : '') }), el('td', { class: 'wrap', text: L.features.join(', ') }),
                el('td', {}, el('span', { class: 'badge' + (L.state === 'valid' ? '' : ' dirty'), text: L.state + (L.state === 'warning' || L.state === 'grace' ? ' - ' + L.days_left + ' days left' : '') })))])
              : el('p', { class: 'muted', text: 'No licence installed - basic features only. Licensed plug-ins (packages) stay locked.' }),
            lic.error ? el('p', { class: 'error', text: 'The installed licence is not valid: ' + lic.error }) : null,
            lic.clock === 'set back' ? el('p', { class: 'error', text: 'The clock of this computer was set back - licensed plug-ins are locked until it is right again.' }) : null,
            el('form', { onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                await api('PUT', 'license', { license: licText.value }); message('licence installed'); await showAccount();
            }); } }, field('Licence file', licFile), licText, el('div', { class: 'row' }, el('button', { class: 'primary', type: 'submit', text: 'Install licence' }),
                L ? el('button', { class: 'danger', type: 'button', text: 'Remove licence', onclick: () => run(async () => {
                    if (!(await ask('Remove the licence? Licensed plug-ins are locked afterwards.'))) return;
                    await api('DELETE', 'license'); await showAccount();
                }) }) : null))));
        // network for runs: only imports use it (download a configuration); off by default; allow / deny lists
        const net = await api('GET', 'network');
        const nOn = el('input', { type: 'checkbox', checked: net.enabled });
        const nAllow = el('textarea', { rows: 4, spellcheck: false, placeholder: 'one per line: fw1.example.com, *.example.com, 10.1.1.1, 10.0.0.0/8, tsg:1234567890, tsg:*, *' });
        const nDeny = el('textarea', { rows: 4, spellcheck: false, placeholder: 'one per line - wins over the allow list' });
        nAllow.value = net.allow.join('\n'); nDeny.value = net.deny.join('\n');
        const nUsers = el('select', {}, el('option', { value: 'all', text: 'all users' }), el('option', { value: 'selected', text: 'selected users (Users: Network) and administrators' }));
        nUsers.value = net.users || 'all';
        const nCt = el('select', {}, el('option', { value: 'selected', text: 'administrators and selected users (Users: Conn. test)' }), el('option', { value: 'all', text: 'all users' }));
        nCt.value = net.conntest || 'selected';
        nodes.push(el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            await api('PUT', 'network', { enabled: nOn.checked, allow: nAllow.value, deny: nDeny.value, users: nUsers.value, conntest: nCt.value });
            message('network for runs saved'); await showAccount();
        }); } }, el('h2', { text: 'Network for runs (admin)' }),
            el('p', { class: 'muted', text: 'Runs have no network. With this on, an import may download a configuration (read only) from a firewall / Panorama (XML API) or an SCM tenant - with the API key of the user who starts it, in a project whose owner turned network on. Nothing is written to a device. A target must be on the allow list and not on the deny list; an empty allow list allows nothing.' }),
            el('div', { class: 'row' }, field('Network for runs (imports)', nOn), field('Allow list for', nUsers), field('Connection test for', nCt)),
            el('p', { class: 'muted', text: 'Per user (Users below, or by approving a request): own hosts - a user reaches them also when the allow list is not for this user; the deny list wins always.' }),
            el('div', { class: 'row' }, el('label', { class: 'grow' }, 'Allow list', nAllow), el('label', { class: 'grow' }, 'Deny list', nDeny)),
            el('button', { class: 'primary', type: 'submit', text: 'Save' })));
        // diagnostics (made by the web part - also while the queue is stuck)
        nodes.push(diagnosticsCard());
        // App-ID database and MaxMind data of the installation: download (own key, network rules) or upload (air gap)
        const cen = await api('GET', 'central');
        const myKeys = (await api('GET', 'keys')).keys;
        const fwKeys = myKeys.filter(k => k.kind === 'panos'), mmKey = myKeys.find(k => k.kind === 'named' && k.target === 'maxmind-licensekey');
        const aKey = el('select', {}, fwKeys.map(k => el('option', { value: k.kid, text: k.target })));
        const aFile = el('input', { type: 'file', accept: '.xml', required: true }), gFile = el('input', { type: 'file', accept: '.zip', required: true });
        // the reference of the predefined Enterprise DLP entries
        const scmKeys = myKeys.filter(k => k.kind === 'scm');
        const dKey = el('select', {}, scmKeys.map(k => el('option', { value: k.kid, text: (k.label ? k.label + ' - ' : '') + 'TSG ' + k.target })));
        const dFile = el('input', { type: 'file', accept: '.json', required: true });
        const dlpMeta = (m) => 'of ' + (m.updated || '?') + ', ' + Object.entries(m.entries || {}).map(([k, n]) => n + ' ' + k).join(', ');
        const runsOf = (type) => cen.runs.filter(r => r.type === type).slice(0, 3);
        const runLine = (r) => el('div', { class: 'muted' }, 'last run ' + fmtTime(r.created) + ': ', el('span', { class: 'badge' + (r.state === 'failed' ? ' oom' : ''), text: r.state }),
            r.error ? ' ' + r.error : '', ' ', r.state === 'done' || r.state === 'failed' ? el('a', { href: API + '/projects/' + cen.pid + '/runs/' + r.jid + '/files/run.log', text: 'run.log' }) : null);
        const meta = (m) => m ? (m.version ? 'version ' + m.version + ' - ' : '') + (m.countries ? m.countries + ' countries - ' : '') + m.source + ', ' + m.user + ', ' + fmtTime(m.time) : null;
        const reload = async (msg) => { await showAccount(); if (msg) message(msg); };
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'App-ID and MaxMind (admin)' }),
            el('p', { class: 'muted', text: 'Data every run and every opened version uses. Download needs network for runs and the host on the allow list (MaxMind: download.maxmind.com); without internet: upload the file. Opened versions use new data after they are opened again.' }),
            el('h3', { text: 'App-ID database (predefined.xml)' }),
            el('p', { text: cen.appid ? 'installation: ' + meta(cen.appid) : 'the one of the image: version ' + (cen.image.version || '?') }),
            el('div', { class: 'row' },
                fwKeys.length ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => { await api('POST', 'central/appid/runs', { kid: aKey.value }); await reload('App-ID download queued'); }); } },
                    field('From a firewall (my API key)', aKey), el('button', { type: 'submit', text: 'Download' })) : el('span', { class: 'muted', text: 'Download: add an API key of a firewall under My API keys.' }),
                el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                    const fd = new FormData(); fd.append('file', aFile.files[0]); message('uploading ...'); await api('POST', 'central/appid', fd); await reload('App-ID database installed');
                }); } }, field('Upload predefined.xml', aFile), el('button', { type: 'submit', text: 'Upload' })),
                cen.appid ? el('button', { class: 'danger', type: 'button', text: 'Back to the image', onclick: () => run(async () => { await api('DELETE', 'central/appid'); await reload(); }) }) : null),
            runsOf('appid').length ? runLine(runsOf('appid')[0]) : null,
            el('h3', { text: 'Enterprise DLP - predefined entries (dlp_predefined.json)' }),
            el('p', { class: 'muted', text: 'The predefined data patterns, dictionaries, document types, data profiles and DLP rules of Palo Alto Networks are the same in every tenant: the installation holds them once as a reference, an export of a tenant (SCM tab, Enterprise DLP) then stores only what is not as the reference. Updated only here, on demand - e.g. when exports list many predefined entries as "differs" / "unknown". Nothing of the tenant it is read from is kept: no ids, no tenant id; the update stops when it finds one.' }),
            el('p', { text: cen.dlp ? 'installation: ' + dlpMeta(cen.dlp) + ' - ' + cen.dlp.source + ', ' + cen.dlp.user + ', ' + fmtTime(cen.dlp.time)
                : (cen.dlp_image ? 'the one of the image: ' + dlpMeta(cen.dlp_image) : 'none - the image has no reference: an export stores all predefined entries') }),
            el('div', { class: 'row' },
                scmKeys.length ? el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => { await api('POST', 'central/dlp/runs', { kid: dKey.value }); await reload('update of the DLP reference queued'); }); } },
                    field('From a tenant (my SCM key)', dKey), el('button', { type: 'submit', text: 'Update' })) : el('span', { class: 'muted', text: 'Update from a tenant: add an SCM key under My API keys.' }),
                el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                    const fd = new FormData(); fd.append('file', dFile.files[0]); message('uploading ...'); await api('POST', 'central/dlp', fd); await reload('DLP reference installed');
                }); } }, field('Upload dlp_predefined.json', dFile), el('button', { type: 'submit', text: 'Upload' })),
                cen.dlp ? el('button', { class: 'danger', type: 'button', text: 'Back to the image', onclick: () => run(async () => { await api('DELETE', 'central/dlp'); await reload(); }) }) : null),
            runsOf('dlpref').length ? runLine(runsOf('dlpref')[0]) : null,
            el('h3', { text: 'MaxMind GeoLite2 (countries of IP addresses)' }),
            el('p', { text: cen.geoip ? 'installation: ' + meta(cen.geoip) : 'the data of the image' }),
            el('div', { class: 'row' },
                mmKey ? el('button', { type: 'button', text: 'Download (my maxmind-licensekey)', onclick: () => run(async () => { await api('POST', 'central/geoip/runs', { kid: mmKey.kid }); await reload('MaxMind download queued'); }) })
                    : el('span', { class: 'muted', text: 'Download: add the entry maxmind-licensekey under My API keys.' }),
                el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                    const fd = new FormData(); fd.append('file', gFile.files[0]); message('uploading ...'); await api('POST', 'central/geoip', fd); await reload('MaxMind zip queued');
                }); } }, field('Upload GeoLite2-Country-CSV zip', gFile), el('button', { type: 'submit', text: 'Upload' })),
                cen.geoip ? el('button', { class: 'danger', type: 'button', text: 'Back to the image', onclick: () => run(async () => { await api('DELETE', 'central/geoip'); await reload(); }) }) : null),
            runsOf('geoip').length ? runLine(runsOf('geoip')[0]) : null));
        nodes.push(el('div', { class: 'card' }, el('h2', { text: 'Plug-ins (admin)' }),
            pl.plugins.length === 0 && errs.length === 0 ? el('p', { class: 'muted', text: 'No plug-ins installed.' }) :
            table(['Plug-in', 'Version', 'Feature', 'Form', 'State'], [
                ...pl.plugins.map(x => el('tr', {}, el('td', { text: x.title + ' (' + x.name + ')' }), el('td', { text: x.version }), el('td', { text: x.feature || 'basic' }),
                    el('td', { text: x.form === 'package' ? 'package (encrypted)' : 'folder (source)' }),
                    el('td', { class: 'wrap' }, el('span', { class: 'badge' + (x.on ? '' : ' dirty'), text: x.on ? 'on' : 'locked' }), x.why ? el('span', { class: 'muted', text: ' ' + x.why }) : null))),
                ...errs.map(([folder, why]) => el('tr', {}, el('td', { text: folder }), el('td', {}), el('td', {}), el('td', {}), el('td', { class: 'wrap', text: 'not loaded: ' + why })))])));
        // predefined playbooks: which ones the runs offer (default visibility.json); some can not run here at all
        const pbs = (await api('GET', 'playbooks?all=1')).playbooks;
        const boxes = pbs.map(p => el('input', { type: 'checkbox', value: p.name, checked: p.on, disabled: !p.usable }));
        nodes.push(el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            await api('PUT', 'playbooks', { enabled: boxes.filter(b => b.checked).map(b => b.value) });
            message('predefined playbooks saved'); await showAccount();
        }); } }, el('h2', { text: 'Predefined playbooks (admin)' }),
            el('p', { class: 'muted', text: 'Playbooks shipped with pan-os-php. Only the ones turned on here are offered for runs, to every user. A playbook that is not usable here has steps the viewer does not allow (e.g. mergers, own input / output files).' }),
            pbs.length === 0 ? el('p', { class: 'muted', text: 'No predefined playbooks found.' }) :
            table(['Offered', 'Playbook', 'Steps', 'State'], pbs.map((p, i) => el('tr', {}, el('td', {}, boxes[i]), el('td', { text: p.name }), el('td', { text: String(p.steps) }),
                el('td', { class: 'wrap', text: p.usable ? (p.on ? 'offered' : '') : 'not usable here: ' + p.why.replace(/^playbook: /, '') })))),
            el('button', { class: 'primary', type: 'submit', text: 'Save' })));
        nodes.push(auditCard('audit', 'Audit log (admin, all projects)'));
    }
    accountPage(nodes);
    // an update that runs: on (main() stopped the timers of the page before)
    if (versionNode) versionNode.poll();
}

// the sign-in of the user at Palo Alto Networks (customer account): user name + password (kept encrypted if wanted, never
// shown again), then the second factor - a code by email or of the authenticator app - entered here. The session is
// kept (encrypted) and used by the Threat Vault website (PANW data); it is never shown
// onDone: after sign-in / sign-out (default: the Account page again; the Threat Vault website tab: that tab)
async function panwSsoCard(onDone, appWanted) {
    const done = onDone || (() => showAccount());
    const s = await api('GET', 'panw-sso');
    // the application the sign-in is for (each asks for it on its own): Threat Vault website, support portal
    const app = el('select', {}, (s.apps || [{ id: 'threat-vault', title: 'Threat Vault website' }]).map(a => el('option', { value: a.id, text: a.title, selected: a.id === (appWanted || 'threat-vault') })));
    const card = el('div', { class: 'card', id: 'panw-sso-card' });
    const refused = (s.hosts || []).filter(h => h.refused);
    const user = el('input', { autocomplete: 'off', value: s.user || '', size: 30 });
    const pw = el('input', { type: 'password', autocomplete: 'new-password', size: 24, placeholder: s.user ? 'empty: the kept password' : '' });
    const save = el('input', { type: 'checkbox', checked: true });
    const stepBox = el('div', {});
    const after = async (r) => {
        pw.value = '';
        if (r.step === 'done') { message('signed in at Palo Alto Networks'); await done(); return; }
        showStep(r);
    };
    function showStep(r) {
        if (r.step === 'select') {
            const pick = el('select', {}, r.options.map(o => el('option', { value: o.id, text: o.label })));
            stepBox.replaceChildren(el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => after(await api('POST', 'panw-sso/select', { id: pick.value }))); } },
                field('Second factor', pick), el('button', { class: 'primary', type: 'submit', text: 'Send / use' })));
            return;
        }
        if (r.step === 'code') {
            const code = el('input', { autocomplete: 'one-time-code', inputmode: 'numeric', size: 12, maxlength: 12, required: true });
            stepBox.replaceChildren(el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => { const c = code.value; code.value = ''; await after(await api('POST', 'panw-sso/code', { code: c })); }); } },
                field('Code - ' + (r.label || 'second factor'), code), el('button', { class: 'primary', type: 'submit', text: 'Confirm' })));
            code.focus();
        }
    }
    card.append(...[el('h2', { text: 'Palo Alto Networks sign-in' }),
        el('p', { class: 'muted', text: 'Your customer account at Palo Alto Networks (sso.paloaltonetworks.com) for the pages that need it - the Threat Vault website and the support portal (assets, members) in PANW data; each asks for the sign-in of its own. '
            + 'User name and password are kept encrypted for you only (if you want) and never shown again; the second factor (a code by email or of your authenticator app) you enter here each time the sign-in asks for it.' }),
        el('p', {}, 'State: ', el('strong', { text: s.session ? 'signed in (session kept)' : 'not signed in' }), s.user ? ' - user name kept: ' + s.user : ''),
        refused.length ? el('p', { class: 'muted', text: 'Not possible now: ' + refused.map(h => h.refused).join('; ') }) : null,
        el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => after(await api('POST', 'panw-sso', Object.assign({ app: app.value },
            pw.value === '' && s.user && user.value === s.user ? {} : { user: user.value.trim(), password: pw.value, save: save.checked })))); } },
            field('Sign in for', app), field('User name (email)', user), field('Password', pw), el('label', {}, save, ' keep user name and password'),
            el('button', { class: 'primary', type: 'submit', disabled: refused.length > 0, text: 'Sign in' })),
        stepBox,
        el('div', { class: 'row' },
            s.session ? el('button', { type: 'button', text: 'Sign out (forget the session)', onclick: () => run(async () => { await api('DELETE', 'panw-sso'); await done(); }) }) : null,
            s.user ? el('button', { class: 'danger', type: 'button', text: 'Forget user name and password', onclick: () => run(async () => {
                if (!(await ask('Forget user name, password and session of the Palo Alto Networks sign-in?'))) return;
                await api('DELETE', 'panw-sso?all=1'); await done();
            }) }) : null)].filter(Boolean));
    if (s.pending) showStep(s.pending);
    return card;
}
