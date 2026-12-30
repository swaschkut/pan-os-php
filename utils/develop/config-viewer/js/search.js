/*
 * pan-os-php config viewer - the search over everything (Ctrl+K / Cmd+K, button in the bar on the left): areas, projects, the
 * tabs of a project, the menu of an opened version and its objects (GET .../search). Part of app.js in a file of its own:
 * declarations only, loaded before app.js.
 */
'use strict';
function searchKey(ev) {
    if (ev.key.toLowerCase() !== 'k' || !(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return;
    // not on the login page and not in the SSH console (Ctrl+K belongs to the terminal)
    if (document.getElementById('nav').hidden || (ev.target.closest && ev.target.closest('.ssh-term'))) return;
    ev.preventDefault();
    showSearch();
}
/** the text of a hit with the searched part marked */
function searchMark(text, q) {
    const i = q ? text.toLowerCase().indexOf(q.toLowerCase()) : -1;
    return i < 0 ? [text] : [text.slice(0, i), el('mark', { text: text.slice(i, i + q.length) }), text.slice(i + q.length)];
}
function showSearch() {
    const open = document.querySelector('.searchwin input');
    if (open) { open.focus(); return; }
    const before = document.activeElement;
    // the opened version (showViewer): its menu and how to open one of its objects
    const v = state.viewerJump && state.viewerJump.alive() ? state.viewerJump : null;
    const input = el('input', { type: 'text', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'searchlist', 'aria-autocomplete': 'list', autocomplete: 'off', spellcheck: false, maxlength: 100,
        'aria-label': 'search', placeholder: v ? 'name, IP address, port, description, page …' : 'project, page …' });
    const list = el('div', { id: 'searchlist', class: 'searchlist', role: 'listbox', 'aria-label': 'results' });
    const note = el('p', { class: 'muted searchnote', role: 'status' });
    const box = el('div', { class: 'objwin searchwin', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'search' }, input, list, note);
    const overlay = el('div', { class: 'objoverlay', onclick: ev => { if (ev.target === overlay) close(); } }, box);
    let hits = [], sel = 0, objects = [], projects = [], timer = null, asked = 0;
    function close() { clearTimeout(timer); asked++; overlay.remove(); if (before && before.isConnected) before.focus(); }
    function go(h) { close(); run(h.open); }

    const areas = [['Projects', showProjects], ['PANW data', () => showPanwData()], ['SSH', () => showSsh()], ['Account', () => showAccount()]]
        .map(([t, open]) => ({ group: 'Go to', text: t, hint: 'page', open }));
    const account = accountSections().map(([id, t]) => ({ group: 'Go to', text: t, hint: 'Account', open: () => showAccount(id) }));
    // the tabs of the project page, the entries of the menu of a version
    const tabs = [...document.querySelectorAll('.projecttabs > .tabs button')].map(b => ({ group: 'Go to', text: b.textContent, hint: 'tab of this project', open: async () => b.click() }));
    const menu = v ? v.entries().map(e => ({ group: 'Go to', text: e.label, hint: e.section + (e.count === null ? '' : ', ' + e.count.toLocaleString('en-US')), open: e.open })) : [];

    function draw() {
        const q = input.value.trim(), w = q.toLowerCase();
        const has = h => h.text.toLowerCase().includes(w);
        const pages = [...menu, ...tabs, ...areas, ...account].filter(has), pr = projects.filter(has);
        // without a text: where one can go; with one: the objects first
        hits = w === '' ? [...pr.slice(0, 6), ...(v ? [] : tabs), ...areas] : [...objects, ...pages.slice(0, 6), ...pr.slice(0, 6)];
        sel = Math.min(sel, Math.max(0, hits.length - 1));
        let group = null;
        list.replaceChildren(...hits.flatMap((h, i) => {
            const row = el('div', { id: 'searchhit' + i, role: 'option', 'aria-selected': i === sel ? 'true' : 'false', class: 'searchhit' + (i === sel ? ' on' : ''),
                onmousemove: () => { if (sel !== i) { sel = i; mark(); } }, onclick: () => go(h) },
                el('span', { class: 'ovmain' }, el('span', {}, ...searchMark(h.text, q)), h.sub ? el('span', { class: 'muted' }, '  ', ...searchMark(h.sub, q)) : null),
                el('span', { class: 'muted', text: h.hint }));
            const head = h.group !== group ? el('div', { class: 'vsechead', role: 'presentation', text: h.group }) : null;
            group = h.group;
            return head ? [head, row] : [row];
        }));
        mark();
    }
    function mark() {
        list.querySelectorAll('.searchhit').forEach((x, i) => { x.classList.toggle('on', i === sel); x.setAttribute('aria-selected', i === sel ? 'true' : 'false'); });
        const cur = document.getElementById('searchhit' + sel);
        if (cur) { input.setAttribute('aria-activedescendant', cur.id); cur.scrollIntoView({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
    }
    function askServer() {
        clearTimeout(timer);
        const q = input.value.trim(), no = ++asked;
        if (!v || q.length < 2) { objects = []; note.textContent = v ? 'The objects of this version: from two characters on.' : 'Open a version to search its objects as well.'; return; }
        note.textContent = 'searching …';
        timer = setTimeout(async () => {
            let r;
            try { r = await v.search(q); } catch (e) { if (no === asked) { objects = []; note.textContent = e.message; draw(); } return; }
            if (no !== asked) return;
            objects = r.rows.map(o => ({ group: 'Objects', text: o.name, sub: o.value || o.description || (o.profile ? 'profile ' + o.profile : ''), hint: v.what(o) + ', ' + (o.template ? 'template ' + o.template : v.locationLabel(o.location || '')), open: () => v.open(o) }));
            note.textContent = r.total === 0 ? 'No object of this version has "' + q + '".' : r.total > r.rows.length ? 'The first ' + r.rows.length + ' of ' + r.total.toLocaleString('en-US') + ' objects - type more to narrow it down.' : r.total + (r.total === 1 ? ' object' : ' objects');
            sel = 0;
            draw();
        }, 250);
    }
    input.addEventListener('input', () => { sel = 0; askServer(); draw(); });
    box.addEventListener('keydown', ev => {
        if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); close(); }
        else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') { ev.preventDefault(); if (hits.length) { sel = (sel + (ev.key === 'ArrowDown' ? 1 : hits.length - 1)) % hits.length; mark(); } }
        else if (ev.key === 'Enter') { ev.preventDefault(); if (hits[sel]) go(hits[sel]); }
        else if (ev.key === 'Tab') ev.preventDefault();   // the field keeps the focus, the arrow keys choose
    });
    document.body.append(overlay);
    askServer(); draw();
    input.focus();
    api('GET', 'projects').then(r => { projects = r.projects.map(p => ({ group: 'Projects', text: p.name, hint: 'project', open: () => showProject(p.pid) })); if (box.isConnected) draw(); }).catch(() => {});
}
