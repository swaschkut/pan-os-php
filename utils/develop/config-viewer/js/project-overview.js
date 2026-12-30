/*
 * pan-os-php config viewer - the overview of a project (first tab): the current version, the versions before, "Worth a
 * look" and the latest runs. Part of app.js in a file of its own: declarations only, loaded before app.js.
 */
'use strict';
/** opens a tab of the project page (projectTabs) */
function openProjectTab(id) { const b = document.querySelector('.projecttabs > .tabs [data-tab="' + id + '"]'); if (b) b.click(); }
function runBadge(r) {
    const open = r.state === 'waiting' || r.state === 'queued' || r.state === 'running';
    return el('span', { class: 'badge' + (open ? ' dirty' : r.state === 'done' ? ' ok' : r.state === 'failed' ? ' effover' : ''), text: r.reason === 'memory' ? 'out of memory' : r.state });
}

/**
 * o: { pid, base, configs (newest first), limited, canWrite, merger (the tab is there) }. Gives { cards, start }: start()
 * reads what the cards show, once the page is there
 */
function overviewTab(o) {
    const { pid, base, configs, limited, canWrite } = o;
    const cur = configs[0];
    if (!cur) return { start: () => {}, cards: [el('div', { class: 'card' }, el('h2', { text: 'No configuration yet' }),
        el('p', { class: 'muted', text: canWrite && !limited ? 'Upload the XML of a firewall / Panorama, or import it from the device or SCM tenant.' : 'A member with the permission write uploads or imports one.' }),
        canWrite && !limited ? el('button', { class: 'primary', type: 'button', text: 'Upload or import', onclick: () => openProjectTab('versions') }) : null)] };

    // ---- the latest runs
    const runsBody = el('div', {}, el('p', { class: 'muted', text: 'loading …' }));
    let openRuns = false;
    async function drawRuns() {
        const runs = (await api('GET', base + '/runs')).runs;
        openRuns = runs.some(r => ['waiting', 'queued', 'running'].includes(r.state));
        runsBody.replaceChildren(runs.length === 0 ? el('p', { class: 'muted', text: 'No runs yet.' }) : el('ul', { class: 'ovlist' }, runs.slice(0, 5).map(r => el('li', {},
            el('div', { class: 'ovmain' }, el('div', { text: r.type }), el('div', { class: 'muted', text: [fmtTime(r.finished || r.started || r.created), r.user].filter(x => x).join(', '), title: r.error || null })),
            r.type === 'diff' && r.state === 'done' ? el('a', { href: diffViewLink(pid, r.jid), target: '_blank', rel: 'noopener', text: 'Diff view ↗', title: 'the differences by object, in a new tab' }) : null,
            runBadge(r)))));
    }
    const runsCard = limited ? null : el('div', { class: 'card' }, el('div', { class: 'ovhead' }, el('h2', { text: 'Latest runs' }),
        el('button', { type: 'button', class: 'small', text: 'All runs', onclick: () => openProjectTab('runs') })), runsBody);

    // ---- the current version
    const before = configs[1];
    const current = el('div', { class: 'card ovcurrent' }, el('div', { class: 'muted', text: 'Current version' }), el('h2', { text: cur.name }),
        el('p', {}, 'Saved ' + fmtTime(cur.created) + (cur.created_by ? ' by ' + cur.created_by : '') + ', ' + fmtSize(cur.size)),
        cur.note ? el('p', { class: 'muted ovnote', text: cur.note, title: cur.note }) : null,
        el('div', { class: 'row' }, el('button', { class: 'primary', type: 'button', text: 'Open', onclick: () => run(() => showViewer(cur)) }),
            before && canWrite && !limited ? el('button', { type: 'button', text: 'Compare with the version before', title: 'a diff run: ' + before.name + ' (' + fmtTime(before.created) + ') → this version, with set commands',
                onclick: (ev) => run(async () => {
                    ev.target.disabled = true;
                    try { await api('POST', base + '/configs/' + before.cid + '/diff/runs', { other: cur.cid, setcommands: true }); } catch (e) { ev.target.disabled = false; throw e; }
                    message('diff queued - "Diff view" appears under Latest runs when it is done');
                    await drawRuns();
                }) }) : null,
            limited ? null : el('a', { class: 'button', href: API + '/' + base + '/configs/' + cur.cid + '/download', text: 'Download' })));

    // ---- the versions before
    const SHOWN = 5;
    const versions = configs.length < 2 ? null : el('div', { class: 'card' }, el('div', { class: 'ovhead' }, el('h2', { text: 'Versions' }),
        el('button', { type: 'button', class: 'small', text: configs.length > SHOWN ? 'All ' + configs.length + ' versions' : 'Manage versions', onclick: () => openProjectTab('versions') })),
        el('ul', { class: 'ovlist' }, configs.slice(0, SHOWN).map(c => el('li', {},
            el('div', { class: 'ovmain' }, el('div', { text: c.name }), el('div', { class: 'muted ovnote', text: c.note, title: c.note })),
            el('span', { class: 'muted', text: fmtTime(c.created) }),
            el('button', { type: 'button', class: 'small', text: 'Open', onclick: () => run(() => showViewer(c)) })))));

    // ---- worth a look (GET …/findings): each line opens its list
    const lookBody = el('div', {}, el('p', { class: 'muted', text: 'checking the current version …' }));
    async function drawLook(check) {
        if (check) lookBody.replaceChildren(el('p', { class: 'muted', text: 'loading and checking the current version …' }));
        let r;
        try { r = await api('GET', base + '/configs/' + cur.cid + '/findings' + (check ? '?check=1' : '')); }
        catch (e) { lookBody.replaceChildren(el('p', { class: 'error', text: e.message }), el('button', { type: 'button', text: 'Try again', onclick: () => run(() => drawLook(true)) })); return; }
        if (r.state !== 'checked') {
            lookBody.replaceChildren(el('p', { class: 'muted', text: 'This version has ' + fmtSize(r.size) + ' - loading it takes a while, so it is checked only when you want it.' }),
                el('button', { type: 'button', text: 'Check now', onclick: () => run(() => drawLook(true)) }));
            return;
        }
        const show = f => run(() => showViewer(cur, { type: f.type, ruletype: f.ruletype, entry: f.entry, filter: f.filter, keepBase: true }));
        // what there is first (in the order of the server), then what is fine
        const list = [...r.findings.filter(f => f.count !== 0), ...r.findings.filter(f => f.count === 0)];
        lookBody.replaceChildren(el('ul', { class: 'ovlist' }, list.map(f => el('li', { class: f.count === 0 ? 'ovfine' : '' },
            f.count ? el('button', { type: 'button', class: 'link ovmain', text: f.label, title: 'open the list - pan-os-php filter: ' + f.filter, onclick: () => show(f) }) : el('span', { class: 'ovmain', text: f.label }),
            el('span', { class: 'ovcount', text: f.count === null ? '?' : f.count.toLocaleString('en-US'), title: f.count === null ? 'could not be counted' : null }))),
            o.merger ? el('li', {}, el('span', { class: 'ovmain', text: 'Duplicate objects' }), el('button', { type: 'button', class: 'small', text: 'Config merger', onclick: () => openProjectTab('merger') })) : null),
            el('p', { class: 'muted', text: 'Checked ' + fmtTime(r.checked) + (r.unsaved ? ', with the unsaved changes of this version' : '') + '. Hints, not a rating: a line can be right on purpose.' }));
    }
    const look = el('div', { class: 'card' }, el('h2', { text: 'Worth a look' }), lookBody);

    return {
        cards: [el('div', { class: 'overview' }, el('div', {}, current, versions), el('div', {}, look, runsCard))],
        start() {
            run(() => drawLook(false));
            if (!runsCard) return;
            run(drawRuns);
            state.timers.push(setInterval(() => { if (openRuns && runsBody.isConnected) drawRuns().catch(() => {}); }, 4000));
        },
    };
}
