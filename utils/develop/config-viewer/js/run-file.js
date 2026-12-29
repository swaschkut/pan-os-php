/*
 * pan-os-php config viewer - browser part, a result file of a run shown in the page (a tab of its own, opened from
 * the list of runs: #p=<project>&run=<run>&file=<name>[&q=<search>]) instead of download + text editor - with a search
 * that marks what it finds, steps from match to match and can show only the matching lines (with context).
 * Part of app.js in a file of its own: declarations only - nothing runs when the file is loaded.
 */
'use strict';

// result files that are text: shown in the page; XML also as a tree. An HTML file (exportToExcel, exportSPtoHTML, …)
// is shown in a frame with a sandbox (api.php …/view/<file>: an origin of its own - no cookies, no API, no access to
// the viewer, no network) - never as a page of the viewer. Everything else (archives, …) stays a download.
const RUN_FILE_TEXT = /(^|\/)[^/.]+$|\.(log|txt|xml|json|csv|set|md|ya?ml|conf|cfg)$/i;
const RUN_FILE_HTML = /\.html?$/i;
// levels of an XML file that open and close in the tree; below: the XML of the element as text
const RUN_FILE_TREE_LEVELS = 10;
// "open to level n" opens at most this many elements at once (a large configuration has tens of thousands at level 6 / 7);
// the rest stays closed and opens by a click
const RUN_FILE_TREE_OPEN_MAX = 3000;
// children of an element drawn at once in the tree (more: a button for the next ones)
const RUN_FILE_TREE_CHUNK = 500;
// more than this is not put into the page (the browser gets slow) - download it
const RUN_FILE_VIEW_MAX = 30 * 1048576;
// from this size a result file is also offered as a zip (list of runs, page of the file)
const RUN_FILE_ZIP_FROM = 10 * 1048576;

function runFileIsText(name) { return RUN_FILE_TEXT.test(name); }
// shown in a tab of its own: text, XML and HTML
function runFileViewable(name) { return RUN_FILE_TEXT.test(name) || RUN_FILE_HTML.test(name); }

// an XML document as a tree: the first RUN_FILE_TREE_LEVELS levels open and close (drawn when opened - a large
// configuration has thousands of entries), an element of one value in one line, deeper levels as XML text
function runFileXmlTree(doc) {
    const ser = new XMLSerializer();
    const tag = n => {
        const name = n.getAttribute('name');
        const more = [...n.attributes].filter(a => a.name !== 'name').map(a => ' ' + a.name + '="' + a.value + '"').join('');
        return el('span', { class: 'xtag' }, '<' + n.nodeName, name !== null ? el('span', {}, ' name="', el('b', { text: name }), '"') : null, more + '>');
    };
    const node = (n, depth) => {
        const kids = [...n.children];
        if (!kids.length) {
            const v = n.textContent.trim();
            return el('div', { class: 'xleaf' }, tag(n), v ? el('span', { class: 'xval', text: v }) : null);
        }
        const d = el('details', { class: 'xnode' }, el('summary', {}, tag(n), el('span', { class: 'muted', text: ' ' + kids.length + (kids.length === 1 ? ' element' : ' elements') })));
        d.fill = () => {
            if (d.filled) return;
            d.filled = true;
            if (depth + 1 >= RUN_FILE_TREE_LEVELS) {
                const x = ser.serializeToString(n);
                d.append(el('pre', { class: 'xtext', text: x.length > 2097152 ? x.slice(0, 2097152) + '\n… (cut - the text view has all)' : x }));
                return;
            }
            const box = el('div', { class: 'xkids' });
            let i = 0;
            const more = () => {
                const part = kids.slice(i, i + RUN_FILE_TREE_CHUNK).map(k => node(k, depth + 1));
                i += part.length;
                box.lastChild && box.lastChild.classList && box.lastChild.classList.contains('xmore') && box.lastChild.remove();
                box.append(...part);
                if (i < kids.length) box.append(el('button', { type: 'button', class: 'small xmore', text: 'next ' + Math.min(RUN_FILE_TREE_CHUNK, kids.length - i) + ' of ' + (kids.length - i) + ' more', onclick: more }));
            };
            more();
            d.append(box);
        };
        d.depth = depth;
        d.addEventListener('toggle', () => { if (d.open) d.fill(); });
        return d;
    };
    const root = el('div', { class: 'xmltree' }, node(doc.documentElement, 0));
    // open the tree down to a level (1: only the root element), close everything below it. Level by level (the upper
    // levels first), at most RUN_FILE_TREE_OPEN_MAX elements; returns false when it stopped there
    root.openTo = level => {
        const first = root.firstChild;
        if (first.tagName !== 'DETAILS') return true;
        for (const k of first.querySelectorAll('details.xnode[open]')) if (k.depth >= level) k.open = false;
        let row = [first], opened = 0, all = true;
        while (row.length) {
            const next = [];
            for (const d of row) {
                if (d.depth >= level) { d.open = false; continue; }
                if (opened >= RUN_FILE_TREE_OPEN_MAX) { all = false; d.open = false; continue; }
                d.fill();
                d.open = true;
                opened++;
                next.push(...d.querySelectorAll(':scope > .xkids > details.xnode'));
            }
            row = next;
        }
        return all;
    };
    return root;
}

// the address that opens a result file in a tab of its own (q: a search to start with)
function runFileLink(pid, jid, name, q) {
    return location.pathname + '#' + new URLSearchParams(Object.assign({ p: pid, run: jid, file: name }, q ? { q: q } : {})).toString();
}

// searches of a log: what is looked for most (regular expressions)
const RUN_FILE_PRESETS = [
    ['Errors & warnings', 'ERROR|WARNING|Died on|Fatal|unsupported|FinalResult|exit code'],
    ['Playbook steps', '^\\[ pan-os-php '],
    ['XPath (diff)', '^XPATH: ']];
// marks put into the page at most (the count goes on) - the browser stays fast with a large file
const RUN_FILE_MARKS_MAX = 5000;
// lines shown at most with "only matching lines"
const RUN_FILE_LINES_MAX = 20000;

// ---- raw data for an HTML result: a run type of a plug-in declares exports (plugin.php 'exports': name => type, title,
// …), its page shows a button per name next to the data. The page stays in its sandbox: it can only send one of these
// names (postMessage) - no type, filter or path. The viewer starts the export ("Export as file", read only) on the
// version the run ran on and answers with the state; "open" shows the file in a tab of the viewer.
//   page -> viewer  { panosphp: 'run-file', do: 'hello' | 'export' | 'open', key: <name> }
//   viewer -> page  { panosphp: 'run-file', exports: { <name>: { title, state: '' | running | done | failed } } }
const RUN_FILE_EXPORT_POLL = 3000;
// the started export of a declared query (the meta of the run of type export)
function runFileSameExport(x, q) {
    const kind = k => (x && x[k]) || 'any', want = k => q[k] || 'any';
    return !!x && x.type === q.type && String(x.action).toLowerCase() === q.action.toLowerCase() && !x.filter
        && kind('location') === want('location') && (x.template || '') === (q.template || '')
        && ['ruletype', 'securityprofiletype', 'devicetype'].every(k => kind(k) === want(k))
        && (((x.args || {}).additionalFields || '*NONE*') === (((q.args || {}).additionalFields || []).join('|') || '*NONE*'));
}
// a picture the page made (a diagram as JPG): the sandbox may not download, the viewer saves it - only a JPEG, only for a
// click in the page (the browser passes it on)
//   page -> viewer  { panosphp: 'run-file', do: 'save', name: <file name>, data: 'data:image/jpeg;base64,…' }
//   viewer -> page  { panosphp: 'run-file', save: true }  the answer to 'hello': this viewer can save
const RUN_FILE_SAVE_MAX = 30 * 1048576;
function runFileSave(frame) {
    const onMessage = ev => {
        const m = ev.data;
        if (!frame.contentWindow || ev.source !== frame.contentWindow || !m || m.panosphp !== 'run-file') return;
        if (m.do === 'hello') { frame.contentWindow.postMessage({ panosphp: 'run-file', save: true }, '*'); return; }
        if (m.do !== 'save' || typeof m.data !== 'string' || m.data.length > RUN_FILE_SAVE_MAX || (navigator.userActivation && !navigator.userActivation.isActive)) return;
        const pic = /^data:image\/jpeg;base64,(\/9j\/[A-Za-z0-9+/]+={0,2})$/.exec(m.data);
        if (!pic) return;
        const bytes = Uint8Array.from(atob(pic[1]), ch => ch.charCodeAt(0));
        const name = String(m.name || '').replace(/\.jpe?g$/i, '').replace(/[^A-Za-z0-9_-]+/g, '_').slice(0, 120) || 'picture';
        const url = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
        const a = el('a', { href: url, download: name + '.jpg' });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
    };
    window.addEventListener('message', onMessage);
}
async function runFileSourceData(p, r, base, frame, head) {
    const plug = (state.meta.plugins || {}).runs || {};
    const declared = Object.prototype.hasOwnProperty.call(plug, r.type) ? plug[r.type].exports || {} : {};
    const names = Object.keys(declared);
    if (!names.length || !r.cid) return;
    // the exports there are already; no right to see them (access limited to types / locations): no buttons
    let list;
    try { list = (await api('GET', base + '/exports?cid=' + encodeURIComponent(r.cid))).exports || []; } catch (e) { return; }
    const open = ['waiting', 'queued', 'running'];
    const jobs = {};
    // the newest export of a name (the list is newest first) - a failed one is started again by the next click
    const take = () => names.forEach(n => {
        const x = list.find(e => runFileSameExport(e.export, declared[n].query));
        if (x) jobs[n] = x;
    });
    take();
    const links = el('span', { class: 'muted' });
    head.append(el('div', { class: 'row' }, links));
    const stateOf = n => !jobs[n] ? '' : open.includes(jobs[n].state) ? 'running' : jobs[n].state === 'done' ? 'done' : 'failed';
    const fileOf = n => { const x = jobs[n]; return x && x.export && (x.files || []).some(f => f.name === x.export.file) ? x.export.file : null; };
    let talks = false, timer = null;
    const tell = () => {
        const out = {};
        names.forEach(n => { out[n] = { title: declared[n].title, state: stateOf(n) }; });
        // the sandbox has no origin to name; the message holds titles and states only
        if (talks && frame.contentWindow) frame.contentWindow.postMessage({ panosphp: 'run-file', exports: out }, '*');
        const done = names.filter(n => stateOf(n) === 'done' && fileOf(n));
        links.replaceChildren(...(done.length ? ['Source data: ', ...done.flatMap((n, i) => [i ? ', ' : '',
            el('a', { href: runFileLink(p.pid, jobs[n].jid, fileOf(n)), target: '_blank', rel: 'noopener', text: declared[n].title })])] : []));
    };
    const poll = () => {
        if (timer || !names.some(n => stateOf(n) === 'running')) return;
        timer = setTimeout(async () => {
            timer = null;
            if (!frame.isConnected) return;
            try { list = (await api('GET', base + '/exports?cid=' + encodeURIComponent(r.cid))).exports || []; take(); } catch (e) { /* the next round */ }
            tell();
            poll();
        }, RUN_FILE_EXPORT_POLL);
    };
    const busy = new Set();
    const onMessage = ev => {
        if (!frame.isConnected && talks) { window.removeEventListener('message', onMessage); return; }
        const m = ev.data;
        if (ev.source !== frame.contentWindow || !m || m.panosphp !== 'run-file') return;
        if (m.do === 'hello') { talks = true; tell(); poll(); return; }
        if (typeof m.key !== 'string' || !names.includes(m.key)) return;
        if (m.do === 'export' && !busy.has(m.key) && !['running', 'done'].includes(stateOf(m.key))) {
            busy.add(m.key);
            run(async () => {
                try {
                    const j = await api('POST', base + '/configs/' + encodeURIComponent(r.cid) + '/export/runs', declared[m.key].query);
                    jobs[m.key] = { jid: j.jid, state: j.state || 'queued' };
                } catch (e) {
                    jobs[m.key] = { state: 'failed' };
                    throw e;
                } finally {
                    busy.delete(m.key);
                    tell();
                    poll();
                }
            });
        }
        // only for a click in the page (the browser passes it on to the viewer) - never a tab by itself
        if (m.do === 'open' && fileOf(m.key) && (!navigator.userActivation || navigator.userActivation.isActive))
            window.open(runFileLink(p.pid, jobs[m.key].jid, fileOf(m.key)), '_blank', 'noopener');
    };
    window.addEventListener('message', onMessage);
}

async function showRunFile(pid, jid, name, q0) {
    const base = 'projects/' + encodeURIComponent(pid);
    const p = await api('GET', base);
    const r = await api('GET', base + '/runs/' + encodeURIComponent(jid));
    const f = (r.files || []).find(x => x.name === name);
    if (!f) throw new Error('the run has no file "' + name + '" (any more)');
    const url = API + '/' + base + '/runs/' + r.jid + '/files/' + f.name.split('/').map(encodeURIComponent).join('/');
    document.title = f.name + ' - ' + p.name;
    const head = el('div', { class: 'card' },
        el('h2', { text: f.name }),
        el('p', { class: 'muted', text: 'Project ' + p.name + ' - run ' + r.type + (r.image ? ' (image ' + r.image + ')' : '') + ' of ' + fmtTime(r.created) + ' - ' + fmtSize(f.size) }));
    const main = document.getElementById('main');
    if (RUN_FILE_HTML.test(f.name) && f.size <= RUN_FILE_VIEW_MAX) {
        // the HTML file in a frame with a sandbox: its scripts run, but it reaches nothing of the viewer and no network
        const view = API + '/' + base + '/runs/' + r.jid + '/view/' + f.name.split('/').map(encodeURIComponent).join('/');
        head.append(el('div', { class: 'row' }, el('a', { href: url, text: 'Download' }),
            el('span', { class: 'muted', text: 'shown in a sandbox: its scripts run, links to other pages and the network do not' })));
        const frame = el('iframe', { src: view, sandbox: 'allow-scripts', title: f.name, class: 'htmlframe' });
        runFileSave(frame);
        await runFileSourceData(p, r, base, frame, head);
        main.replaceChildren(head, frame);
        return;
    }
    if (!runFileIsText(f.name) || f.size > RUN_FILE_VIEW_MAX) {
        head.append(el('p', { text: !runFileViewable(f.name) ? 'This kind of file is not shown in the page.' : 'The file is too large to show it in the page.' }),
            el('p', {}, el('a', { href: url, text: 'Download ' + f.name }),
                // a large file: also as a zip - a fraction of the size (an HTML / XML / JSON export: about a tenth)
                f.size > RUN_FILE_ZIP_FROM ? [' ', el('a', { class: 'button', href: url + '?zip=1', text: 'Download as zip', title: f.name + '.zip - the same file, compressed' })] : null));
        main.replaceChildren(head);
        return;
    }
    await runFileText(head, url, f.name, q0);
}

// a configuration version of a project in a tab of its own: #p=<project>&version=<cid> - the XML with the search, and
// as a tree (the same view as a result file of a run). Not for a member limited to types / locations (no download)
function versionFileLink(pid, cid) {
    return location.pathname + '#' + new URLSearchParams({ p: pid, version: cid }).toString();
}
async function showVersionFile(pid, cid, q0) {
    const base = 'projects/' + encodeURIComponent(pid);
    const p = await api('GET', base);
    const c = ((await api('GET', base + '/configs')).configs || []).find(x => x.cid === cid);
    if (!c) throw new Error('this version does not exist any more');
    const url = API + '/' + base + '/configs/' + encodeURIComponent(c.cid) + '/download';
    document.title = c.name + ' - ' + p.name;
    const head = el('div', { class: 'card' },
        el('h2', { text: c.name }),
        el('p', { class: 'muted', text: 'Project ' + p.name + ' - version of ' + fmtTime(c.created) + (c.created_by ? ' by ' + c.created_by : '') + ' - ' + fmtSize(c.size) + (c.note ? ' - ' + c.note : '') }));
    if (c.size > RUN_FILE_VIEW_MAX) {
        head.append(el('p', { text: 'The configuration is too large to show it in the page.' }), el('p', {}, el('a', { href: url, text: 'Download ' + c.name })));
        document.getElementById('main').replaceChildren(head);
        return;
    }
    // the name decides the view: a version is XML (its name may lack .xml)
    await runFileText(head, url, /\.xml$/i.test(c.name) ? c.name : c.name + '.xml', q0);
}

// a text file in the page: line numbers, search, presets of a log; XML also as a tree
async function runFileText(head, url, name, q0) {
    const f = { name };
    const main = document.getElementById('main');
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('the file could not be read (' + res.status + ')');
    const text = (await res.text()).replace(/\r\n?/g, '\n');
    const all = text.endsWith('\n') ? text.slice(0, -1).split('\n') : text.split('\n');
    const lines = text === '' ? 0 : all.length;
    // line numbers and text: two columns of one scrolling area (as text - nothing of the file becomes markup)
    const numbers = el('pre', { class: 'filenumbers', 'aria-hidden': 'true' });
    const body = el('pre', { class: 'filetext' });
    const view = el('div', { class: 'fileview' }, numbers, body);
    const wrap = el('input', { type: 'checkbox' });
    wrap.addEventListener('change', () => { view.classList.toggle('wrap', wrap.checked); numbers.hidden = wrap.checked; });

    // ---- search: text or regular expression, marked in the text; "only matching lines" with context lines
    const q = el('input', { type: 'search', placeholder: 'search', value: q0 || '', 'aria-label': 'search', style: 'min-width: 22em' });
    const isRe = el('input', { type: 'checkbox' }); isRe.checked = !!q0;
    const isCase = el('input', { type: 'checkbox' });
    const only = el('input', { type: 'checkbox' });
    const ctx = el('select', { title: 'lines before and after a matching line' }, [0, 2, 5, 20].map(n => el('option', { value: n, text: n + ' lines context' })));
    const info = el('span', { class: 'muted' });
    let marks = [], cur = -1;
    const go = step => {
        if (!marks.length) return;
        if (cur >= 0) marks[cur].classList.remove('current');
        cur = (cur + step + marks.length) % marks.length;
        marks[cur].classList.add('current');
        marks[cur].scrollIntoView({ block: 'center', inline: 'nearest' });
        info.textContent = info.dataset.base + ' - ' + (cur + 1) + ' of ' + marks.length + (marks.length >= RUN_FILE_MARKS_MAX ? '+' : '');
    };
    const regex = () => {
        if (q.value === '') return null;
        const src = isRe.checked ? q.value : q.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return new RegExp(src, 'gm' + (isCase.checked ? '' : 'i'));
    };
    // a piece of text with the matches marked (n: marks still allowed); returns [nodes, matches]
    const marked = (t, re, room) => {
        const out = []; let i = 0, m, count = 0;
        re.lastIndex = 0;
        while ((m = re.exec(t)) !== null) {
            if (m[0] === '') { re.lastIndex++; continue; }
            count++;
            if (count <= room) { out.push(t.slice(i, m.index), el('mark', { text: m[0] })); i = m.index + m[0].length; }
        }
        out.push(t.slice(i));
        return [out, count];
    };
    function draw() {
        let re;
        try { re = regex(); } catch (e) { info.textContent = 'not a regular expression: ' + e.message; return; }
        marks = []; cur = -1;
        if (!re) {
            numbers.textContent = Array.from({ length: lines }, (x, i) => i + 1).join('\n');
            body.textContent = text;
            info.dataset.base = info.textContent = lines + (lines === 1 ? ' line' : ' lines');
            return;
        }
        if (!only.checked) {
            // the whole file, the matches marked
            const [nodes, count] = marked(text, re, RUN_FILE_MARKS_MAX);
            numbers.textContent = Array.from({ length: lines }, (x, i) => i + 1).join('\n');
            body.replaceChildren(...nodes);
            info.dataset.base = count + (count === 1 ? ' match' : ' matches') + (count > RUN_FILE_MARKS_MAX ? ' (the first ' + RUN_FILE_MARKS_MAX + ' marked)' : '');
        } else {
            // only the matching lines (and their context), with the numbers of the file; "…" where lines are left out
            const one = new RegExp(re.source, re.flags.replace('g', ''));
            const n = +ctx.value, keep = new Uint8Array(lines);
            let hits = 0;
            for (let i = 0; i < lines; i++) if (one.test(all[i])) { hits++; for (let k = Math.max(0, i - n); k <= Math.min(lines - 1, i + n); k++) keep[k] = 1; }
            const nums = [], nodes = [];
            let shown = 0, room = RUN_FILE_MARKS_MAX, last = -2;
            for (let i = 0; i < lines && shown < RUN_FILE_LINES_MAX; i++) {
                if (!keep[i]) continue;
                if (last !== i - 1 && last !== -2) { nums.push('…'); nodes.push('…\n'); }
                const [ln, c] = marked(all[i], re, room);
                room -= Math.min(room, c);
                nums.push(String(i + 1)); nodes.push(...ln, '\n');
                last = i; shown++;
            }
            numbers.textContent = nums.join('\n');
            body.replaceChildren(...nodes);
            info.dataset.base = hits + (hits === 1 ? ' matching line' : ' matching lines') + ' of ' + lines + (shown >= RUN_FILE_LINES_MAX ? ' (the first ' + RUN_FILE_LINES_MAX + ' lines shown)' : '');
        }
        marks = [...body.querySelectorAll('mark')];
        info.textContent = info.dataset.base;
        if (marks.length) go(1);
    }
    let timer = null;
    const later = () => { clearTimeout(timer); timer = setTimeout(draw, 250); };
    q.addEventListener('input', later);
    q.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); clearTimeout(timer); if (marks.length) go(ev.shiftKey ? -1 : 1); else draw(); } });
    for (const x of [isRe, isCase, only, ctx]) x.addEventListener('change', draw);
    const presets = /\.log$/i.test(f.name) ? RUN_FILE_PRESETS.map(([label, src]) => el('button', { type: 'button', text: label, title: src,
        onclick: () => { q.value = src; isRe.checked = true; isCase.checked = false; draw(); } })) : [];
    head.append(el('div', { class: 'row' },
        el('span', { class: 'muted', text: lines + (lines === 1 ? ' line' : ' lines') }),
        el('label', { class: 'check', title: 'long lines are wrapped; the line numbers are hidden then' }, wrap, ' wrap long lines'),
        el('a', { href: url, text: 'Download' })),
        el('div', { class: 'row filesearch' }, q,
            el('button', { type: 'button', text: '↑', title: 'previous match (Shift+Enter)', onclick: () => go(-1) }),
            el('button', { type: 'button', text: '↓', title: 'next match (Enter)', onclick: () => go(1) }),
            el('label', { class: 'check' }, isRe, ' regex'), el('label', { class: 'check' }, isCase, ' match case'),
            el('label', { class: 'check', title: 'only the lines with a match - with their numbers in the file' }, only, ' only matching lines'), ctx, info),
        // (DOM append writes null as text "null" - only a row when there are presets)
        ...(presets.length ? [el('div', { class: 'row presets' }, el('span', { class: 'muted', text: 'Search for:' }), presets)] : []));
    // XML: also as a tree (levels open and close) - the text with the search, or the tree
    if (/\.xml$/i.test(f.name)) {
        const doc = new DOMParser().parseFromString(text, 'application/xml');
        const perr = doc.getElementsByTagName('parsererror');
        const bad = perr.length > 0;
        // why the tree is not offered: the message of the XML parser of the browser (line, column, reason)
        const why = bad ? (perr[0].textContent || '').replace(/This page contains the following errors:|Below is a rendering of the page up to the first error\./g, '').trim() : '';
        let tree = null;
        const textMode = el('button', { type: 'button', class: 'on', text: 'Text' });
        const treeMode = el('button', { type: 'button', text: 'Tree', title: bad ? 'the file is no well-formed XML' : 'the elements as a tree - the first ' + RUN_FILE_TREE_LEVELS + ' levels open and close' });
        const capped = el('span', { class: 'muted', hidden: true, text: 'opened the first ' + RUN_FILE_TREE_OPEN_MAX + ' elements - open the others by a click' });
        const openTo = n => { capped.hidden = tree.openTo(n); };
        treeMode.disabled = bad;
        if (bad) treeMode.title = 'no tree: the browser can not read the file as XML - ' + why;
        const levels = el('span', { class: 'row', hidden: true }, el('span', { class: 'muted', text: 'open to level' }),
            Array.from({ length: RUN_FILE_TREE_LEVELS }, (_, i) => el('button', { type: 'button', class: 'small', text: String(i + 1), onclick: () => openTo(i + 1) })), capped);
        const search = head.querySelector('.filesearch'), presetRow = head.querySelector('.presets');
        const show = asTree => {
            textMode.classList.toggle('on', !asTree); treeMode.classList.toggle('on', asTree);
            if (asTree && !tree) { tree = runFileXmlTree(doc); openTo(2); }
            view.hidden = asTree; levels.hidden = !asTree;
            if (search) search.hidden = asTree;
            if (presetRow) presetRow.hidden = asTree;
            if (tree) tree.hidden = !asTree;
            if (asTree && !tree.isConnected) main.append(tree);
        };
        textMode.addEventListener('click', () => show(false));
        treeMode.addEventListener('click', () => show(true));
        head.append(el('div', { class: 'row' }, el('span', { class: 'tabs' }, textMode, treeMode), levels,
            bad ? el('span', { class: 'muted', text: 'no tree - the browser can not read the file as XML: ' + why.slice(0, 300) }) : null));
    }
    main.replaceChildren(head, view);
    draw();
}
