/*
 * pan-os-php config viewer - browser part, the tab "SSH" (#page=ssh&sid=<session>): an SSH console on a firewall /
 * Panorama (docs/14-ssh-console.md, lib/ViewerAppSsh.php). Every key goes as it is to the CLI of the device (Tab, ?,
 * Ctrl-C, arrows, configure mode, the pager) - the device completes and answers; this page only shows the terminal.
 * Connect with a saved SSH login (key manager, kind ssh) or host / user / password typed in (saved for you after a
 * successful login). A session keeps running when you leave the tab (until it is idle, see the page) - come back to it.
 * The terminal (SshTerm) understands what a PAN-OS CLI sends: text, CR / LF / BS / Tab / BEL and the usual ANSI escape
 * sequences (cursor, erase, insert / delete); colours and other attributes are ignored. No external script.
 */
'use strict';

const SSH_SCROLLBACK = 2000;

// ---------------------------------------------------------------- the terminal (screen + scrollback, VT100 subset)
class SshTerm {
    constructor(cols, rows) {
        this.cols = cols; this.rows = rows;
        this.lines = []; // scrollback (strings)
        this.screen = Array.from({ length: rows }, () => ' '.repeat(cols).split(''));
        this.x = 0; this.y = 0; this.saved = [0, 0]; this.wrapNext = false;
        this.top = 0; this.bottom = rows - 1;
        this.esc = null; // the escape sequence being read
        this.dirty = true;
    }
    blank() { return ' '.repeat(this.cols).split(''); }
    resize(cols, rows) {
        const all = this.screen.map(r => r.join('').replace(/\s+$/, ''));
        this.cols = cols; this.rows = rows;
        // the lines above the cursor that do not fit go to the scrollback
        let cut = Math.max(0, this.y + 1 - rows);
        for (let i = 0; i < cut; i++) this.pushScrollback(all[i]);
        this.screen = Array.from({ length: rows }, (_, i) => { const l = (all[i + cut] || '').slice(0, cols); return (l + ' '.repeat(cols - l.length)).split(''); });
        this.y = Math.min(this.y - cut, rows - 1); this.x = Math.min(this.x, cols - 1);
        this.top = 0; this.bottom = rows - 1; this.wrapNext = false; this.dirty = true;
    }
    pushScrollback(line) { this.lines.push(line); if (this.lines.length > SSH_SCROLLBACK) this.lines.shift(); }
    scrollUp() {
        const gone = this.screen.splice(this.top, 1)[0];
        if (this.top === 0) this.pushScrollback(gone.join('').replace(/\s+$/, ''));
        this.screen.splice(this.bottom, 0, this.blank());
    }
    scrollDown() { this.screen.splice(this.bottom, 1); this.screen.splice(this.top, 0, this.blank()); }
    lineFeed() { if (this.y === this.bottom) this.scrollUp(); else if (this.y < this.rows - 1) this.y++; }
    put(ch) {
        if (this.wrapNext) { this.x = 0; this.lineFeed(); this.wrapNext = false; }
        this.screen[this.y][this.x] = ch;
        if (this.x === this.cols - 1) this.wrapNext = true; else this.x++;
    }
    feed(text) {
        for (const ch of text) {
            if (this.esc !== null) { this.escape(ch); continue; }
            const c = ch.charCodeAt(0);
            if (ch === '\x1b') { this.esc = ''; continue; }
            if (ch === '\r') { this.x = 0; this.wrapNext = false; }
            else if (ch === '\n' || ch === '\x0b' || ch === '\x0c') { this.lineFeed(); this.wrapNext = false; }
            else if (ch === '\b') { if (this.x > 0) this.x--; this.wrapNext = false; }
            else if (ch === '\t') { this.x = Math.min(this.cols - 1, (Math.floor(this.x / 8) + 1) * 8); }
            else if (ch === '\x07') { this.bell = true; }
            else if (c < 32 || c === 127) { /* other control characters: nothing */ }
            else this.put(ch);
        }
        this.dirty = true;
    }
    // ESC sequences: CSI (ESC [ … final), OSC (ESC ] … BEL / ST), charset (ESC ( x), the single ones (7 8 M c D E)
    escape(ch) {
        const s = this.esc + ch;
        if (s === '[' || s === ']' || s === '(' || s === ')' || (s[0] === '[' && !/[@-~]/.test(ch)) || (s[0] === ']' && ch !== '\x07' && !s.endsWith('\x1b\\'))) {
            this.esc = s.length > 200 ? null : s; return;
        }
        this.esc = null;
        if (s[0] === '[') { this.csi(s.slice(1, -1), ch); return; }
        if (s[0] === ']' || s[0] === '(' || s[0] === ')') return;
        if (s === '7') this.saved = [this.x, this.y];
        else if (s === '8') { [this.x, this.y] = this.saved; this.wrapNext = false; }
        else if (s === 'M') { if (this.y === this.top) this.scrollDown(); else if (this.y > 0) this.y--; }
        else if (s === 'D') this.lineFeed();
        else if (s === 'E') { this.x = 0; this.lineFeed(); }
        else if (s === 'c') { this.screen = Array.from({ length: this.rows }, () => this.blank()); this.x = this.y = 0; this.top = 0; this.bottom = this.rows - 1; }
    }
    csi(params, f) {
        const priv = params.startsWith('?');
        const p = (priv ? params.slice(1) : params).split(';').map(v => parseInt(v, 10));
        const n = (i, d) => (isNaN(p[i]) || p[i] === 0 ? d : p[i]);
        const clampY = (v) => Math.max(0, Math.min(this.rows - 1, v));
        const clampX = (v) => Math.max(0, Math.min(this.cols - 1, v));
        this.wrapNext = false;
        const row = this.screen[this.y];
        switch (f) {
            case 'A': this.y = clampY(this.y - n(0, 1)); break;
            case 'B': this.y = clampY(this.y + n(0, 1)); break;
            case 'C': this.x = clampX(this.x + n(0, 1)); break;
            case 'D': this.x = clampX(this.x - n(0, 1)); break;
            case 'E': this.y = clampY(this.y + n(0, 1)); this.x = 0; break;
            case 'F': this.y = clampY(this.y - n(0, 1)); this.x = 0; break;
            case 'G': case '`': this.x = clampX(n(0, 1) - 1); break;
            case 'd': this.y = clampY(n(0, 1) - 1); break;
            case 'H': case 'f': this.y = clampY(n(0, 1) - 1); this.x = clampX(n(1, 1) - 1); break;
            case 'J': {
                const m = isNaN(p[0]) ? 0 : p[0];
                if (m === 0) { for (let x = this.x; x < this.cols; x++) row[x] = ' '; for (let y = this.y + 1; y < this.rows; y++) this.screen[y] = this.blank(); }
                else if (m === 1) { for (let x = 0; x <= this.x; x++) row[x] = ' '; for (let y = 0; y < this.y; y++) this.screen[y] = this.blank(); }
                else this.screen = Array.from({ length: this.rows }, () => this.blank());
                break;
            }
            case 'K': {
                const m = isNaN(p[0]) ? 0 : p[0];
                const [a, b] = m === 0 ? [this.x, this.cols] : m === 1 ? [0, this.x + 1] : [0, this.cols];
                for (let x = a; x < b; x++) row[x] = ' ';
                break;
            }
            case 'P': { const k = Math.min(n(0, 1), this.cols - this.x); row.splice(this.x, k); for (let i = 0; i < k; i++) row.push(' '); break; }
            case '@': { const k = Math.min(n(0, 1), this.cols - this.x); for (let i = 0; i < k; i++) row.splice(this.x, 0, ' '); row.length = this.cols; break; }
            case 'X': { for (let x = this.x; x < Math.min(this.cols, this.x + n(0, 1)); x++) row[x] = ' '; break; }
            case 'L': for (let i = 0; i < n(0, 1); i++) { this.screen.splice(this.bottom, 1); this.screen.splice(this.y, 0, this.blank()); } break;
            case 'M': for (let i = 0; i < n(0, 1); i++) { this.screen.splice(this.y, 1); this.screen.splice(this.bottom, 0, this.blank()); } break;
            case 'S': for (let i = 0; i < n(0, 1); i++) this.scrollUp(); break;
            case 'T': for (let i = 0; i < n(0, 1); i++) this.scrollDown(); break;
            case 'r': this.top = Math.max(0, n(0, 1) - 1); this.bottom = Math.min(this.rows - 1, n(1, this.rows) - 1); if (this.bottom <= this.top) { this.top = 0; this.bottom = this.rows - 1; } this.x = 0; this.y = 0; break;
            case 's': this.saved = [this.x, this.y]; break;
            case 'u': [this.x, this.y] = this.saved; break;
            default: break; // m (colours), h / l (modes), n, c, …: ignored
        }
    }
    // the text of the terminal: the scrollback, then the screen with the cursor (before, cursor character, after)
    text() {
        const scr = this.screen.map(r => r.join(''));
        // the empty lines at the end of the screen below the cursor are not shown
        let last = scr.length - 1;
        while (last > this.y && scr[last].trim() === '') last--;
        const before = this.lines.concat(scr.slice(0, this.y)).map(l => l.replace(/\s+$/, ''));
        const cur = scr[this.y];
        const after = scr.slice(this.y + 1, last + 1).map(l => l.replace(/\s+$/, ''));
        return { before: before.join('\n') + (before.length ? '\n' : '') + cur.slice(0, this.x), cursor: cur[this.x] || ' ',
            after: cur.slice(this.x + 1).replace(/\s+$/, '') + (after.length ? '\n' + after.join('\n') : '') };
    }
}

// the keys of the browser as a terminal sends them (xterm)
function sshKeyBytes(ev) {
    if (ev.metaKey) return null; // Cmd+C / Cmd+V (macOS): the browser copies / pastes
    if (ev.ctrlKey && ev.shiftKey) return null; // Ctrl+Shift+C / V: copy / paste
    const map = { Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b', ArrowUp: '\x1b[A', ArrowDown: '\x1b[B', ArrowRight: '\x1b[C', ArrowLeft: '\x1b[D',
        Home: '\x1b[H', End: '\x1b[F', Delete: '\x1b[3~', Insert: '\x1b[2~', PageUp: '\x1b[5~', PageDown: '\x1b[6~' };
    if (map[ev.key] !== undefined) return ev.shiftKey && ev.key === 'Tab' ? '\x1b[Z' : map[ev.key];
    if (ev.ctrlKey && !ev.altKey && ev.key.length === 1) {
        const k = ev.key.toLowerCase();
        if (k >= 'a' && k <= 'z') return String.fromCharCode(k.charCodeAt(0) - 96);
        if (k === '[') return '\x1b'; if (k === '\\') return '\x1c'; if (k === ']') return '\x1d'; if (k === ' ') return '\x00';
        return null;
    }
    if (ev.key.length === 1) return ev.key;
    return null;
}

// ---------------------------------------------------------------- the tab
async function showSsh(sid) {
    const info = await api('GET', 'ssh');
    setPlace(sid ? { page: 'ssh', sid } : { page: 'ssh' });
    const head = el('div', { class: 'card' }, el('h2', { text: 'SSH console' }),
        el('p', { class: 'muted', text: 'An SSH session on a firewall / Panorama, in the browser: every key goes to the CLI of the device (Tab and ? complete, configure, commit, Ctrl-C). '
            + 'What you change in configure mode and commit is changed on the device at once.' }),
        el('details', { class: 'moreopts' }, el('summary', { text: 'How it works' }), el('p', { class: 'muted', text: 'The viewer connects (not your computer) - the device must be allowed by the network rules of the viewer (administrator). '
            + 'A session ends after ' + info.idle_min + ' minutes without a key, when the device ends it, or with "Close". '
            + 'Copy: select the text (Ctrl+Shift+C / Cmd+C); paste: Ctrl+Shift+V / Cmd+V.' })));
    if (!info.allowed) { main(head, el('div', { class: 'card' }, el('p', { class: 'error', text: info.why }))); return; }

    // ---- connect: a saved login or one typed in
    const pick = el('select', {}, info.logins.map(l => el('option', { value: l.kid, text: (l.label && l.label !== l.user + '@' + l.host ? l.label + ' - ' : '') + l.user + '@' + l.host + (l.port !== 22 ? ':' + l.port : '') + (l.refused ? ' (not allowed now)' : '') })),
        el('option', { value: '', text: 'new login …' }));
    const host = el('input', { autocomplete: 'off', spellcheck: false, placeholder: '192.0.2.10 / fw1.example.com', size: 24 });
    const port = el('input', { type: 'number', min: 1, max: 65535, placeholder: '22', class: 'narrow' });
    const user = el('input', { autocomplete: 'off', spellcheck: false, placeholder: 'admin', size: 14 });
    const pass = el('input', { type: 'password', autocomplete: 'new-password', size: 16 });
    const label = el('input', { autocomplete: 'off', maxlength: 80, placeholder: 'optional', size: 14 });
    const transcript = el('input', { type: 'checkbox' });
    const newPart = el('div', { class: 'row' }, field('Host', host), field('Port', port), field('User', user), field('Password', pass), field('Label', label));
    const showNew = () => { newPart.hidden = pick.value !== ''; };
    pick.addEventListener('change', showNew); showNew();
    const termBox = el('div', {});
    const connectForm = el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
        const size = sshGuessSize(termBox);
        const body = pick.value ? { kid: pick.value } : { host: host.value.trim(), port: port.value, user: user.value.trim(), password: pass.value, label: label.value.trim() };
        Object.assign(body, { transcript: transcript.checked, cols: size.cols, rows: size.rows });
        message('connecting …');
        const s = await api('POST', 'ssh/sessions', body);
        pass.value = '';
        message(s.saved ? 'connected - the login is saved for you (key manager: SSH login)' : 'connected');
        await showSsh(s.sid);
    }); } }, field('Login', pick), newPart, field('Transcript of this session (a file only you can see)', transcript), el('button', { class: 'primary', type: 'submit', text: 'Connect' }));
    const connectCard = el('div', { class: 'card' }, el('h3', { text: 'Connect' }), connectForm,
        el('p', { class: 'muted', text: 'A login typed in is saved for you after a successful login (Account, My API keys: kind SSH login - the password is never shown again). '
            + 'The host key of a device is kept at the first login; when it changes later, the viewer does not connect.' }));

    // ---- running sessions: one button each, the terminal of the chosen one
    const current = info.sessions.find(s => s.sid === sid) || null;
    const tabs = info.sessions.length ? el('div', { class: 'row' }, info.sessions.map(s => el('button', { type: 'button', class: s === current ? 'primary' : '',
        text: s.user + '@' + s.host + (s.port !== 22 ? ':' + s.port : '') + ' (' + fmtTime(s.started) + ')', onclick: () => run(() => showSsh(s.sid)) }))) : null;
    const sessionCard = info.sessions.length ? el('div', { class: 'card' }, el('h3', { text: 'Sessions (' + info.sessions.length + ' of at most ' + info.max + ')' }), tabs,
        current ? null : el('p', { class: 'muted', text: 'Choose a session to show its terminal.' }), termBox) : null;

    // ---- transcripts, known host keys
    const trCard = info.transcripts.length ? el('div', { class: 'card' }, el('h3', { text: 'Transcripts' }),
        el('table', { class: 'plain' }, el('thead', {}, el('tr', {}, ['Device', 'Started', 'Ended', 'Size', ''].map(t => el('th', { text: t })))),
            el('tbody', {}, info.transcripts.map(t => el('tr', {}, el('td', { text: t.user + '@' + t.host + (t.port !== 22 ? ':' + t.port : '') }), el('td', { text: fmtTime(t.started) }),
                el('td', { text: t.ended ? fmtTime(t.ended) : 'running' }), el('td', { text: fmtSize(t.size) }),
                el('td', {}, el('div', { class: 'row' },
                    el('a', { href: API + '/ssh/transcripts/' + t.sid, text: 'Download' }),
                    t.ended ? el('button', { type: 'button', class: 'danger small', text: 'Delete', onclick: () => run(async () => {
                        if (!(await ask('Delete this transcript?'))) return;
                        await api('DELETE', 'ssh/transcripts/' + t.sid); await showSsh(sid);
                    }) }) : null))))))) : null;
    const hkCard = info.hostkeys.length ? el('details', { class: 'card' }, el('summary', { text: 'Known host keys (' + info.hostkeys.length + ')' }),
        el('table', { class: 'plain' }, el('tbody', {}, info.hostkeys.map(h => el('tr', {}, el('td', { text: h.host + ':' + h.port }), el('td', {}, el('code', { text: h.fingerprint })),
            el('td', { text: fmtTime(h.created) }),
            el('td', {}, el('button', { type: 'button', class: 'small', text: 'Forget', title: 'the device was replaced on purpose: the next login keeps its new host key', onclick: () => run(async () => {
                if (!(await ask('Forget the host key of ' + h.host + ':' + h.port + '? The next login trusts the key the device shows then.'))) return;
                await api('DELETE', 'ssh/hostkeys?host=' + encodeURIComponent(h.host) + '&port=' + h.port); await showSsh(sid);
            }) }))))))) : null;

    main(head, sessionCard, connectCard, trCard, hkCard);
    if (current) sshAttach(current, termBox);
}

/** the size of the terminal that fits the box: columns by the width, rows by the height of the window */
function sshGuessSize(box) {
    const probe = el('pre', { class: 'ssh-term' }, el('span', { text: 'MMMMMMMMMM' }));
    document.body.append(probe);
    const r = probe.firstChild.getBoundingClientRect();
    const cw = r.width / 10 || 8, ch = r.height || 16;
    const width = (box && box.clientWidth) || document.getElementById('main').clientWidth || 800;
    probe.remove();
    return { cols: Math.max(40, Math.min(300, Math.floor((width - 24) / cw))), rows: Math.max(10, Math.min(100, Math.floor((window.innerHeight * 0.62) / ch))) };
}

/** the terminal of a running session: output by long poll, the keys as they are typed, the size with the window */
function sshAttach(s, box) {
    let size = sshGuessSize(box);
    const term = new SshTerm(size.cols, size.rows);
    const before = document.createTextNode(''), cursor = el('span', { class: 'ssh-cursor', text: ' ' }), after = document.createTextNode('');
    const pre = el('pre', { class: 'ssh-term', tabindex: '0', 'aria-label': 'SSH console ' + s.user + '@' + s.host }, before, cursor, after);
    const status = el('span', { class: 'muted', text: s.user + '@' + s.host + ':' + s.port + (s.transcript ? ' - transcript on' : '') + ' - click into the terminal to type' });
    let ended = false, pos = 0, sending = false, pending = '';
    const closeBtn = el('button', { type: 'button', class: 'danger', text: 'Close session', onclick: () => run(async () => {
        if (!ended && !(await ask('Close the SSH session to ' + s.host + '?'))) return;
        try { await api('DELETE', 'ssh/sessions/' + s.sid); } catch (e) { /* ended already */ }
        await showSsh();
    }) });
    box.replaceChildren(el('div', { class: 'row' }, status, closeBtn), pre);

    let frame = false;
    const draw = () => {
        if (frame) return; frame = true;
        requestAnimationFrame(() => {
            frame = false;
            const t = term.text();
            const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 4;
            before.textContent = t.before; cursor.textContent = t.cursor; after.textContent = t.after;
            if (atEnd) pre.scrollTop = pre.scrollHeight;
            if (term.bell) { term.bell = false; pre.classList.add('ssh-bell'); setTimeout(() => pre.classList.remove('ssh-bell'), 120); }
        });
    };
    const decoder = new TextDecoder('utf-8');
    const theEnd = (why) => { ended = true; cursor.hidden = true; status.textContent = why; status.className = 'error'; closeBtn.textContent = 'Back'; };

    // output: one long poll after the other while the terminal is on the page
    (async () => {
        while (!ended && pre.isConnected) {
            let r;
            try { r = await api('GET', 'ssh/sessions/' + s.sid + '/output?since=' + pos + '&wait=15'); }
            catch (e) {
                if (!pre.isConnected) return;
                if (/ended|not found/.test(e.message)) { theEnd('the session has ended'); return; }
                await new Promise(res => setTimeout(res, 2000)); continue;
            }
            if (!pre.isConnected) return;
            if (r.data) { const bin = atob(r.data); const bytes = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i); term.feed(decoder.decode(bytes, { stream: true })); draw(); }
            pos = r.pos;
            if (r.ended) { draw(); theEnd('the session has ended'); return; }
        }
    })();

    // input: keys are collected while one request is under way, then sent together
    const send = async (data) => {
        if (ended) return;
        pending += data;
        if (sending) return;
        sending = true;
        try {
            while (pending && !ended) {
                const d = pending; pending = '';
                const r = await api('POST', 'ssh/sessions/' + s.sid + '/input', { data: d });
                if (r.ended) theEnd('the session has ended');
            }
        } catch (e) { message(e.message, 'error'); if (/ended/.test(e.message)) theEnd('the session has ended'); }
        finally { sending = false; }
    };
    pre.addEventListener('keydown', (ev) => {
        const b = sshKeyBytes(ev);
        if (b === null) return;
        ev.preventDefault();
        send(b);
    });
    pre.addEventListener('paste', (ev) => {
        ev.preventDefault();
        const t = (ev.clipboardData || window.clipboardData).getData('text');
        if (t) send(t.replace(/\r?\n/g, '\r'));
    });
    // the size: with the window (once it has settled)
    let rt = null;
    const onResize = () => {
        if (!pre.isConnected) { window.removeEventListener('resize', onResize); return; }
        clearTimeout(rt);
        rt = setTimeout(() => {
            const n = sshGuessSize(box);
            if (n.cols === size.cols && n.rows === size.rows) return;
            size = n; term.resize(n.cols, n.rows); draw();
            if (!ended) api('POST', 'ssh/sessions/' + s.sid + '/resize', n).catch(() => {});
        }, 300);
    };
    window.addEventListener('resize', onResize);
    // the session may have been started with another size (other window, other browser): this one
    api('POST', 'ssh/sessions/' + s.sid + '/resize', size).catch(() => {});
    draw();
    pre.focus();
}
