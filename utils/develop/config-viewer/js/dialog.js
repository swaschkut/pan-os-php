/*
 * pan-os-php config viewer - the questions of the page (instead of confirm / prompt / alert of the browser): they wait for
 * the answer, so every call needs "await" (test_config_viewer.php checks it). Part of app.js in a file of its own:
 * declarations only, loaded before app.js.
 */
'use strict';
// the first word of a question that is a good name for its button - and the ones that take something away
const ASK_VERBS = ['Delete', 'Remove', 'Discard', 'Forget', 'Release', 'Run', 'Save', 'Update', 'Import', 'Close', 'Convert', 'Approve', 'Commit', 'Push', 'Change', 'Read', 'Export', 'Leave', 'End'];
const ASK_DANGER = ['Delete', 'Remove', 'Discard', 'Forget', 'Release'];
/** the question of a text ("There are unsaved changes. … Leave?" -> "Leave?") and the rest of it */
function askParts(text) {
    const m = text.match(/[^.?!\n]*(?:[.?!](?!\s|$)[^.?!\n]*)*(?:[.?!]+(?=\s|$)|\n|$)/g).map(x => x.trim()).filter(x => x !== '');
    const i = m.findIndex(x => x.endsWith('?'));
    if (i < 0) return { question: '', rest: text };
    return { question: m[i], rest: text.replace(m[i], '').trim() };
}
/** a window over the page: the answer of $body(close) - Esc: $escape */
function dialogOpen(title, body, escape) {
    return new Promise(resolve => {
        const box = el('dialog', { class: 'askwin', 'aria-label': title || 'question' });
        let answer = escape;
        const close = v => { answer = v; box.close(); };
        box.addEventListener('close', () => { box.remove(); resolve(answer); });
        // the keys belong to this window: Esc must not close what is open below it as well
        // - and Return that is still held down from the button that opened it is no answer
        box.addEventListener('keydown', ev => { ev.stopPropagation(); if (ev.repeat && ev.key === 'Enter') ev.preventDefault(); });
        box.append(...body(close).filter(x => x));
        document.body.append(box);
        box.showModal();
        const first = box.querySelector('[data-first]');
        if (first) { first.focus(); if (first.select) first.select(); }
    });
}
/**
 * await ask('Delete this version? …'): true / false. o: { ok (text of the button), danger (red button), careful }
 * Return answers with the button named by the question, as in the window of the browser. careful - what can not be repaired
 * by doing it again (a whole project, commits without an approval): "Cancel" is chosen, Return does nothing.
 */
function ask(text, o = {}) {
    const { question, rest } = askParts(text), word = question.split(' ')[0].replace(/[?!]$/, '');
    // "Cancel this run?" - a button "Cancel" would mean both
    const ok = o.ok || (question.split(' ').length <= 2 && !/^(Sure|Go)\b/.test(question) && word !== 'Cancel' ? question.replace(/\?$/, '') : ASK_VERBS.includes(word) ? word : 'Yes');
    const danger = o.danger !== undefined ? o.danger : ASK_DANGER.includes(word) || /can not be undone|WITHOUT|without your approval/.test(text);
    const careful = o.careful !== undefined ? o.careful : /can not be undone|WITHOUT|without your approval/.test(text);
    return dialogOpen(question || 'Go on?', close => [
        question ? el('h2', { text: question }) : null,
        ...rest.split(/\n+/).filter(x => x.trim() !== '').map(x => el('p', { text: x })),
        el('div', { class: 'askbuttons' }, el('button', { type: 'button', text: ok === 'Yes' ? 'No' : 'Cancel', 'data-first': careful, onclick: () => close(false) }),
            el('button', { type: 'button', class: danger ? 'primary askdanger' : 'primary', text: ok, 'data-first': !careful, onclick: () => close(true) })),
    ], false);
}
/** await askText('New name of the project', 'old'): the text, or null */
function askText(label, value, ok = 'Save') {
    const input = el('input', { value: value || '', maxlength: 200, autocomplete: 'off', 'data-first': true });
    return dialogOpen(label, close => [el('form', { onsubmit: ev => { ev.preventDefault(); close(input.value); } }, field(label, input),
        el('div', { class: 'askbuttons' }, el('button', { type: 'button', text: 'Cancel', onclick: () => close(null) }), el('button', { type: 'submit', class: 'primary', text: ok })))], null);
}
/** await askChoice('Which one?', ['a', 'b']): the index of the choice, or -1 */
function askChoice(question, choices) {
    return dialogOpen(question, close => [el('h2', { text: question }),
        el('div', { class: 'askchoices' }, choices.map((c, i) => el('button', { type: 'button', text: c, 'data-first': i === 0, onclick: () => close(i) }))),
        el('div', { class: 'askbuttons' }, el('button', { type: 'button', text: 'Cancel', onclick: () => close(-1) }))], -1);
}
/** await tell('…'): a note that has to be read */
function tell(text) {
    return dialogOpen('note', close => [...text.split(/\n+/).filter(x => x.trim() !== '').map(x => el('p', { text: x })),
        el('div', { class: 'askbuttons' }, el('button', { type: 'button', class: 'primary', text: 'OK', 'data-first': true, onclick: () => close(true) }))], true);
}
