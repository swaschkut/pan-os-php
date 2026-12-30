/*
 * pan-os-php config viewer - the lists of a configuration version: which columns a type shows and how a value looks
 * (readable list - "All columns" shows every field), and the filter buttons (each one a pan-os-php filter). Plain
 * JavaScript, loaded before app.js.
 */
'use strict';
/** a value of pan-os-php as a list of texts: any of every spelling ("**ANY**", "any") is ['any'], nothing is [] */
function listValues(v) {
    if (v === null || v === undefined || v === false || v === '' || v === 'null') return [];
    if (Array.isArray(v)) return v.length === 1 ? listValues(v[0]) : v.filter(x => x !== null && x !== '').map(String);
    if (typeof v === 'object') return [fmtTree(v)];
    const s = String(v);
    return s === '**ANY**' || s === 'any' ? ['any'] : [s];
}
// names of a rule that pan-os-php writes as one text ("a, b")
const listNames = v => listValues(v).flatMap(x => typeof v === 'string' ? x.split(/,\s*/) : [x]).filter(x => x !== '');
/** some texts of a cell: the first ones below each other, the number of the others; the tooltip has all */
function listLines(values, shown = 2) {
    if (!values.length) return el('span', {});
    if (values.length === 1 && values[0] === 'any') return el('span', { class: 'muted', text: 'any' });
    const more = values.length > shown + 1 ? values.length - shown : 0;
    return el('div', { class: 'lines', title: values.length > 1 || values[0].length > 28 ? values.join('\n') : null },
        (more ? values.slice(0, shown) : values).map(v => el('div', { text: v })), more ? el('div', { class: 'muted', text: '+' + more + ' more' }) : null);
}
const listTags = v => listNames(v).map(t => el('span', { class: 'ltag', text: t }));
// a rule: its name (with tags and what is special about it) and its zones
function listRuleName(r) {
    const off = String(r.disabled) === 'true';
    return el('div', {}, el('span', { class: 'lname', text: r.name }), off ? el('span', { class: 'badge', text: 'disabled' }) : null,
        listNames(r.tag).length ? el('div', {}, listTags(r.tag)) : null, r.description ? el('div', { class: 'muted ldesc', text: r.description, title: r.description }) : null);
}
const listRuleAddr = (r, side) => el('div', {}, String(r[side + 'negated']) === 'true' ? el('span', { class: 'badge', text: 'not' }) : null, listLines(listNames(r[side])));
function listAction(a) {
    const t = listValues(a).join(', ');
    return t === '' ? el('span', {}) : el('span', { class: 'lact ' + (/^(allow|decrypt)$/.test(t) ? 'ok' : /^(deny|drop|reset|block|sinkhole)/.test(t) ? 'bad' : ''), text: t });
}
// NAT: the parts of a translation, without the ones that say nothing
const listNat = v => listLines((Array.isArray(v) ? v : [v]).flatMap((x, i) => ['true', 'yes'].includes(String(x)) || (i === 0 && String(x) === '1') ? ['bidirectional']
    : listNames(String(x)).filter(t => !['false', 'no', 'none', 'static'].includes(t))));
// members of a group: their names (the row has them besides 'members': name, class, value, … of each one)
const listMembers = r => (r.membernames || []).length ? r.membernames : null;
/**
 * the readable columns of a type: [head, column to sort by, cell(row) or null, texts(row)] - without a cell: the texts, and
 * without these the value of the column. A column without any value is left out. The name comes first, "References" and the location last (added by listColumns()).
 */
const LIST_COLUMNS = {
    address: [['Value', 'value', null, r => listMembers(r) || listValues(r.value || r.filter)], ['Type', 'type'], ['Tags', 'tag', r => el('div', {}, listTags(r.tag))], ['Description', 'description']],
    service: [['Value', 'value', null, r => listMembers(r) || listValues(r.value)], ['Source port', 'sourceport'], ['Tags', 'tag', r => el('div', {}, listTags(r.tag))], ['Description', 'description']],
    tag: [['Color', 'color'], ['Comments', 'comments']],
    application: [['Type', 'type']],
    edl: [['Type', 'edl-type'], ['Source', 'url'], ['Update', 'recurring']],
    region: [['Type', 'region-type'], ['Description', 'description']],
    securityprofile: [['Type', 'type']],
    // the number of profiles, then the names (empty: none of this kind)
    securityprofilegroup: [['Profiles', 'securityprofiles', null, r => (Array.isArray(r.securityprofiles) ? r.securityprofiles : []).slice(1).filter(x => x !== '')]],
    interface: [['Type', 'type'], ['IP addresses', 'layer3', null, r => (Array.isArray(r.layer3) ? r.layer3 : []).filter(x => /[.:]\d|^\$/.test(x))], ['vsys', 'vsys'], ['Link state', 'linkstate']],
    device: [['Type', 'type'], ['Host name', 'hostname'], ['Device groups', 'devicegroups', null, r => listValues(r.devicegroups || r.dg)],
        ['Templates', 'templates', null, r => [...listValues(r.templatestack), ...listValues(r.templates)]], ['Firewalls', 'devices']],
    zone: [['Type', 'type'], ['Zone protection', 'zpp'], ['Log setting', 'log']],
    'threat-rule': [['Profile', 'profile'], ['Severity', 'severity'], ['Action', 'action', r => listAction(r.action)], ['File types / threat', 'fileType', null, r => listValues(r.fileType || r['threat-name'])], ['Packet capture', 'packet-capture']],
    'dns-rule': [['Profile', 'profile'], ['Action', 'action', r => listAction(r.action)], ['Log level', 'log-level'], ['Packet capture', 'packet-capture']],
    variable: [['Type', 'type'], ['Value', 'value'], ['Description', 'description'], ['Firewalls', 'devices']],
};
const LIST_RULE = {
    zones: ['Zones', 'from', r => el('div', { class: 'lzones' }, listLines(listNames(r.from)), el('span', { class: 'muted', text: '→' }), listLines(listNames(r.to)))],
    source: ['Source', 'source', r => listRuleAddr(r, 'source')], destination: ['Destination', 'destination', r => listRuleAddr(r, 'destination')],
    user: ['User', 'user', r => listLines(listNames(r.user))], application: ['Application', 'application', r => listLines(listNames(r.application))],
    service: ['Service', 'service', r => listLines(listNames(r.service))], category: ['URL category', 'urlcategory', r => listLines(listNames(r.urlcategory))],
    action: ['Action', 'action', r => listAction(r.action)], profile: ['Profile', 'profile'],
    protect: ['Security profiles', 'securityprofilegroup', null, r => listValues(r.securityprofilegroup).length ? listValues(r.securityprofilegroup) : listValues(r.securityprofile)],
    snat: ['Source translation', 'snat', r => listNat(r.snat)], dnat: ['Destination translation', 'dnat', r => listNat(r.dnat)],
};
const LIST_RULE_COLUMNS = {
    // the action next to the name: it stays in view with an object open beside the list
    security: ['action', 'zones', 'source', 'destination', 'user', 'application', 'service', 'protect'],
    nat: ['zones', 'source', 'destination', 'service', 'snat', 'dnat'],
    decryption: ['action', 'zones', 'source', 'destination', 'service', 'category', 'profile'],
};
// what no readable list shows on its own: in the name cell, technical, or in the window of the object
const LIST_HIDDEN = ['store', 'readonly', 'uuid', 'name', 'location', 'template', 'refcount', 'overrides', 'overridden in', 'effective', 'type'];
/**
 * the columns of a list: { head, sort, cell(row) } (cell null: the value as text; 'refcount', 'effective': drawn by the list).
 * $columns: the fields there are, $extra: the chosen extra columns, $rows: a column without any value is left out
 */
function listColumns(type, ruletype, columns, extra, rows, all) {
    // the user of a rule: only when a rule has one
    const filled = c => rows.some(r => { const v = listValues(r[c]); return v.length > 0 && !(c === 'user' && v.length === 1 && v[0] === 'any'); });
    const plain = c => ({ head: c, sort: c, cell: null });
    if (all) return columns.map(plain);
    const out = [{ head: 'Name', sort: 'name', cell: type === 'rule' ? listRuleName : r => el('div', {}, el('span', { class: 'lname', text: String(r.name) }), r.location === 'predefined' ? el('span', { class: 'badge', text: 'predefined' }) : null) }];
    const defined = type === 'rule' ? (LIST_RULE_COLUMNS[ruletype] || ['action', 'zones', 'source', 'destination', 'application', 'service', 'profile']).map(k => LIST_RULE[k]) : LIST_COLUMNS[type];
    if (columns.includes('effective')) out.push(plain('effective'));
    for (const c of defined || columns.filter(c => !LIST_HIDDEN.includes(c) && !extra.includes(c)).slice(0, 5).map(c => [c, c]))
        if (c[3] ? rows.some(r => c[3](r).length > 0) : filled(c[1])) out.push({ head: c[0], sort: c[1], cell: c[2] || (r => listLines(c[3] ? c[3](r) : listValues(r[c[1]]))) });
    for (const c of extra) if (columns.includes(c)) out.push(plain(c));
    for (const [head, c] of [['Overrides', 'overrides'], ['Overridden in', 'overridden in']]) if (columns.includes(c) && filled(c)) out.push({ head, sort: c, cell: r => listLines(listValues(r[c])) });
    if (columns.includes('refcount')) out.push({ head: 'Used by', sort: 'refcount', cell: 'refcount' });
    if (columns.includes('template') && filled('template')) out.push({ head: 'Template', sort: 'template', cell: null });
    if (columns.includes('location')) out.push({ head: 'Location', sort: 'location', cell: null });
    return out;
}

/**
 * the filter buttons: [text, pan-os-php filter, tooltip] - a button is offered when pan-os-php has every field and
 * operator of its filter for the type (listChips); several pressed buttons: all of them have to match
 */
const LIST_CHIPS_UNUSED = ['Unused', '(object is.unused)', 'used by no rule and no other object'];
const LIST_CHIPS_OWN = ['Without predefined', '!(object is.predefined)', 'only the objects of this configuration'];
const LIST_CHIPS = {
    'rule/security': [['Allow', '(action is.allow)'], ['Deny / drop', '(action is.negative)', 'deny, drop, reset'],
        ['Allow without security profile', '(action is.allow) and (secprof not.set)', 'allowed traffic that no security profile looks at'],
        ['No log forwarding', '!(logprof is.set)'], ['Any application', '(app is.any)'], ['Any service', '(service is.any)']],
    rule: [['Disabled', '(rule is.disabled)'], ['Any source and destination', '(src is.any) and (dst is.any)']],
    address: [LIST_CHIPS_UNUSED, ['Misconfigured', '(object is.misconfigured)', 'the value is no valid address, or the group is not right'],
        ['Without an object', '(object is.tmp)', 'a value a rule or group uses, but there is no address object']],
    securityprofile: [LIST_CHIPS_UNUSED, ['No full visibility', '!(object is.visibility)', 'a part of the profile does not log what it sees'], LIST_CHIPS_OWN],
    service: [LIST_CHIPS_UNUSED, ['Misconfigured', '(object is.misconfigured)', 'the port is not valid, or the group is not right'], LIST_CHIPS_OWN],
    zone: [LIST_CHIPS_UNUSED, ['No zone protection', '!(zpp is.set)'], ['No log setting', '!(logprof is.set)']],
    schedule: [LIST_CHIPS_UNUSED, ['Expired', '(object is.expired)']],
    '': [LIST_CHIPS_UNUSED, LIST_CHIPS_OWN],
};
function listChips(type, ruletype, filters) {
    const known = f => [...f.matchAll(/\((\S+) ([^\s)]+)\)/g)].every(m => filters[m[1]] && m[2] in filters[m[1]]);
    return [...(LIST_CHIPS[type + '/' + ruletype] || []), ...(LIST_CHIPS[type] || LIST_CHIPS[''])].filter(c => known(c[1]));
}
