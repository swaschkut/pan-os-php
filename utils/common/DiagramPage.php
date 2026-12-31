<?php
/**
 * ISC License - see LICENSE
 *
 * The page of type=stats bp-create-diagram: the diagrams adoption / visibility / best practice of every location in one HTML
 * file that needs nothing else (no network, no other file). The browser draws them with the diagram of pan-os-php
 * (utils/common/html/diagram), the same as in the security profile report and in the config viewer. A button stores a
 * diagram - or all of them - as JPG.
 */
class DiagramPage
{
    /**
     * @param array $charts [ '<location>-<title>' => [ 'title', 'info', 'categories' => [ [ 'name', 'value', 'group' ], … ] ], … ],
     *        as in diagram_data.js of json-to-folder
     */
    public static function html( array $charts, string $title = 'Best practice diagrams' ): string
    {
        $dir = dirname( __FILE__ ) . '/html/diagram';
        $data = array();
        foreach( $charts as $key => $chart )
        {
            $t = (string)( $chart['title'] ?? '' );
            $location = substr( (string)$key, -strlen( '-' . $t ) ) === '-' . $t ? substr( (string)$key, 0, -strlen( '-' . $t ) ) : (string)$key;
            $data[$location][] = array( 'title' => $t, 'categories' => array_values( $chart['categories'] ?? array() ) );
        }
        $list = array();
        foreach( $data as $location => $c )
            $list[] = array( 'location' => (string)$location, 'charts' => $c );

        $fonts = '';
        foreach( array( 400 => 'Lato-Regular.ttf', 700 => 'Lato-Bold.ttf' ) as $weight => $file )
            $fonts .= "@font-face { font-family: 'Lato'; font-weight: " . $weight . "; src: url(data:font/ttf;base64," . base64_encode( (string)file_get_contents( $dir . '/fonts/Lato/' . $file ) ) . ") format('truetype'); }\n";
        $script = function( string $file ) { return str_ireplace( '</script', '<\/script', (string)file_get_contents( $file ) ); };
        $json = json_encode( $list, JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE );
        $h = htmlspecialchars( $title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );

        return '<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>' . $h . '</title>
<style id="fonts">
' . $fonts . '</style>
<style>
* { box-sizing: border-box; }
body { margin: 24px; font-family: Lato, sans-serif; color: #111827; background: #fff; }
h1 { font-size: 22px; margin: 0 0 16px; }
.bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 16px; }
select, button { font: inherit; font-size: 14px; padding: 8px 12px; border: 1px solid #d0d5dd; border-radius: 6px; background: #fff; color: #0f172a; cursor: pointer; }
button[aria-pressed=true] { background: #1d4ed8; border-color: #1d4ed8; color: #fff; }
button:disabled { opacity: .5; cursor: default; }
.gap { flex: 1; }
#panel { position: relative; max-width: 820px; }
#name { font-size: 20px; font-weight: 700; text-align: center; margin: 0 0 8px; }
#chart svg { width: 100%; height: auto; }
#legend { display: flex; flex-wrap: wrap; gap: 16px; justify-content: center; font-size: 13px; }
#legend i { display: inline-block; width: 14px; height: 14px; border-radius: 3px; margin-right: 6px; vertical-align: -2px; }
.tooltip { position: absolute; background: rgba(255,255,255,.96); padding: 10px; border: 1px solid #ddd; border-radius: 6px; font-size: 13px; pointer-events: none; opacity: 0; box-shadow: 0 4px 8px rgba(0,0,0,.15); }
@media print { .bar { display: none; } }
</style>
</head>
<body>
<h1>' . $h . '</h1>
<div class="bar">
<select id="location" aria-label="Location"></select>
<span id="titles"></span>
<span class="gap"></span>
<button type="button" id="save">Save as JPG</button>
<button type="button" id="saveall">Save all as JPG</button>
</div>
<div id="panel">
<p id="name"></p>
<div id="chart"></div>
<div class="tooltip" id="tooltip"></div>
<div id="legend"></div>
</div>
<script>' . $script( $dir . '/d3.v7.min.js' ) . '</script>
<script>' . $script( $dir . '/diagram_script.js' ) . '</script>
<script>
const diagrams = ' . $json . ';
' . self::SCRIPT . '
</script>
</body>
</html>
';
    }

    const SCRIPT = <<<'JS'
const legend = [['#25B197', 'Excellent (75-100%)'], ['#FBB441', 'Good (50-75%)'], ['#F06A0A', 'Fair (25-50%)'], ['#E8121C', 'Poor (0-25%)']];
const words = { 'Visibility': ['Visible', 'Not Visible'], 'Best Practices': ['in BP Mode', 'Not in BP Mode'] };
let at = 0, chartAt = 0;
isLightMode = true;

function draw() {
    const d = diagrams[at], c = d.charts[chartAt];
    [adoptedText, notAdoptedText] = words[c.title] || ['Adopted', 'Not Adopted'];
    const groups = [...new Set(c.categories.map(x => x.group || x.name))];
    const categories = c.categories.map(x => ({ name: x.name, shortName: x.name, value: Number(x.value), group: x.group || x.name }))
        .sort((a, b) => groups.indexOf(a.group) - groups.indexOf(b.group));
    document.getElementById('name').textContent = d.location + ' - ' + c.title;
    d3.select('#chart').selectAll('*').remove();
    document.getElementById('save').disabled = !categories.length;
    if (!categories.length) { document.getElementById('chart').textContent = 'no value for this location'; return; }
    document.getElementById('chart').textContent = '';
    currentData = { title: c.title, categories: categories };
    createCoxcombChart(categories);
    // the chart fades its parts in: shown at once (for printing and storing)
    d3.select('#chart').selectAll('*').interrupt().each(function () {
        if (this.style.opacity !== '' && this.style.opacity !== '1')
            this.style.opacity = this.tagName === 'path' && this.parentNode.classList.contains('segment') ? '0.9' : '1';
    });
    const svg = d3.select('#chart svg');
    svg.attr('viewBox', '0 0 ' + svg.attr('width') + ' ' + svg.attr('height'));
}

function buttons() {
    const box = document.getElementById('titles');
    box.textContent = '';
    diagrams[at].charts.forEach((c, i) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = c.title;
        b.setAttribute('aria-pressed', i === chartAt);
        b.onclick = () => { chartAt = i; buttons(); draw(); };
        box.append(b, ' ');
    });
}

// the drawing (SVG with its font) as a picture, title and legend are drawn around it
function jpg() {
    return new Promise((done, failed) => {
        const svg = document.querySelector('#chart svg').cloneNode(true);
        const w = Number(svg.getAttribute('width')), h = Number(svg.getAttribute('height')), scale = 2;
        const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
        style.textContent = document.getElementById('fonts').textContent;
        svg.prepend(style);
        svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
        const img = new Image();
        img.onerror = () => failed(new Error('the diagram can not be drawn as a picture'));
        img.onload = () => {
            const canvas = document.createElement('canvas');
            canvas.width = w * scale;
            canvas.height = (h + 90) * scale;
            const x = canvas.getContext('2d');
            x.scale(scale, scale);
            x.fillStyle = '#fff';
            x.fillRect(0, 0, w, h + 90);
            x.fillStyle = '#111827';
            x.textAlign = 'center';
            x.font = '700 20px Lato, sans-serif';
            x.fillText(document.getElementById('name').textContent, w / 2, 32, w - 20);
            x.drawImage(img, 0, 45, w, h);
            x.textAlign = 'left';
            x.font = '13px Lato, sans-serif';
            legend.forEach((l, i) => {
                const left = 40 + i * (w - 60) / 4;
                x.fillStyle = l[0];
                x.fillRect(left, h + 58, 14, 14);
                x.fillStyle = '#111827';
                x.fillText(l[1], left + 20, h + 70);
            });
            canvas.toBlob(b => b ? done(b) : failed(new Error('no picture')), 'image/jpeg', 0.95);
        };
        img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(svg));
    });
}

// in the config viewer the page is in a frame that may not download: the viewer stores the picture (js/run-file.js)
let viewerSaves = false;
if (window.parent !== window) {
    window.addEventListener('message', e => {
        if (e.source !== window.parent || !e.data || e.data.panosphp !== 'run-file' || e.data.save !== true) return;
        viewerSaves = true;
        document.getElementById('saveall').hidden = true;      // it stores one picture per click
    });
    window.parent.postMessage({ panosphp: 'run-file', do: 'hello' }, '*');
}

async function save() {
    const picture = await jpg();
    const name = document.getElementById('name').textContent.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/-{2,}/g, '-') + '.jpg';
    if (viewerSaves) {
        const r = new FileReader();
        r.onload = () => window.parent.postMessage({ panosphp: 'run-file', do: 'save', name: name, data: r.result }, '*');
        r.readAsDataURL(picture);
        return;
    }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(picture);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

async function saveAll() {
    const keep = [at, chartAt];
    for (at = 0; at < diagrams.length; at++)
        for (chartAt = 0; chartAt < diagrams[at].charts.length; chartAt++) {
            if (!diagrams[at].charts[chartAt].categories.length) continue;
            draw();
            await save();
            await new Promise(r => setTimeout(r, 300));     // a browser drops downloads that come too fast
        }
    [at, chartAt] = keep;
    buttons();
    draw();
}

legend.forEach(l => {
    const s = document.createElement('span'), i = document.createElement('i');
    i.style.background = l[0];
    s.append(i, l[1]);
    document.getElementById('legend').append(s);
});
const choice = document.getElementById('location');
diagrams.forEach((d, i) => choice.add(new Option(d.location, i)));
choice.onchange = () => { at = Number(choice.value); chartAt = Math.min(chartAt, diagrams[at].charts.length - 1); buttons(); draw(); };
document.getElementById('save').onclick = save;
document.getElementById('saveall').onclick = saveAll;
if (diagrams.length) { buttons(); document.fonts.ready.then(draw); }
else document.getElementById('name').textContent = 'no statistics';
JS;
}
