<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/**
 * type=securityprofile actions=exportSP2toHTML:<file> - the page of the security profile report
 *
 * The data is the one of actions=exportSPtoHTML (utils/common/actions-securityprofile.php): the rows per profile type,
 * the BP / visibility statistics per location and the security rule figures. Nothing is calculated here a second time -
 * this file only draws another page: banner, device information, profile inventory, security rule scope, the three
 * phases (visibility, best practice, adoption) with the diagram of pan-os-php (utils/common/html/diagram,
 * createCoxcombChart - the chart of the BP JSON editor) and the tables per profile type.
 *
 * The page is one file: stylesheet (spr2.css), script (spr2.js), d3, the diagram script and the font Lato are inline.
 */
class SprReport
{
    /** the three phases: key => title of the tab, word of a compliant value, words of the diagram */
    const PHASES = array(
        'visibility' => array( 'tab' => 'Visibility (Phase 1)', 'word' => 'Visible', 'not' => 'not Compliant', 'ok' => 'Compliant', 'on' => 'Visible', 'off' => 'Not Visible' ),
        'best-practice' => array( 'tab' => 'Best Practice (Phase 2)', 'word' => 'Best Practice', 'not' => 'not Best Practice', 'ok' => 'Best Practice', 'on' => 'in BP Mode', 'off' => 'Not in BP Mode' ),
        'adoption' => array( 'tab' => 'Overall Adoption', 'word' => 'Adopted', 'not' => '', 'ok' => '', 'on' => 'Adopted', 'off' => 'Not Adopted' ),
    );

    /** the word in front of "Rules" in the column titles of a section */
    const RULES_PREFIX = array( 'sec-as' => 'AS ', 'sec-vp' => 'VP ', 'sec-fb' => 'FB ', 'sec-wf' => 'WFA ' );

    /**
     * @param object $context the call context of the action (its subSystem leads to the configuration)
     * @param array $data 'sections' (id => title, headers, keys, numeric, rows), 'stats' (list of statistic blocks,
     *                    the first one the whole configuration), 'pills' (section id => label => figure),
     *                    'scope' (security rule figures), 'isSCM'
     */
    public static function render( $context, array $data ): string
    {
        $root = self::root( $context->subSystem );
        $stats = array_values( $data['stats'] );
        $locations = self::locations( $stats, !empty( $data['isSCM'] ) );
        $device = self::deviceInfo( $root );
        $inventory = self::inventory( $root, $data['sections'] );
        $dir = dirname( __FILE__ );
        $diagram = $dir . '/../diagram';

        $h = function( $s ) { return htmlspecialchars( self::plain( $s ), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ); };

        // ---- the page data of the script: figures per location, chips per section
        $page = array( 'locations' => $locations, 'pills' => $data['pills'], 'phases' => self::PHASES );

        ob_start();
        ?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Profile Review</title>
<style>
<?php echo self::fontCss( $diagram . '/fonts/Lato' ); ?>
<?php echo (string)file_get_contents( $dir . '/spr2.css' ); ?>
</style>
</head>
<body class="light-mode">
<header class="sp2-banner">
    <h1>Security Posture Review (SPR) Helper Report</h1>
    <p>Generated: <?php echo $h( $device['time'] ); ?> &nbsp;|&nbsp; pan-os-php <?php echo $h( $device['tool'] ); ?> &nbsp;|&nbsp; type=securityprofile actions=exportSP2toHTML</p>
</header>
<div class="sp2-page">

<section class="sp2-card">
    <div class="sp2-card-head"><span>Device Information</span></div>
    <div class="sp2-info-grid">
<?php foreach( array( 'PLATFORM' => $device['platform'], 'PAN-OS' => $device['version'], 'HOSTNAME' => $device['hostname'], 'MANAGEMENT IP' => $device['ip'],
                      $device['subLabel'] => $device['sub'], 'MANAGED DEVICES' => $device['devices'], 'ANALYSIS TIME' => $device['time'], 'SOURCE FILE' => $device['source'] ) as $label => $value ): ?>
        <div class="sp2-info"><div class="sp2-info-label"><?php echo $h( $label ); ?></div><div class="sp2-info-value"><?php echo $h( $value ); ?></div></div>
<?php endforeach; ?>
    </div>
</section>

<section class="sp2-card">
    <div class="sp2-card-head"><span>Profile Inventory</span></div>
    <div class="sp2-inventory">
<?php foreach( $inventory as $label => $count ): ?>
        <span class="sp2-inv"><?php echo $h( $label ); ?> <b><?php echo $h( $count ); ?></b></span>
<?php endforeach; ?>
    </div>
</section>

<section class="sp2-card">
    <div class="sp2-card-head"><span>Security Rules (Scope)</span></div>
    <div class="sp2-scope">
<?php foreach( self::scopeTiles( $data['scope'], $device ) as $tile ): ?>
        <div class="sp2-tile">
<?php foreach( $tile as $i => $line ): ?>
            <div class="<?php echo $i === 0 ? 'sp2-tile-main' : 'sp2-tile-sub'; ?>"><span><?php echo $h( $line[0] ); ?></span><b><?php echo $h( $line[1] ); ?></b></div>
<?php endforeach; ?>
        </div>
<?php endforeach; ?>
    </div>
</section>

<?php echo self::section( 'sec-device-info', 'Device Information - ' . $device['groupsTitle'], self::groupTable( $root, $locations, $h ), count( $locations ) - 1, $h ); ?>

<div class="sp2-filter-row">
    <label for="sp2-location"><?php echo $h( $device['groupLabel'] ); ?>:</label>
    <select id="sp2-location">
<?php foreach( $locations as $i => $loc ): ?>
        <option value="<?php echo $i; ?>"><?php echo $h( $loc['label'] ); ?></option>
<?php endforeach; ?>
    </select>
    <span class="sp2-filter-note">the diagram, the figures of a section and the coverage tables follow the selection</span>
</div>

<div class="sp2-tabs" role="tablist">
<?php foreach( array( 'visibility', 'best-practice', 'adoption' ) as $phase ): ?>
    <button type="button" class="sp2-tab<?php echo $phase === 'visibility' ? ' sp2-tab-active' : ''; ?>" data-phase="<?php echo $phase; ?>" role="tab"><?php echo $h( self::PHASES[$phase]['tab'] ); ?></button>
<?php endforeach; ?>
</div>
<div class="sp2-dashboard-head"><span id="sp2-dashboard-title">Feature Adoption Dashboard - Visibility (Phase 1)</span></div>

<section class="sp2-chart-card">
    <div class="sp2-chart"><div id="chart"></div></div>
    <aside class="sp2-slices">
        <div class="sp2-slices-title"><span id="sp2-slices-title">Visibility slices</span></div>
        <div class="sp2-slices-buttons">
            <button type="button" id="sp2-slices-all">Enable all</button>
            <button type="button" id="sp2-slices-reset">Reset to defaults</button>
        </div>
        <div id="sp2-slices-list"></div>
    </aside>
</section>
<div id="tooltip" class="tooltip"></div>

<div class="sp2-bar"><button type="button" id="sp2-expand-all">Expand all</button></div>

<?php
        foreach( array( 'visibility', 'best-practice' ) as $phase )
        {
            print '<div class="sp2-pane" data-phase-pane="' . $phase . '"' . ( $phase === 'visibility' ? '' : ' hidden' ) . ">\n";
            foreach( $data['sections'] as $id => $section )
            {
                $title = str_replace( ' — ', ' - ', $section['title'] ) . ( $phase === 'best-practice' ? ' (Best Practice)' : '' );
                $rows = count( $section['rows'] );
                $inner = '<div class="sp2-chips" data-chips="' . $h( $id ) . '" data-chips-phase="' . $phase . '"></div>' . self::profileTable( $id, $section, $phase, $h );
                print self::section( $id . ( $phase === 'best-practice' ? '-bp' : '' ), $title, $inner, $rows, $h );
            }
            foreach( self::coverageSections( $phase ) as $id => $cov )
                print self::section( $id, $cov['title'], '<div data-coverage="' . $h( json_encode( $cov ) ) . '"></div>', max( 1, count( $locations ) - 1 ), $h );
            print "</div>\n";
        }
?>
<div class="sp2-pane" data-phase-pane="adoption" hidden></div>

</div>
<script><?php echo self::script( $diagram . '/d3.v7.min.js' ); ?></script>
<script><?php echo self::script( $diagram . '/diagram_script.js' ); ?></script>
<script>
// diagram_script.js starts a page of its own on load (sample buttons, first sample): not here
window.onload = null;
const SP2 = <?php echo json_encode( $page, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP ); ?>;
</script>
<script><?php echo self::script( $dir . '/spr2.js' ); ?></script>
</body>
</html>
<?php
        return (string)ob_get_clean();
    }

    /**
     * a text without the colours / bold of the terminal: the CLI marks names bold (PH::boldText) when TERM is an xterm -
     * the page shows the name only
     */
    private static function plain( $text ): string
    {
        return (string)preg_replace( '/\e\[[0-9;]*[A-Za-z]/', '', (string)$text );
    }

    /** the configuration the action runs on: Panorama, firewall or an SCM configuration */
    private static function root( $sub )
    {
        if( is_object( $sub ) && ( ( method_exists( $sub, 'isDeviceGroup' ) && $sub->isDeviceGroup() ) || ( method_exists( $sub, 'isVirtualSystem' ) && $sub->isVirtualSystem() ) ) && isset( $sub->owner ) )
            return $sub->owner;
        return $sub;
    }

    /**
     * the statistic blocks as the page needs them: label, the figures ("... calc", "... percentage", rule counts) and per
     * phase the components of the diagram with value, group, counter and whether the BP JSON includes them
     */
    private static function locations( array $stats, bool $isSCM ): array
    {
        PH::getBPjsonFile();
        $included = PH::$shadow_bp_jsonfile['included-in-bpa'] ?? array();
        $out = array();
        foreach( $stats as $i => $block )
        {
            $label = 'location ' . ( $i + 1 );
            if( preg_match( "/'([^']*)'/", self::plain( $block['header'] ?? '' ), $m ) )
                $label = $m[1];
            $figures = array();
            foreach( $block as $key => $value )
                if( is_scalar( $value ) && ( substr( $key, -5 ) === ' calc' || substr( $key, -11 ) === ' percentage' || strpos( $key, 'security rules' ) === 0 ) )
                    $figures[$key] = $value;
            $phases = array();
            foreach( array_keys( self::PHASES ) as $phase )
            {
                // which figure a component shows: the mapping of pan-os-php itself (StatsCompare::percentageFigures)
                $figureOf = class_exists( 'StatsCompare' ) ? StatsCompare::percentageFigures( $block, $phase ) : array();
                $phases[$phase] = array();
                foreach( $block['percentage'][$phase] ?? array() as $name => $details )
                {
                    $value = is_array( $details ) ? ( $details['value'] ?? 0 ) : $details;
                    $figure = $figureOf[$name] ?? null;
                    $phases[$phase][] = array(
                        'name' => $name,
                        'group' => is_array( $details ) && isset( $details['group'] ) ? $details['group'] : 'Security Profiles',
                        'value' => is_numeric( $value ) ? (int)$value : null,
                        'calc' => $figure !== null && isset( $block[$figure . ' calc'] ) ? (string)$block[$figure . ' calc'] : '',
                        'included' => ( $included[$phase][str_replace( '/', '_', $name )] ?? FALSE ) === TRUE,
                    );
                }
            }
            $out[] = array( 'label' => $label, 'full' => $i === 0, 'figures' => $figures, 'phases' => $phases );
        }
        return $out;
    }

    private static function deviceInfo( $root ): array
    {
        $isPanorama = is_object( $root ) && method_exists( $root, 'isPanorama' ) && $root->isPanorama();
        $isFirewall = is_object( $root ) && method_exists( $root, 'isFirewall' ) && $root->isFirewall();
        $text = function( string $path ) use ( $root ) {
            if( !isset( $root->xmlroot ) || !( $root->xmlroot instanceof DOMNode ) )
                return '';
            $xp = new DOMXPath( $root->xmlroot->ownerDocument );
            return trim( (string)$xp->evaluate( 'string(' . $path . ')' ) );
        };
        $version = isset( $root->version ) && is_numeric( $root->version ) ? intdiv( (int)$root->version, 10 ) . '.' . ( (int)$root->version % 10 ) : '-';
        $groups = array();
        if( $isPanorama && method_exists( $root, 'getDeviceGroups' ) )
            $groups = $root->getDeviceGroups();
        elseif( $isFirewall && method_exists( $root, 'getVirtualSystems' ) )
            $groups = $root->getVirtualSystems();
        $devices = '-';
        if( $isPanorama && isset( $root->managedFirewallsStore ) && method_exists( $root->managedFirewallsStore, 'getAll' ) )
            $devices = count( $root->managedFirewallsStore->getAll() );
        $assigned = 0;
        foreach( $groups as $g )
            if( $isPanorama && method_exists( $g, 'getDevicesInGroup' ) && count( $g->getDevicesInGroup() ) > 0 )
                $assigned++;
        $ip = $text( '/config/devices/entry/deviceconfig/system/ip-address' );
        if( $ip === '' && $text( '/config/devices/entry/deviceconfig/system/type/dhcp-client' ) !== '' )
            $ip = 'DHCP';
        $source = isset( PH::$args['in'] ) && is_string( PH::$args['in'] ) ? PH::$args['in'] : '';
        $source = strpos( $source, 'api://' ) === 0 ? 'API' : basename( $source );
        return array(
            'platform' => $isPanorama ? 'PANORAMA' : ( $isFirewall ? 'FIREWALL' : strtoupper( is_object( $root ) ? get_class( $root ) : '-' ) ),
            'version' => $version,
            'hostname' => $text( '/config/devices/entry/deviceconfig/system/hostname' ) ?: '-',
            'ip' => $ip ?: '-',
            'subLabel' => $isPanorama ? "DG's" : 'vSYS',
            'sub' => ( $isPanorama ? 'DGs: ' : 'vSYS: ' ) . count( $groups ),
            'groupLabel' => $isPanorama ? 'Device Group' : ( $isFirewall ? 'Virtual System' : 'Location' ),
            'groupsTitle' => $isPanorama ? 'Device Groups' : ( $isFirewall ? 'Virtual Systems' : 'Locations' ),
            'groups' => count( $groups ),
            'groupsAssigned' => $assigned,
            'isPanorama' => $isPanorama,
            'devices' => $devices,
            'time' => date( 'F j, Y \a\t H:i' ),
            'source' => $source ?: '-',
            'tool' => method_exists( 'PH', 'frameworkVersion' ) ? (string)PH::frameworkVersion() : '',
        );
    }

    /** number of profiles per type (the rows of the report without the row of rules with no profile), profile groups and log profiles */
    private static function inventory( $root, array $sections ): array
    {
        $names = array( 'sec-av' => 'Antivirus', 'sec-as' => 'Anti-Spyware', 'sec-vp' => 'Vulnerability', 'sec-url' => 'URL Filtering', 'sec-fb' => 'File Blocking',
            'sec-wf' => 'Wildfire', 'sec-avwf' => 'VirusAndWildfire', 'sec-dnssec' => 'DNS Security' );
        $out = array();
        foreach( $sections as $id => $section )
        {
            $n = 0;
            foreach( $section['rows'] as $row )
                if( !self::isBlankRow( $row ) )
                    $n++;
            $out[$names[$id] ?? $section['title']] = $n;
        }
        $subs = array( $root );
        foreach( array( 'getDeviceGroups', 'getVirtualSystems' ) as $method )
            if( is_object( $root ) && method_exists( $root, $method ) )
                $subs = array_merge( $subs, $root->$method() );
        foreach( array( 'SPGs' => 'securityProfileGroupStore', 'Log Forward' => 'LogProfileStore' ) as $label => $store )
        {
            $n = 0;
            foreach( $subs as $sub )
                if( is_object( $sub ) && isset( $sub->$store ) && method_exists( $sub->$store, 'getAll' ) )
                    $n += count( $sub->$store->getAll() );
            $out[$label] = $n;
        }
        return $out;
    }

    private static function isBlankRow( array $row ): bool
    {
        return ( $row['location'] ?? '' ) === 'N/A' && ( $row['profile'] ?? '' ) === 'blank';
    }

    /** the tiles of "Security Rules (Scope)": first line the total, then its parts */
    private static function scopeTiles( array $s, array $device ): array
    {
        $tiles = array(
            array( array( 'Security Rules Total', $s['total'] ), array( 'Enabled Rules', $s['enabled'] ), array( 'Disabled Rules', $s['disabled'] ) ),
            array( array( 'Rules (Action: Allow)', $s['allow'] ), array( 'Allow & Enabled', $s['allow_enabled'] ), array( 'Allow & Disabled', $s['allow_disabled'] ) ),
            array( array( 'Rules (Action: Deny)', $s['deny'] ), array( 'Deny & Enabled', $s['deny_enabled'] ), array( 'Deny & Disabled', $s['deny_disabled'] ) ),
        );
        if( $device['isPanorama'] )
        {
            $tiles[] = array( array( 'Device Groups Total', $device['groups'] ), array( 'Device is assigned', $device['groupsAssigned'] ), array( 'Device is not assigned', $device['groups'] - $device['groupsAssigned'] ) );
            $tiles[] = array( array( 'Managed Devices Total', $device['devices'] ) );
        }
        else
            $tiles[] = array( array( $device['groupsTitle'] . ' Total', $device['groups'] ) );
        return $tiles;
    }

    /** a section of the page: head line (title, number of rows, switch) and the body, closed at the start */
    private static function section( string $id, string $title, string $inner, int $rows, callable $h ): string
    {
        return '<section id="' . $h( $id ) . '" class="sp2-section sp2-collapsed">'
            . '<div class="sp2-section-head" role="button" tabindex="0" aria-expanded="false"><span class="sp2-section-title">' . $h( $title ) . '</span>'
            . '<span class="sp2-section-right"><span class="sp2-rows">' . $rows . ' of ' . $rows . ' rows</span><span class="sp2-toggle">&#9660;</span></span></div>'
            . '<div class="sp2-section-body">' . $inner . "</div></section>\n";
    }

    /** the locations of the configuration: name, parent, security rules, firewalls */
    private static function groupTable( $root, array $locations, callable $h ): string
    {
        $groups = array();
        if( is_object( $root ) && method_exists( $root, 'getDeviceGroups' ) )
            foreach( $root->getDeviceGroups() as $dg )
                $groups[$dg->name()] = $dg;
        $html = '<div class="sp2-table-wrap"><table class="sp2-table"><thead><tr><th>Location</th><th>Parent</th><th class="sp2-num"># Rules</th><th class="sp2-num"># Serial</th><th>Serial</th></tr></thead><tbody>';
        foreach( $locations as $loc )
        {
            if( $loc['full'] )
                continue;
            $dg = $groups[$loc['label']] ?? null;
            $parent = $dg !== null && isset( $dg->parentDeviceGroup ) && is_object( $dg->parentDeviceGroup ) ? $dg->parentDeviceGroup->name() : ( $dg !== null ? 'shared' : '' );
            $serials = $dg !== null && method_exists( $dg, 'getDevicesInGroup' ) ? array_keys( $dg->getDevicesInGroup() ) : array();
            $html .= '<tr><td class="sp2-strong">' . $h( $loc['label'] ) . '</td><td>' . $h( $parent ) . '</td><td class="sp2-num">' . $h( $loc['figures']['security rules'] ?? '' ) . '</td><td class="sp2-num">'
                . ( $dg !== null ? count( $serials ) : '' ) . '</td><td>' . $h( implode( ', ', array_map( 'strval', $serials ) ) ) . '</td></tr>';
        }
        return $html . '</tbody></table></div>';
    }

    /**
     * the columns of a profile table for a phase, from the keys of the section: location, profile, rule count, the
     * count of the phase, then per part its count and its detail text
     * @return array[] list of array( 'key', 'title', 'kind' => text | num | detail )
     */
    private static function columns( string $id, array $section, string $phase ): array
    {
        $word = self::PHASES[$phase]['word'];
        $bp = $phase === 'best-practice';
        $titles = array_combine( $section['keys'], $section['headers'] );
        $cols = array(
            array( 'key' => 'location', 'title' => 'Location', 'kind' => 'text' ),
            array( 'key' => 'profile', 'title' => $titles['profile'] ?? 'Profile Name', 'kind' => 'text' ),
            array( 'key' => 'count', 'title' => 'Total Rule Count', 'kind' => 'num' ),
            array( 'key' => $bp ? 'bp_pass' : 'visible', 'title' => '# Rules All ' . $word, 'kind' => 'num' ),
        );
        foreach( $section['keys'] as $key )
        {
            if( in_array( $key, array( 'location', 'profile', 'count', 'visible' ), TRUE ) || substr( $key, -7 ) === '_detail' || !in_array( $key, $section['numeric'], TRUE ) )
                continue;
            $name = $titles[$key];
            if( $name === 'Rules' )
                $name = ( self::RULES_PREFIX[$id] ?? '' ) . 'Rules';
            $cols[] = array( 'key' => ( $bp ? 'bp_' : '' ) . $key, 'title' => '# ' . $name . ' ' . $word, 'kind' => 'num' );
            if( in_array( $key . '_detail', $section['keys'], TRUE ) )
                $cols[] = array( 'key' => ( $bp ? 'bp_' : '' ) . $key . '_detail', 'title' => $titles[$key] . ' ' . self::PHASES[$phase]['not'], 'kind' => 'detail' );
        }
        return $cols;
    }

    private static function profileTable( string $id, array $section, string $phase, callable $h ): string
    {
        $cols = self::columns( $id, $section, $phase );
        $html = '<div class="sp2-table-wrap"><table class="sp2-table"><thead><tr>';
        foreach( $cols as $c )
            $html .= '<th class="' . ( $c['kind'] === 'num' ? 'sp2-num' : ( $c['kind'] === 'detail' ? 'sp2-detail-col' : '' ) ) . '">' . $h( $c['title'] ) . '</th>';
        $html .= '</tr></thead><tbody>';
        $sum = array();
        foreach( $section['rows'] as $row )
        {
            $blank = self::isBlankRow( $row );
            $html .= '<tr' . ( $blank ? ' class="sp2-blank"' : '' ) . ' data-location="' . $h( $row['location'] ?? '' ) . '">';
            foreach( $cols as $c )
            {
                $value = $row[$c['key']] ?? '';
                if( $c['kind'] === 'num' )
                {
                    if( is_numeric( $value ) )
                        $sum[$c['key']] = ( $sum[$c['key']] ?? 0 ) + (int)$value;
                    $html .= '<td class="sp2-num">' . $h( $value ) . '</td>';
                }
                elseif( $c['kind'] === 'detail' )
                    $html .= '<td class="sp2-detail">' . ( $blank ? '' : self::detail( (string)$value, $phase, $h ) ) . '</td>';
                else
                    $html .= '<td class="sp2-strong">' . $h( $blank ? ( $c['key'] === 'location' ? 'N/A' : 'rules without a profile' ) : $value ) . '</td>';
            }
            $html .= '</tr>';
        }
        $html .= '</tbody><tfoot><tr><td class="sp2-strong">Subtotal</td><td></td>';
        foreach( array_slice( $cols, 2 ) as $c )
            $html .= '<td class="sp2-num">' . ( $c['kind'] === 'num' ? ( $sum[$c['key']] ?? 0 ) : '' ) . '</td>';
        return $html . '</tr></tfoot></table></div>';
    }

    /** a detail text: compliant in green; one short line as it is; several lines behind "n elements ..." */
    private static function detail( string $text, string $phase, callable $h ): string
    {
        $text = trim( $text );
        if( $text === '' || $text === 'N/A' )
            return '<span class="sp2-na">' . $h( $text ) . '</span>';
        if( $text === 'Compliant' || $text === 'BP Compliant' )
            return '<span class="sp2-ok">' . $h( self::PHASES[$phase]['ok'] ) . '</span>';
        $lines = array_values( array_filter( array_map( 'trim', preg_split( '/\R/', $text ) ), 'strlen' ) );
        // columns of the text are aligned with several blanks: one is enough here
        $lines = array_map( function( $l ) { return preg_replace( '/\s{2,}/', ' ', $l ); }, $lines );
        if( count( $lines ) === 1 && strlen( $lines[0] ) <= 60 )
            return '<span class="sp2-note">' . $h( $lines[0] ) . '</span>';
        $n = count( $lines );
        $list = '';
        foreach( $lines as $line )
            $list .= '<li>' . $h( $line ) . '</li>';
        return '<details class="sp2-more"><summary>' . $n . ' element' . ( $n === 1 ? '' : 's' ) . ' ' . $h( self::PHASES[$phase]['not'] ) . '</summary><ul>' . $list . '</ul></details>';
    }

    /** the coverage tables of a phase: title, the figure ("<figure> calc" = pass/total) and the titles of the columns */
    private static function coverageSections( string $phase ): array
    {
        if( $phase === 'best-practice' )
            return array(
                'sec-logging-bp' => array( 'title' => 'Logging (Best Practice)', 'figure' => 'log at not start', 'total' => 'Total Rule Count', 'pass' => '# Session-Start Logging OFF', 'fail' => '# Session-Start Logging ON' ),
            );
        return array(
            'sec-log-forwarding' => array( 'title' => 'Log Forwarding - Security Rules', 'figure' => 'log prof set', 'total' => 'Total', 'pass' => '# With LFP', 'fail' => '# No LFP' ),
            'sec-zone-protection' => array( 'title' => 'Zone Protection', 'figure' => 'zone protection', 'total' => 'Total Rules', 'pass' => '# Zone-Protected', 'fail' => '# Not-Protected' ),
            'sec-logging' => array( 'title' => 'Logging', 'figure' => 'log at end', 'total' => 'Total Rule Count', 'pass' => '# Logging at Session End', 'fail' => '# Not Logging at Session End' ),
        );
    }

    /** the font Lato of the diagram: its stylesheet with the font files as data: URLs (the page is one file) */
    private static function fontCss( string $dir ): string
    {
        $css = (string)@file_get_contents( $dir . '/lato-local.css' );
        return (string)preg_replace_callback( '/url\(([A-Za-z0-9_.-]+\.ttf)\)/', function( $m ) use ( $dir ) {
            $font = @file_get_contents( $dir . '/' . $m[1] );
            return $font === FALSE ? $m[0] : 'url(data:font/ttf;base64,' . base64_encode( $font ) . ')';
        }, $css );
    }

    /** a script file for an inline <script>: never ended early by its own text */
    private static function script( string $file ): string
    {
        return str_ireplace( '</script', '<\/script', (string)@file_get_contents( $file ) );
    }
}
