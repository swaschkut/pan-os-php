<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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

require_once dirname(__FILE__) . '/../../lib/misc-classes/PanwData.php';

/**
 * type=panw-data - public data of Palo Alto Networks as a local cache (PanwData): show, update (download), pack / unpack
 * (an installation without internet).
 *
 *   pan-os-php type=panw-data                                   the sources and the state of their cache
 *   pan-os-php type=panw-data source=panos-release-notes [release=11.2] [kind=known|addressed] [id=PAN-123] [search=text] [limit=50] [offset=0] [json-out=<file>]
 *   pan-os-php type=panw-data source=security-advisories [affects="PAN-OS 11.2.5-h2"] [product=PAN-OS] [severity=CRITICAL] [id=CVE-…] [search=text]
 *   pan-os-php type=panw-data source=threat-vault [id=<signature>] [name=<words>] [cve=CVE-2024-3400] [hash=<sha256|md5>] [category=vulnerability]
 *   pan-os-php type=panw-data source=threat-vault what=cve-coverage cve=CVE-2024-3400 | what=history id=<signature> history_type=antivirus|wildfire
 *       | what=release-notes content_version=8446 | what=edl edl=panw-known-ip-list [content_version=latest]
 *       live, with the key store entry threatvault-apikey (threatvault-apikey=<key> stores it)
 *   pan-os-php type=panw-data source=panos-features [panos=12.1] [kind="new feature"|"changed default"] [search=text]   new features and
 *       changes to default behavior per PAN-OS version
 *   pan-os-php type=panw-data source=hardware [family="PA-3400 Series"] [kind=Firewall] [state=end of sale] [search=PA-3220]
 *   pan-os-php type=panw-data source=vm-series | eol-announcements | eol-hardware [state=…] | eol-software [product="PAN-OS & Panorama"] [version=11.2] [state=…]
 *   pan-os-php type=panw-data source=panos-release-notes update [full] [start=<url>]
 *   pan-os-php type=panw-data source=panos-release-notes pack=<file.zip>
 *   pan-os-php type=panw-data source=panos-release-notes unpack=<file.zip>
 *   pan-os-php type=panw-data export=<file.zip>                 every source with data into one zip (export.json: date of the
 *       export, the sources with the date of their data) - never Threat Vault (live), never a key / sign-in
 *   pan-os-php type=panw-data import=<file.zip> [newer] [source=<id>]   an export back: every source checked first, then
 *       all replaced (an error changes nothing); newer: only sources newer than the ones in dir=; source=: only this one
 *   pan-os-php type=panw-data sso=login app=support-portal   the sign-in for the customer support portal (its own)
 *   pan-os-php type=panw-data source=support-assets sync [full] [csp=<CSP account>] [parallel=8] [store=<folder>]
 *       the copy of the support portal for you (store=, default ~/.pan-os-php/support-portal): accounts, assets with
 *       licences / auth codes / address, members - the details of 8 assets at once; again only what is older than 24 h
 *   pan-os-php type=panw-data source=support-assets|support-members|support-accounts|support-devices [csp=] [serial=] [search=] [csv-out=]
 *       the rows of the copy (fast, no portal); refresh serial=<sn>: the details of one asset again; live: ask the portal
 *   pan-os-php type=panw-data source=support-devices licences serial=<sn> [csp=] [outdir=<folder>]
 *       the licence files of a device from the portal (kept in the copy) into <folder>/<serial>/ - for a firewall without
 *       internet: Device > Licenses > Manually upload license key
 *   pan-os-php type=panw-data source=support-updates [kind=software|dynamic] [content=<platform / content>] [release=all|preferred|base|latest|base-latest] [csp=]
 *       the Updates page: software (PAN-OS, GlobalProtect, … of your platforms) or dynamic updates (Apps + Threats, …)
 *   pan-os-php type=panw-data source=support-updates download file=<file> [kind=] [content=] [csp=] [outdir=<folder>]
 *       a file of it into <folder> (default: the current folder), its SHA-256 checked against the one of the portal
 *   pan-os-php type=panw-data source=ngfw-credits calc product=vmseries|airs-firewall instances=2 vcpus=8 [subscriptions=atp,auf,awf,adns]
 *       [management=panorama] [support=premium] [fedramp]   the credits of a software firewall (the Software NGFW credits
 *       estimator of Palo Alto Networks, its values from the cache: source=ngfw-credits update)
 *   pan-os-php type=panw-data source=ngfw-credits calc product=cngfw-aws|cngfw-azure resources=2 [sku=base|standard|premium]
 *       [az=3] [traffic=<GB per month>] [subscriptions=atp,auf] [management=panorama|scm] [support=] [egress_region=eu-central-1
 *       egress_traffic=<GB per month>] [eips=<managed EIPs>]   Cloud NGFW: Software NGFW credits, Cloud NGFW credits, USD per month
 *   pan-os-php type=panw-data source=training-credits calc seats=learning-subscription:5,c1:2,cs4:3   training credits of the
 *       seats per item (the IDs: source=training-credits) and the estimated price
 *   pan-os-php type=panw-data source=support-devices device serial=<serial> [csp=] [json-out=]   everything about one device:
 *       device and licences (copy), hardware of exactly its model, PAN-OS (end of life, advisories, known issues)
 *   pan-os-php type=panw-data source=support-updates kind=software model=PA-3220 [release=base-latest]   the PAN-OS releases
 *       of a firewall model (its platform)
 *   pan-os-php type=panw-data source=support-devices expiry [csp=] [days=90] [in=<Panorama configuration | show devices all.xml>]
 *       [out=<report.html>] [csv-out=] [json-out=]   the registered devices with their licences and when they end; with in=
 *       which of them the Panorama manages and which managed devices are not registered (from the copy)
 *   pan-os-php type=panw-data fleet in=api://<panorama>|in=<show devices all.xml> [out=<report.html>] [csv-out=] [json-out=]
 *       PAN-OS and content of the firewalls of a Panorama: advisories and the version that fixes them, end of life,
 *       preferred release, newest content, HA peers with other versions, the offline update package (sso=login: portal)
 *   csv-out=<file>: the rows as CSV (header: the labels of the columns) - next to json-out=<file>
 *   dir=<folder>: the cache (default PANOSPHP_PANW_DATA_DIR, else lib/resources/panw-data - the data shipped with pan-os-php)
 *   pages-dir=<folder>: read the pages from a folder (<folder>/<host>/<path>) instead of the internet (tests)
 */
class PANWDATA__
{
    const ARGS = array( 'source', 'update', 'full', 'start', 'dir', 'pack', 'unpack', 'export', 'import', 'newer', 'release', 'kind', 'id', 'search', 'affects', 'product', 'severity', 'limit', 'offset',
        'name', 'cve', 'hash', 'category', 'what', 'history_type', 'content_version', 'edl', 'threatvault-apikey', 'sso', 'app', 'user', 'source_type', 'csv-out', 'sync', 'refresh', 'store', 'live', 'parallel', 'serial',
        'licences', 'outdir', 'download', 'file', 'calc', 'device', 'fleet', 'in', 'out', 'expiry', 'days',
        'json-out', 'pages-dir', 'shadow-json', 'help' );

    function __construct()
    {
        // the arguments of the tool and the filters of every source (a new source brings its filters)
        $allowed = self::ARGS;
        foreach( PanwData::sources() as $s )
            foreach( array_merge( array_keys( $s->filters() ), array_keys( $s->calcForm( null ) ) ) as $k )
                if( $k !== 'q' && !in_array( $k, $allowed, TRUE ) )
                    $allowed[] = $k;
        foreach( array_keys( PH::$args ) as $a )
            if( !in_array( $a, $allowed, TRUE ) )
                derr( "type=panw-data: unsupported argument '" . $a . "' (" . implode( ', ', $allowed ) . ")", null, FALSE );
        if( isset( PH::$args['help'] ) )
        {
            $this->help();
            return;
        }
        $root = isset( PH::$args['dir'] ) && PH::$args['dir'] !== '' ? rtrim( (string)PH::$args['dir'], '/' ) : PanwData::path();
        $id = PH::$args['source'] ?? null;
        try
        {
            if( isset( PH::$args['sso'] ) )
            {
                $this->sso( (string)PH::$args['sso'] );
                return;
            }
            if( isset( PH::$args['export'] ) )
            {
                $this->export( $root, (string)PH::$args['export'] );
                return;
            }
            if( isset( PH::$args['import'] ) )
            {
                $this->import( $root, (string)PH::$args['import'], $id === null || $id === '' ? null : (string)$id );
                return;
            }
            if( isset( PH::$args['fleet'] ) )
            {
                $this->fleet( $root );
                return;
            }
            if( $id === null || $id === '' )
            {
                $this->listSources( $root );
                return;
            }
            $src = PanwData::source( (string)$id );
            // the support portal: the copy of the user (store=), filled by sync - live= asks the portal directly
            if( in_array( $src->id(), array( 'support-accounts', 'support-assets', 'support-members', 'support-devices' ), TRUE ) && !isset( PH::$args['live'] ) )
                $this->support( $src, $root );
            elseif( $src->id() === 'support-updates' && isset( PH::$args['download'] ) )
                $this->supportDownload();
            elseif( isset( PH::$args['calc'] ) )
                $this->calc( $root, $src );
            elseif( $src->mode() === 'live' )
                $this->live( $src );
            elseif( isset( PH::$args['update'] ) )
                $this->update( $root, (string)$id );
            elseif( isset( PH::$args['pack'] ) )
            {
                $n = PanwData::pack( $root, (string)$id, (string)PH::$args['pack'] );
                PH::print_stdout( "packed " . $id . " (" . $n . " data files) into " . PH::$args['pack'] );
            }
            elseif( isset( PH::$args['unpack'] ) )
            {
                $meta = PanwData::unpack( (string)PH::$args['unpack'], $root, (string)$id );
                PH::print_stdout( "installed " . $id . " from " . PH::$args['unpack'] . " (updated " . date( 'Y-m-d H:i', (int)( $meta['updated'] ?? 0 ) ) . ") into " . $root );
            }
            else
                $this->show( $root, (string)$id );
        }
        catch( InvalidArgumentException | RuntimeException $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }
    }

    function endOfScript()
    {
    }

    private function help(): void
    {
        PH::print_stdout( "type=panw-data - public data of Palo Alto Networks as a local cache" );
        foreach( PanwData::sources() as $id => $s )
        {
            PH::print_stdout( " source=" . $id . ": " . $s->description() . " (downloads from " . implode( ', ', $s->hosts() ) . ")" );
            PH::print_stdout( "   filters: " . implode( ' ', array_map( function( $k ) { return ( $k === 'q' ? 'search' : $k ) . '='; }, array_keys( $s->filters() ) ) ) );
            if( $s->calcForm( null ) !== array() )
                PH::print_stdout( "   calc: " . implode( ' ', array_map( function( $k, $f ) { return $k . ( ( $f['kind'] ?? '' ) === 'bool' ? '' : '=' ); }, array_keys( $s->calcForm( null ) ), $s->calcForm( null ) ) ) );
        }
        PH::print_stdout( " update [full] [start=<url>] | pack=<zip> | unpack=<zip> | limit= offset= json-out=<file> csv-out=<file>" );
        PH::print_stdout( " export=<zip> (all sources with data, dated) | import=<zip> [newer] [source=<id>]" );
        PH::print_stdout( " support portal: sso=login app=support-portal | source=support-assets sync [full] [csp=] | source=support-devices licences serial=<sn> [outdir=]"
            . " | source=support-updates [kind=software|dynamic] [content=] [release=all|preferred|base|latest|base-latest] | source=support-updates download file=<file> [kind=] [content=] [outdir=]" );
        PH::print_stdout( " dir=<folder> (default: PANOSPHP_PANW_DATA_DIR, else " . PanwData::path() . ")" );
    }

    private function export( string $root, string $zip ): void
    {
        if( $zip === '' || is_dir( $zip ) )
            $zip = ( $zip === '' ? '.' : rtrim( $zip, '/' ) ) . '/' . PanwData::exportName( time() );
        $m = PanwData::export( $zip, function( string $id ) use ( $root ): string { return $root; }, array( 'version' => PH::frameworkVersion() ) );
        PH::print_stdout( "exported " . count( $m['sources'] ) . " sources (export of " . $m['date'] . ") into " . $zip . ":" );
        foreach( $m['sources'] as $id => $one )
            PH::print_stdout( " - " . str_pad( $id, 22 ) . " updated " . ( $one['updated'] ? date( 'Y-m-d H:i', $one['updated'] ) : '?' ) . " (" . $one['files'] . " files)" );
    }

    private function import( string $root, string $zip, ?string $only ): void
    {
        if( $only !== null )
            PanwData::source( $only );
        $opt = array( 'newer' => isset( PH::$args['newer'] ) );
        if( $only !== null )
            $opt['only'] = array( $only );
        $r = PanwData::import( $zip, $root, $opt );
        PH::print_stdout( "export of " . ( $r['date'] !== '' ? $r['date'] : '?' ) . " - " . $zip . " into " . $root . ":" );
        foreach( $r['sources'] as $id => $one )
            PH::print_stdout( " - " . str_pad( $id, 22 ) . " " . str_pad( $one['state'], 13 ) . " updated " . ( $one['updated'] ? date( 'Y-m-d H:i', $one['updated'] ) : '?' )
                . ( $one['state'] === 'older' ? ' (installed: ' . date( 'Y-m-d H:i', (int)$one['installed'] ) . ')' : '' ) . ( $one['state'] === 'unknown' ? ' (not known to this pan-os-php)' : '' ) );
    }

    private function listSources( string $root ): void
    {
        PH::print_stdout( "PANW data in " . $root . ":" );
        foreach( PanwData::sources() as $id => $s )
        {
            PH::print_stdout( " - " . str_pad( $id, 22 ) . " " . $s->title() );
            if( $s->mode() === 'live' )
            {
                PH::print_stdout( "   live - asked with your key (key store entry " . $s->keyName() . ")" );
                continue;
            }
            $m = PanwData::meta( $root, $id );
            PH::print_stdout( "   " . ( $m === null ? 'no data - update or unpack=' : 'updated ' . date( 'Y-m-d H:i', (int)( $m['updated'] ?? 0 ) ) . ' (' . ( $m['origin'] ?? '?' ) . ')'
                    . ( isset( $m['issues'] ) ? ', ' . $m['issues'] . ' rows' : ( isset( $m['rows'] ) ? ', ' . $m['rows'] . ' rows' : '' ) ) . ( !empty( $m['warnings'] ) ? ', ' . count( $m['warnings'] ) . ' warnings' : '' ) ) );
        }
    }

    private function update( string $root, string $id ): void
    {
        $fetch = isset( PH::$args['pages-dir'] ) ? PanwData::folderFetcher( (string)PH::$args['pages-dir'] ) : null;
        $opt = array( 'full' => isset( PH::$args['full'] ) );
        if( isset( PH::$args['start'] ) )
            $opt['start'] = array_filter( explode( ',', (string)PH::$args['start'] ) );
        PH::print_stdout( "update " . $id . " into " . $root . " ..." );
        $meta = PanwData::update( $root, $id, $fetch, $opt, function( string $line ) { PH::print_stdout( "  " . $line ); } );
        PH::print_stdout( "done: " . json_encode( array_intersect_key( $meta, array_flip( array( 'releases', 'issues', 'rows' ) ) ) ) );
        foreach( (array)( $meta['warnings'] ?? array() ) as $w )
            PH::print_stdout( "  WARNING " . $w );
    }

    /** an entry of the key store (null: none) - without asking */
    private static function keyGet( string $name ): ?string
    {
        PanAPIConnector::loadConnectorsFromUserHome();
        foreach( PanAPIConnector::$savedConnectors as $c )
            if( strtolower( (string)$c->apihost ) === $name && (string)$c->apikey !== '' )
                return (string)$c->apikey;
        return null;
    }

    /** an entry of the key store set (one line: no ':' or line break in the value) */
    private static function keySet( string $name, ?string $value ): void
    {
        PanAPIConnector::loadConnectorsFromUserHome();
        PanAPIConnector::$savedConnectors = array_values( array_filter( PanAPIConnector::$savedConnectors, function( $c ) use ( $name ) {
            return strtolower( (string)$c->apihost ) !== $name;
        } ) );
        if( $value !== null )
            PanAPIConnector::$savedConnectors[] = new PanAPIConnector( $name, $value );
        PanAPIConnector::saveConnectorsToUserHome();
    }

    /** a line typed by the user (hidden: a password) */
    private static function ask( string $prompt, bool $hidden = FALSE ): string
    {
        fwrite( STDOUT, $prompt );
        $tty = $hidden && function_exists( 'posix_isatty' ) && posix_isatty( STDIN );
        if( $tty )
            shell_exec( 'stty -echo' );
        $line = fgets( STDIN );
        if( $tty )
        {
            shell_exec( 'stty echo' );
            fwrite( STDOUT, "\n" );
        }
        return trim( (string)$line );
    }

    /**
     * sso=login [user=<email>] [app=threat-vault|support-portal]: the sign-in at Palo Alto Networks for an application
     * (default threat-vault; the support portal asks for it again) - the password is asked (or the kept one), the second
     * factor chosen and its code typed here; the session goes into the key store (panw-sso-session), user name + password
     * as well (panw-sso-login). sso=logout: the session away; sso=forget: also user name + password
     */
    private function sso( string $what ): void
    {
        PanwData::source( 'threat-vault-web' );
        if( $what === 'logout' || $what === 'forget' )
        {
            self::keySet( 'panw-sso-session', null );
            if( $what === 'forget' )
                self::keySet( 'panw-sso-login', null );
            PH::print_stdout( "Palo Alto Networks sign-in: " . ( $what === 'forget' ? 'session, user name and password' : 'session' ) . " removed from the key store" );
            return;
        }
        if( $what !== 'login' )
            throw new InvalidArgumentException( 'sso=login | logout | forget' );
        $kept = json_decode( (string)base64_decode( substr( (string)self::keyGet( 'panw-sso-login' ), 4 ), TRUE ), TRUE );
        $user = isset( PH::$args['user'] ) && is_string( PH::$args['user'] ) && PH::$args['user'] !== '' ? PH::$args['user'] : (string)( $kept['u'] ?? '' );
        if( $user === '' )
            $user = self::ask( 'Palo Alto Networks user name (email): ' );
        $pw = $user === (string)( $kept['u'] ?? '' ) ? (string)( $kept['p'] ?? '' ) : '';
        if( $pw === '' )
            $pw = self::ask( 'password of ' . $user . ': ', TRUE );
        $sso = new PanwSso( self::keyGet( 'panw-sso-session' ) );
        $app = isset( PH::$args['app'] ) && is_string( PH::$args['app'] ) && PH::$args['app'] !== '' ? PH::$args['app'] : 'threat-vault';
        $st = $sso->start( PanwSso::appUrl( $app ), $user, $pw );
        for( $i = 0; $i < 5 && $st['step'] !== 'done'; $i++ )
        {
            if( $st['step'] === 'select' )
            {
                foreach( $st['options'] as $n => $o )
                    PH::print_stdout( "  " . ( $n + 1 ) . ") " . $o['label'] );
                $n = (int)self::ask( 'second factor (number): ' ) - 1;
                if( !isset( $st['options'][$n] ) )
                    throw new InvalidArgumentException( 'no such choice' );
                $st = $sso->select( $st, $st['options'][$n]['id'] );
            }
            else
                $st = $sso->answer( $st, self::ask( 'code - ' . ( $st['label'] ?? 'second factor' ) . ': ' ) );
        }
        if( $st['step'] !== 'done' )
            throw new RuntimeException( 'sign-in not finished' );
        self::keySet( 'panw-sso-session', $sso->session() );
        self::keySet( 'panw-sso-login', 'b64.' . base64_encode( json_encode( array( 'p' => $pw, 'u' => $user ), JSON_UNESCAPED_SLASHES ) ) );
        PH::print_stdout( "signed in at Palo Alto Networks as " . $user . " for " . PanwSso::APPS[$app]['title'] . " - session in the key store (panw-sso-session)" );
    }

    /**
     * the support portal from the copy of the user (PanwSupportStore, store=<folder>, default ~/.pan-os-php/support-portal):
     * sync [full] - fills it from the portal (the session of sso=login app=support-portal); refresh serial=<sn> - the
     * details of one asset again; else the rows of the copy (fast; csp= serial= search= csv-out= json-out=)
     */
    private function support( PanwDataSource $src, string $root ): void
    {
        require_once dirname( __FILE__ ) . '/../../lib/misc-classes/panw-data/PanwSupportStore.php';
        $dir = isset( PH::$args['store'] ) && is_string( PH::$args['store'] ) && PH::$args['store'] !== '' ? PH::$args['store'] : rtrim( (string)getenv( 'HOME' ), '/' ) . '/.pan-os-php/support-portal';
        $store = new PanwSupportStore( $dir );
        $csp = isset( PH::$args['csp'] ) && is_string( PH::$args['csp'] ) ? trim( PH::$args['csp'] ) : '';
        // expiry: the registered devices with their licences and when they end (+ in=<Panorama configuration | show
        // devices all>: which devices the Panorama manages) - from the copy, no request to the portal
        if( isset( PH::$args['expiry'] ) )
        {
            require_once dirname( __FILE__ ) . '/../../lib/misc-classes/panw-data/PanwLicenceReport.php';
            $c = $csp !== '' ? PanwSupportPortal::cspId( $csp ) : (string)( ( $store->accounts() ?? array() )['default'] ?? '' );
            if( $c === '' || $store->devices( $c ) === array() )
                throw new InvalidArgumentException( 'expiry: no devices in the copy' . ( $c !== '' ? ' of account ' . $c : '' ) . ' - pan-os-php type=panw-data source=support-assets sync [csp=]' );
            $managed = null;
            if( isset( PH::$args['in'] ) && is_string( PH::$args['in'] ) && PH::$args['in'] !== '' )
                $managed = PanwLicenceReport::managed( PH::$args['in'] );
            $live = array();
            foreach( array_keys( $store->devices( $c ) ) as $sn )
                if( ( $l = $store->deviceLive( $c, (string)$sn ) ) !== null )
                    $live[(string)$sn] = $l;
            $rep = PanwLicenceReport::build( $store->devices( $c ), $store->assets( $c ), $live, $managed, gmdate( 'Y-m-d' ), (int)( PH::$args['days'] ?? 90 ) );
            foreach( $rep['devices'] as $d )
                PH::print_stdout( sprintf( "%-16s %-10s %-24s licences:%-3d expired:%-2d ending:%-2d next end: %s%s", $d['serial'], $d['model'], $d['name'], $d['licences'],
                    $d['expired'], $d['soon'], $d['next_end'] !== '' ? $d['next_end'] . ' (' . $d['next_days'] . ' days)' : '-', $d['in_panorama'] !== '' ? ' in Panorama: ' . $d['in_panorama'] : '' ) );
            foreach( $rep['unregistered'] as $u )
                PH::print_stdout( "managed by the Panorama, not registered in " . $c . ": " . $u['serial'] . ( $u['hostname'] !== '' ? ' (' . $u['hostname'] . ')' : '' ) );
            PH::print_stdout( json_encode( $rep['summary'] ) );
            $meta = 'CSP account ' . $c . ', as of ' . gmdate( 'Y-m-d' ) . ', warning ' . $rep['warn'] . ' days, pan-os-php type=panw-data source=support-devices expiry';
            foreach( array( 'out' => function() use ( $rep, $meta ) { return PanwLicenceReport::html( $rep, 'Registered devices and their licences', $meta ); },
                'csv-out' => function() use ( $rep ) { return PanwLicenceReport::csv( $rep ); },
                'json-out' => function() use ( $rep ) { return json_encode( $rep, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n"; } ) as $arg => $f )
                if( isset( PH::$args[$arg] ) && is_string( PH::$args[$arg] ) && PH::$args[$arg] !== '' )
                {
                    file_put_contents( PH::$args[$arg], $f() );
                    PH::print_stdout( "written: " . PH::$args[$arg] );
                }
            return;
        }
        // device serial=: everything about one device (the device page of the config viewer) - from the copy and the
        // cached PANW data, no request to the portal
        if( isset( PH::$args['device'] ) )
        {
            require_once dirname( __FILE__ ) . '/../../lib/misc-classes/panw-data/PanwDeviceOverview.php';
            $c = $csp !== '' ? PanwSupportPortal::cspId( $csp ) : (string)( ( $store->accounts() ?? array() )['default'] ?? '' );
            $serial = trim( (string)( PH::$args['serial'] ?? '' ) );
            if( $c === '' || $serial === '' )
                throw new InvalidArgumentException( 'device: source=support-devices device serial=<serial> [csp=] - from the copy (sync first)' );
            $dev = null;
            foreach( $store->devices( $c ) as $sn => $r )
                if( strcasecmp( (string)$sn, $serial ) === 0 )
                    $dev = $r;
            if( $dev === null )
                throw new InvalidArgumentException( 'device: ' . $serial . ' is not in the copy of account ' . $c . ' (source=support-devices sync)' );
            $asset = null;
            foreach( $store->assets( $c ) as $sn => $r )
                if( strcasecmp( (string)$sn, $serial ) === 0 )
                    $asset = $r;
            $o = PanwDeviceOverview::build( $dev, function( string $id ) use ( $root ): ?string { return PanwData::meta( $root, $id ) !== null ? $root . '/' . $id : null; },
                $asset, $store->licences( $c, (string)$dev['serial'] ), $store->deviceLive( $c, (string)$dev['serial'] ) );
            if( isset( PH::$args['json-out'] ) )
            {
                file_put_contents( (string)PH::$args['json-out'], json_encode( $o, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
                PH::print_stdout( "written: " . PH::$args['json-out'] );
                return;
            }
            foreach( $o['sections'] as $sec )
            {
                PH::print_stdout( "" );
                PH::print_stdout( "== " . $sec['title'] );
                foreach( (array)( $sec['facts'] ?? array() ) as $f )
                    PH::print_stdout( " " . $f['label'] . ": " . str_replace( "\n", ', ', $f['value'] ) );
                foreach( array( 'table', 'compare' ) as $k )
                    if( isset( $sec[$k] ) )
                        foreach( $sec[$k]['rows'] as $row )
                        {
                            $line = array();
                            foreach( $sec[$k]['columns'] as $ck => $label )
                                if( ( $v = self::cell( $row[$ck] ?? '' ) ) !== '' )
                                    $line[] = ( $k === 'compare' && $ck !== 'feature' && $ck !== 'group' ? '' : $label . ': ' ) . $v;
                            if( $line )
                                PH::print_stdout( " - " . implode( ' | ', $line ) );
                        }
                foreach( (array)( $sec['notes'] ?? array() ) as $n )
                    PH::print_stdout( " note: " . $n );
            }
            return;
        }
        if( isset( PH::$args['sync'] ) || isset( PH::$args['refresh'] ) || isset( PH::$args['licences'] ) )
        {
            $key = (string)self::keyGet( 'panw-sso-session' );
            if( $key === '' )
                throw new InvalidArgumentException( 'support portal: sign in first - pan-os-php type=panw-data sso=login app=support-portal' );
            $sso = new PanwSso( $key );
            try
            {
                if( isset( PH::$args['licences'] ) )
                {
                    if( $src->id() !== 'support-devices' )
                        throw new InvalidArgumentException( 'licences: source=support-devices licences serial=<serial>' );
                    $c = $csp !== '' ? PanwSupportPortal::cspId( $csp ) : (string)( ( $store->accounts() ?? array() )['default'] ?? '' );
                    if( $c === '' )
                        throw new InvalidArgumentException( 'support portal: no copy yet - sync first (csp=)' );
                    $l = $store->fetchLicences( $sso, $c, (string)( PH::$args['serial'] ?? '' ) );
                    $out = rtrim( isset( PH::$args['outdir'] ) && is_string( PH::$args['outdir'] ) && PH::$args['outdir'] !== '' ? PH::$args['outdir'] : '.', '/' ) . '/' . $l['serial'];
                    if( !is_dir( $out ) && !@mkdir( $out, 0700, TRUE ) && !is_dir( $out ) )
                        throw new RuntimeException( $out . ' can not be made' );
                    foreach( $l['files'] as $f )
                    {
                        if( !isset( $f['content'] ) )
                        {
                            PH::print_stdout( " - " . $f['name'] . ": " . ( $f['error'] ?? 'no file' ) );
                            continue;
                        }
                        file_put_contents( $out . '/' . $f['file'], (string)$f['content'] );
                        @chmod( $out . '/' . $f['file'], 0600 );
                        PH::print_stdout( " - " . $f['file'] . "  " . $f['name'] . ( $f['until'] !== '' ? " - until " . $f['until'] : "" ) );
                    }
                    PH::print_stdout( "licence files of " . $l['serial'] . " in " . $out . " (Device > Licenses > Manually upload license key)" );
                }
                elseif( isset( PH::$args['refresh'] ) )
                {
                    $r = $store->refresh( $sso, PanwSupportPortal::cspId( $csp ), (string)( PH::$args['serial'] ?? '' ) );
                    PH::print_stdout( "refreshed: " . $r['serial'] . " - " . $r['model'] );
                }
                else
                {
                    $m = $store->sync( $sso, $csp, array( 'full' => isset( PH::$args['full'] ), 'parallel' => (int)( PH::$args['parallel'] ?? 8 ) ),
                        function( string $line ) { PH::print_stdout( " - " . $line ); } );
                    PH::print_stdout( "support portal, CSP account " . $m['csp'] . ": " . $m['state'] . " - " . $m['assets'] . " assets (" . $m['with_details'] . " with details), "
                        . ( $m['members'] ?? '?' ) . " members, " . $m['seconds'] . " s - copy in " . $dir );
                }
            }
            finally
            {
                // the session afterwards (its cookies change)
                self::keySet( 'panw-sso-session', $sso->session() );
            }
            return;
        }
        $what = array( 'support-accounts' => 'accounts', 'support-assets' => 'assets', 'support-members' => 'members', 'support-devices' => 'devices' )[$src->id()];
        $t = $store->table( $what, $csp, array( 'serial' => (string)( PH::$args['serial'] ?? '' ), 'q' => (string)( PH::$args['search'] ?? '' ) ),
            (int)( PH::$args['offset'] ?? 0 ), isset( PH::$args['limit'] ) ? (int)PH::$args['limit'] : 100000 );
        if( $t['csp'] === '' && $what !== 'accounts' )
            throw new InvalidArgumentException( 'support portal: no copy yet - pan-os-php type=panw-data source=' . $src->id() . ' sync [csp=<CSP account>]' );
        $t['title'] = $src->title();
        $head = $src->title() . ( $what !== 'accounts' ? ' - CSP account ' . $t['csp'] : '' ) . ( !empty( $t['meta']['synced_at'] ) ? ' - as of ' . date( 'Y-m-d H:i', (int)$t['meta']['synced_at'] ) : '' );
        // the copy is no cache of PANW data: printed / written as the rows of a live source (csv-out=, json-out=)
        $t['meta'] = null;
        $this->printTable( $t, $head );
    }

    /**
     * a file of the Updates page of the support portal into outdir= (file= as the column File of source=support-updates;
     * kind= content= csp= as for the list): the signed address of the portal, the download, its SHA-256 checked
     */
    private function supportDownload(): void
    {
        $key = (string)self::keyGet( 'panw-sso-session' );
        if( $key === '' )
            throw new InvalidArgumentException( 'support portal: sign in first - pan-os-php type=panw-data sso=login app=support-portal' );
        $sso = new PanwSso( $key );
        $dir = isset( PH::$args['outdir'] ) && is_string( PH::$args['outdir'] ) && PH::$args['outdir'] !== '' ? PH::$args['outdir'] : '.';
        try
        {
            list( $path, $bytes, $sha ) = PanwDataSupportUpdates::download( $sso, isset( PH::$args['csp'] ) ? (string)PH::$args['csp'] : '', (string)( PH::$args['kind'] ?? 'software' ),
                (string)( PH::$args['content'] ?? '' ), (string)( PH::$args['file'] ?? '' ), $dir,
                function( int $now, int $total ) { PH::print_stdout( " - " . round( $now / 1048576 ) . " MB" . ( $total > 0 ? " of " . round( $total / 1048576 ) . " MB" : "" ) ); } );
            PH::print_stdout( "downloaded " . $path . " (" . round( $bytes / 1048576, 1 ) . " MB, SHA-256 " . $sha . " - as the portal's)" );
        }
        finally
        {
            self::keySet( 'panw-sso-session', $sso->session() );
        }
    }

    /** a live source: one query with the user's key from the key store (an argument <keyName>= stores it there) */
    /**
     * fleet in=api://<panorama>|in=<show devices all.xml>: PAN-OS and content of the firewalls of a Panorama against the
     * PANW data (advisories and their fix, end of life, preferred release, newest content, HA peers, offline package) -
     * with the sign-in of the support portal (sso=login) the software and content of the portal, else without them
     */
    private function fleet( string $root ): void
    {
        require_once dirname( __FILE__ ) . '/../../lib/misc-classes/panw-data/PanwFleetReport.php';
        $in = trim( (string)( PH::$args['in'] ?? '' ) );
        if( $in === '' )
            throw new InvalidArgumentException( 'fleet: in=api://<panorama> or in=<file of show devices all>' );
        if( preg_match( '#^api://(.+)$#i', $in, $m ) )
        {
            // read only: one operational command
            $doc = PanAPIConnector::findOrCreateConnectorFromHost( $m[1] )->sendOpRequest( '<show><devices><all></all></devices></show>', FALSE );
            if( !$doc instanceof DOMDocument )
                throw new RuntimeException( 'fleet: no answer of ' . $m[1] );
            $xml = (string)$doc->saveXML();
            $from = 'Panorama ' . $m[1];
        }
        else
        {
            if( !is_file( $in ) )
                throw new InvalidArgumentException( 'fleet: no file ' . $in );
            $xml = (string)file_get_contents( $in );
            $from = basename( $in );
        }
        $devices = PanwFleetReport::devices( $xml );
        $notes = array();
        $portal = null;
        $key = (string)self::keyGet( 'panw-sso-session' );
        if( $key !== '' )
        {
            $query = function( array $q ) use ( &$key ): array {
                $t = PanwData::live( 'support-updates', $q, $key, null, 0, (int)( $q['limit'] ?? 50 ) );
                if( isset( $t['key'] ) && is_string( $t['key'] ) )
                {
                    $key = $t['key'];
                    self::keySet( 'panw-sso-session', $key );
                }
                return $t;
            };
            $portal = PanwFleetReport::portal( array_column( $devices, 'model' ), $query, $notes );
        }
        else
            $notes[] = 'no sign-in of the support portal (sso=login): no preferred release, newest content and offline package';
        $rep = PanwFleetReport::build( $devices, function( string $id ) use ( $root ): ?string { return PanwData::meta( $root, $id ) !== null ? $root . '/' . $id : null; },
            $portal, $notes );
        foreach( $rep['rows'] as $r )
            PH::print_stdout( sprintf( "%-24s %-12s %-10s %-3s adv:%-2d %-8s rec:%-12s content:%s%s", $r['hostname'] ?: $r['serial'], $r['model'], $r['version'],
                $r['connected'], $r['advisories'], $r['worst'], $r['recommended'], $r['content_outdated'] !== '' ? 'outdated (' . $r['content_outdated'] . ')' : 'ok',
                $r['ha_note'] !== '' ? ' - ' . $r['ha_note'] : '' ) );
        foreach( $rep['package'] as $p )
            PH::print_stdout( "package: " . $p['label'] . " " . $p['version'] . " " . $p['file'] . " (" . $p['for'] . ")" );
        foreach( $rep['notes'] as $n )
            PH::print_stdout( "note: " . $n );
        PH::print_stdout( json_encode( $rep['summary'] ) );
        $meta = $from . ', ' . gmdate( 'Y-m-d H:i' ) . ' UTC, pan-os-php type=panw-data fleet';
        foreach( array( 'out' => function() use ( $rep, $meta ) { return PanwFleetReport::html( $rep, 'PAN-OS and content of the firewalls', $meta ); },
            'csv-out' => function() use ( $rep ) { return PanwFleetReport::csv( $rep ); },
            'json-out' => function() use ( $rep ) { return json_encode( $rep, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n"; } ) as $arg => $f )
            if( isset( PH::$args[$arg] ) && is_string( PH::$args[$arg] ) && PH::$args[$arg] !== '' )
            {
                file_put_contents( PH::$args[$arg], $f() );
                PH::print_stdout( "written: " . PH::$args[$arg] );
            }
    }

    private function live( PanwDataSource $src ): void
    {
        $name = (string)$src->keyName();
        if( $name === 'panw-sso-session' )
        {
            // the session of the sign-in: written by sso=login, never typed
            $key = (string)self::keyGet( $name );
            if( $key === '' )
                throw new InvalidArgumentException( $src->title() . ': sign in first - pan-os-php type=panw-data sso=login' );
        }
        else
        {
            $given = isset( PH::$args[$name] ) && is_string( PH::$args[$name] ) && PH::$args[$name] !== '' ? PH::$args[$name] : null;
            $key = (string)PanAPIConnector::findOrCreateConnectorFromHost( $name, $given )->apikey;
        }
        $q = array();
        foreach( array_keys( $src->filters() ) as $k )
        {
            $arg = $k === 'q' ? 'search' : $k;
            if( isset( PH::$args[$arg] ) && is_string( PH::$args[$arg] ) )
                $q[$k] = PH::$args[$arg];
        }
        $limit = isset( PH::$args['limit'] ) ? (int)PH::$args['limit'] : 50;
        $t = PanwData::live( $src->id(), $q, $key, null, (int)( PH::$args['offset'] ?? 0 ), $limit );
        // the session changed (cookies): kept
        if( isset( $t['key'] ) && is_string( $t['key'] ) )
            self::keySet( $name, $t['key'] );
        foreach( array( 'cve_status' => 'CVE status', 'link' => 'Link', 'release_time' => 'Released' ) as $k => $label )
            if( isset( $t['info'][$k] ) && $t['info'][$k] !== '' )
                PH::print_stdout( $label . ": " . $t['info'][$k] );
        foreach( (array)( $t['info']['notes'] ?? array() ) as $note )
            PH::print_stdout( "Note: " . ( mb_strlen( $note ) > 1000 ? mb_substr( $note, 0, 1000 ) . ' ...' : $note ) );
        $this->printTable( $t, $src->title() . ' (live)' . ( isset( $t['info']['day_remaining'] ) ? ' - ' . $t['info']['day_remaining'] . ' queries left today' : '' ) );
    }

    private function show( string $root, string $id ): void
    {
        $filter = array();
        foreach( array_keys( PanwData::source( $id )->filters() ) as $k )
        {
            $arg = $k === 'q' ? 'search' : $k;
            if( isset( PH::$args[$arg] ) )
                $filter[$k] = (string)PH::$args[$arg];
        }
        $limit = isset( PH::$args['limit'] ) ? (int)PH::$args['limit'] : 50;
        $t = PanwData::table( $root, $id, $filter, (int)( PH::$args['offset'] ?? 0 ), $limit );
        if( $t['meta'] === null )
            derr( "PANW data " . $id . ": no data in " . $root . " - type=panw-data source=" . $id . " update (or unpack=)", null, FALSE );
        if( self::csvOut( $t ) )
            return;
        if( isset( PH::$args['json-out'] ) )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            PH::print_stdout( "written: " . PH::$args['json-out'] . " (" . count( $t['rows'] ) . " of " . $t['total'] . " rows)" );
            return;
        }
        $this->printTable( $t, $t['title'] . " - updated " . date( 'Y-m-d H:i', (int)( $t['meta']['updated'] ?? 0 ) ) );
    }

    /**
     * calc: the calculator of a source (PanwData::calculate - the same as the tab of the config viewer); its fields are
     * arguments (a field of kind bool without a value: yes)
     */
    private function calc( string $root, PanwDataSource $src ): void
    {
        $form = $src->calcForm( null );
        if( $form === array() )
            throw new InvalidArgumentException( 'PANW data ' . $src->id() . ': no calculator (calc) - ' . implode( ', ', array_keys( array_filter( PanwData::sources(), function( $s ) { return $s->calcForm( null ) !== array(); } ) ) ) );
        $in = array();
        foreach( $form as $k => $f )
            if( isset( PH::$args[$k] ) )
                $in[$k] = ( $f['kind'] ?? '' ) === 'bool' && PH::$args[$k] === '' ? 'yes' : (string)PH::$args[$k];
        foreach( array_keys( PH::$args ) as $a )
            foreach( PanwData::sources() as $s )
                if( $s !== $src && isset( $s->calcForm( null )[$a] ) && !isset( $form[$a] ) )
                    throw new InvalidArgumentException( $a . ': no field of the calculator of ' . $src->id() . ' (' . implode( ', ', array_keys( $form ) ) . ')' );
        $t = PanwData::calculate( $root, $src->id(), $in );
        if( self::csvOut( $t ) )
            return;
        if( isset( PH::$args['json-out'] ) )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            PH::print_stdout( "written: " . PH::$args['json-out'] . " (" . count( $t['rows'] ) . " rows)" );
            return;
        }
        PH::print_stdout( $t['title'] . " - values of " . date( 'Y-m-d', (int)( $t['meta']['updated'] ?? 0 ) ) . " (an estimate as the page of Palo Alto Networks, no offer)" );
        foreach( $t['rows'] as $row )
        {
            $line = array();
            foreach( $t['columns'] as $k => $label )
                if( ( $v = self::cell( $row[$k] ?? '' ) ) !== '' )
                    $line[] = $label . ': ' . $v;
            PH::print_stdout( " - " . implode( ' | ', $line ) );
        }
        foreach( $t['summary'] as $x )
            PH::print_stdout( " " . $x['label'] . ": " . $x['value'] );
        foreach( $t['warnings'] as $w )
            PH::print_stdout( " note: " . $w );
    }

    /** a value of a row as text: a list joined by ', ', a link as "text <url>" */
    private static function cell( $v ): string
    {
        return PanwData::cellText( $v );
    }

    /** csv-out=<file>: the rows as CSV (PanwData::csv) - true when written */
    private static function csvOut( array $t ): bool
    {
        if( !isset( PH::$args['csv-out'] ) )
            return FALSE;
        file_put_contents( (string)PH::$args['csv-out'], PanwData::csv( $t ) );
        PH::print_stdout( "written: " . PH::$args['csv-out'] . " (" . count( $t['rows'] ) . " of " . $t['total'] . " rows, CSV)" );
        return TRUE;
    }

    private function printTable( array $t, string $head ): void
    {
        if( ( $t['meta'] ?? null ) === null && self::csvOut( $t ) )
            return;
        if( isset( PH::$args['json-out'] ) && ( $t['meta'] ?? null ) === null )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            PH::print_stdout( "written: " . PH::$args['json-out'] . " (" . count( $t['rows'] ) . " of " . $t['total'] . " rows)" );
            return;
        }
        PH::print_stdout( $head . " - " . $t['total'] . " rows" . ( $t['total'] > count( $t['rows'] ) ? ", shown " . ( $t['offset'] + 1 ) . "-" . ( $t['offset'] + count( $t['rows'] ) ) . " (limit= offset=)" : "" ) );
        $long = array( 'text', 'description' );
        if( !isset( $t['columns']['text'] ) && !isset( $t['columns']['description'] ) )
            $long = array();
        foreach( $t['rows'] as $row )
        {
            $line = array();
            $lines = array();
            foreach( $t['columns'] as $k => $label )
                if( $k !== 'url' && !in_array( $k, $long, TRUE ) && ( $v = self::cell( $row[$k] ?? '' ) ) !== '' )
                {
                    // a value of more lines (affected / fixed of an advisory: one line per version): below the row
                    if( strpos( $v, "\n" ) !== FALSE )
                        $lines[] = $label . ':' . "\n" . implode( "\n", array_map( function( $l ) { return '       ' . $l; }, explode( "\n", $v ) ) );
                    else
                        $line[] = $label . ': ' . $v;
                }
            PH::print_stdout( " - " . implode( ' | ', $line ) );
            foreach( $lines as $l )
                PH::print_stdout( "     " . $l );
            foreach( $long as $k )
                if( isset( $row[$k] ) && $row[$k] !== '' )
                    PH::print_stdout( "     " . ( mb_strlen( $row[$k] ) > 400 ? mb_substr( $row[$k], 0, 400 ) . ' ...' : $row[$k] ) );
        }
    }
}
