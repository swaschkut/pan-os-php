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

require_once __DIR__ . '/../PanwSso.php';
require_once __DIR__ . '/PanwSupportPortal.php';
require_once __DIR__ . '/PanwDataSupportAssets.php';
require_once __DIR__ . '/PanwDataSupportMembers.php';
require_once __DIR__ . '/PanwDataSupportAccounts.php';
require_once __DIR__ . '/PanwDataSupportDevices.php';

/**
 * The copy of the support portal of ONE user: per CSP account the assets (with licences, auth codes, address), the
 * members and the time of each, plus the accounts of the user - read fast (table, filter, export) without asking the
 * portal; filled by sync() (the list, then the details of every asset - many at once -, the members). The data belong
 * to the user who signed in: the caller keeps one store per user (config viewer: <data>/support-portal/<user id>,
 * encrypted with the key of the installation: $seal / $unseal). Nothing of it goes into the export of PANW data.
 *
 *   <root>/accounts.json         the CSP accounts of the user (My Accounts), the default account, when read
 *   <root>/<csp>/meta.json       state of the copy: when synced, how many assets / with details / members, errors, auto sync
 *   <root>/<csp>/assets.json     serial => row (as the columns of support-assets) + details_at / details_error / ids
 *   <root>/<csp>/members.json    the rows of support-members
 *   <root>/<csp>/devices.json    serial => row of support-devices (Products → Devices) with the licences of the device
 *   <root>/<csp>/licences/<serial>.json   the licence files of a device (downloaded when asked for: licences())
 */
class PanwSupportStore
{
    /** details older than this are fetched again by a sync (not full) */
    const MAX_AGE = 86400;
    /** the details of this many assets are saved at once (a sync stopped keeps what it has) */
    const BATCH = 40;

    /** @var string */
    private $root;
    /** @var callable|null */
    private $seal;
    /** @var callable|null */
    private $unseal;

    public function __construct( string $root, ?callable $seal = null, ?callable $unseal = null )
    {
        $this->root = rtrim( $root, '/' );
        $this->seal = $seal;
        $this->unseal = $unseal;
    }

    public function root(): string
    {
        return $this->root;
    }

    private function dir( string $csp ): string
    {
        return $this->root . '/' . PanwSupportPortal::cspId( $csp );
    }

    /** a file of the store: JSON, sealed when the store has $seal (meta.json never: no data of the account in it) */
    private function read( string $file ): ?array
    {
        // no @: the error handler of pan-os-php stops on every warning
        $raw = is_file( $file ) ? file_get_contents( $file ) : FALSE;
        if( !is_string( $raw ) || $raw === '' )
            return null;
        if( strpos( $raw, 'sealed:' ) === 0 )
        {
            if( $this->unseal === null )
                return null;
            $raw = ( $this->unseal )( substr( $raw, 7 ) );
            if( !is_string( $raw ) )
                return null;
        }
        $j = json_decode( $raw, TRUE );
        return is_array( $j ) ? $j : null;
    }

    private function write( string $file, array $data, bool $seal = TRUE ): void
    {
        if( !is_dir( dirname( $file ) ) && !@mkdir( dirname( $file ), 0700, TRUE ) && !is_dir( dirname( $file ) ) )
            throw new RuntimeException( 'support portal store: ' . dirname( $file ) . ' can not be made' );
        $json = json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        $content = $seal && $this->seal !== null ? 'sealed:' . ( $this->seal )( $json ) : $json;
        $tmp = $file . '.tmp-' . bin2hex( random_bytes( 4 ) );
        if( file_put_contents( $tmp, $content ) === FALSE || !rename( $tmp, $file ) )
        {
            @unlink( $tmp );
            throw new RuntimeException( 'support portal store: ' . basename( $file ) . ' can not be written' );
        }
        @chmod( $file, 0600 );
    }

    /**
     * the copy of a CSP account (and the accounts) from another store - e.g. into a run of the sync and back ($csp '': the
     * accounts only); what $from does not have stays
     */
    public function copyFrom( PanwSupportStore $from, string $csp ): void
    {
        if( ( $a = $from->accounts() ) !== null )
            $this->write( $this->root . '/accounts.json', $a );
        if( $csp === '' )
        {
            $csp = (string)( $from->accounts()['default'] ?? '' );
            if( $csp === '' )
                return;
        }
        $src = $from->dir( $csp );
        $dst = $this->dir( $csp );
        if( ( $m = $from->read( $src . '/meta.json' ) ) !== null )
            $this->write( $dst . '/meta.json', array_merge( $this->read( $dst . '/meta.json' ) ?? array(), $m ), FALSE );
        foreach( array( 'assets.json', 'members.json', 'devices.json' ) as $f )
            if( ( $d = $from->read( $src . '/' . $f ) ) !== null )
                $this->write( $dst . '/' . $f, $d );
        foreach( glob( $src . '/licences/*.json' ) ?: array() as $f )
            if( ( $d = $from->read( $f ) ) !== null )
                $this->write( $dst . '/licences/' . basename( $f ), $d );
    }

    /** the accounts of the user: array( at, default, accounts: list of id / name / type / roles / mfa ) or null (never synced) */
    public function accounts(): ?array
    {
        return $this->read( $this->root . '/accounts.json' );
    }

    /** the CSP accounts with a copy (folders of the store) */
    public function csps(): array
    {
        $out = array();
        foreach( glob( $this->root . '/*/meta.json' ) ?: array() as $f )
            if( preg_match( '#/([0-9]{1,15})/meta\.json$#', $f, $m ) )
                $out[] = $m[1];
        return $out;
    }

    /** the state of the copy of an account (empty: none yet) */
    public function meta( string $csp ): array
    {
        return $this->read( $this->dir( $csp ) . '/meta.json' ) ?? array();
    }

    /** changes of the state (e.g. auto sync on / off, a sync queued) */
    public function setMeta( string $csp, array $change ): array
    {
        $m = array_merge( $this->meta( $csp ), $change, array( 'csp' => PanwSupportPortal::cspId( $csp ) ) );
        $this->write( $this->dir( $csp ) . '/meta.json', $m, FALSE );
        return $m;
    }

    /** the assets of an account: serial => row (+ details_at, details_error, type_id, category_id) */
    public function assets( string $csp ): array
    {
        return (array)( $this->read( $this->dir( $csp ) . '/assets.json' )['assets'] ?? array() );
    }

    public function members( string $csp ): array
    {
        return (array)( $this->read( $this->dir( $csp ) . '/members.json' )['rows'] ?? array() );
    }

    /** the devices of an account (Products → Devices): serial => row of support-devices with licence_list */
    public function devices( string $csp ): array
    {
        return (array)( $this->read( $this->dir( $csp ) . '/devices.json' )['rows'] ?? array() );
    }

    /** a serial as a part of a file name */
    private static function serialId( string $serial ): string
    {
        $serial = trim( $serial );
        if( !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new InvalidArgumentException( 'serial: the serial number of a device' );
        return $serial;
    }

    /**
     * the licence files of a device from the portal, now (each licence of the device with a licence key), kept in the
     * copy: array( at, serial, files: list of array( id, name (licence), until, file (file name), content ) ). A licence
     * that fails is listed with error. $csp, $serial: of the copy (sync first).
     */
    public function fetchLicences( PanwSso $sso, string $csp, string $serial ): array
    {
        $serial = self::serialId( $serial );
        $devices = $this->devices( $csp );
        if( !isset( $devices[$serial] ) )
            throw new InvalidArgumentException( $serial . ': not a device of the copy of ' . $csp . ' - sync first' );
        $p = PanwSupportPortal::open( $sso, $csp );
        $files = array();
        foreach( (array)( $devices[$serial]['licence_list'] ?? array() ) as $l )
        {
            if( empty( $l['file'] ) )
                continue;
            try
            {
                list( $name, $content ) = $p->licenceFile( (int)$l['id'] );
                $files[] = array( 'id' => (int)$l['id'], 'name' => $l['name'], 'until' => $l['until'], 'file' => $name, 'content' => $content );
            }
            catch( RuntimeException $e )
            {
                $files[] = array( 'id' => (int)$l['id'], 'name' => $l['name'], 'until' => $l['until'], 'file' => null, 'error' => $e->getMessage() );
            }
        }
        $out = array( 'at' => time(), 'serial' => $serial, 'files' => $files );
        $this->write( $this->dir( $csp ) . '/licences/' . $serial . '.json', $out );
        return $out;
    }

    /** the licence files of a device kept in the copy (null: never downloaded) */
    /** the project a device is linked to by hand (device page of the config viewer) - null: none */
    public function projectLink( string $csp, string $serial ): ?string
    {
        $l = $this->read( $this->dir( $csp ) . '/links.json' );
        $pid = $l[self::serialId( $serial )] ?? null;
        return is_string( $pid ) && preg_match( '/^[0-9a-f]{32}$/', $pid ) ? $pid : null;
    }

    /** link a device to a project by hand ($pid null: no link) */
    public function setProjectLink( string $csp, string $serial, ?string $pid ): void
    {
        if( $pid !== null && !preg_match( '/^[0-9a-f]{32}$/', $pid ) )
            throw new InvalidArgumentException( 'project: an id of a project' );
        $file = $this->dir( $csp ) . '/links.json';
        $l = $this->read( $file ) ?? array();
        if( $pid === null )
            unset( $l[self::serialId( $serial )] );
        else
            $l[self::serialId( $serial )] = $pid;
        $this->write( $file, $l );
    }

    /**
     * what the device itself said (the check of the device page: show system info with an API key of the user) - newer
     * than the portal: sw-version, hostname, model, ip-address, at, target, how (device / managed). Null: not checked.
     */
    public function deviceLive( string $csp, string $serial ): ?array
    {
        $l = $this->read( $this->dir( $csp ) . '/live.json' );
        $d = $l[self::serialId( $serial )] ?? null;
        return is_array( $d ) ? $d : null;
    }

    public function setDeviceLive( string $csp, string $serial, ?array $info ): void
    {
        $file = $this->dir( $csp ) . '/live.json';
        $l = $this->read( $file ) ?? array();
        if( $info === null )
            unset( $l[self::serialId( $serial )] );
        else
            $l[self::serialId( $serial )] = $info;
        $this->write( $file, $l );
    }

    /** the devices linked by hand to project $pid: list of array( csp, serial ) */
    public function projectDevices( string $pid ): array
    {
        $out = array();
        foreach( glob( $this->root . '/*/links.json' ) ?: array() as $f )
        {
            $csp = basename( dirname( $f ) );
            foreach( (array)$this->read( $f ) as $sn => $p )
                if( $p === $pid )
                    $out[] = array( 'csp' => $csp, 'serial' => (string)$sn );
        }
        return $out;
    }

    public function licences( string $csp, string $serial ): ?array
    {
        return $this->read( $this->dir( $csp ) . '/licences/' . self::serialId( $serial ) . '.json' );
    }

    /**
     * the licence files of a device as a zip (<serial>/<file name> each, plus licences.txt: what each is) - null when
     * there are none in the copy
     */
    public function licenceZip( string $csp, string $serial ): ?string
    {
        $l = $this->licences( $csp, $serial );
        if( $l === null || !count( array_filter( (array)$l['files'], function( $f ) { return isset( $f['content'] ); } ) ) )
            return null;
        $tmp = tempnam( sys_get_temp_dir(), 'lic' );
        $z = new ZipArchive();
        if( $z->open( $tmp, ZipArchive::OVERWRITE ) !== TRUE )
            throw new RuntimeException( 'licence files: the zip can not be made' );
        $index = array();
        $used = array();
        foreach( $l['files'] as $f )
        {
            if( !isset( $f['content'] ) )
            {
                $index[] = $f['name'] . ': ' . ( $f['error'] ?? 'no file' );
                continue;
            }
            $name = (string)$f['file'];
            if( isset( $used[$name] ) )
                $name = pathinfo( $name, PATHINFO_FILENAME ) . '-' . $f['id'] . ( pathinfo( $name, PATHINFO_EXTENSION ) !== '' ? '.' . pathinfo( $name, PATHINFO_EXTENSION ) : '' );
            $used[$name] = TRUE;
            $z->addFromString( $l['serial'] . '/' . $name, (string)$f['content'] );
            $index[] = $name . ': ' . $f['name'] . ( $f['until'] !== '' ? ' - until ' . $f['until'] : '' );
        }
        $z->addFromString( $l['serial'] . '/licences.txt', 'Licence files of ' . $l['serial'] . ' from the customer support portal, ' . date( 'Y-m-d H:i', (int)$l['at'] )
            . "\nUpload into the firewall: Device > Licenses > Manually upload license key\n\n" . implode( "\n", $index ) . "\n" );
        $z->close();
        $data = (string)file_get_contents( $tmp );
        @unlink( $tmp );
        return $data;
    }

    /**
     * the copy of an account from the portal: the accounts of the user, the asset list (one request per 100), the details
     * of the assets that have none or older ones than MAX_AGE (every asset with full) - $parallel at once, saved every
     * BATCH -, the members. $csp '': the default account of the user. $log( string ) gets the progress. Answers the meta.
     * Throws RuntimeException when the portal can not be opened (not signed in) - what was saved before stays.
     */
    public function sync( PanwSso $sso, string $csp, array $opt = array(), ?callable $log = null ): array
    {
        $log = $log ?? function( string $m ) {};
        $t0 = time();
        $full = !empty( $opt['full'] );
        $maxAge = (int)( $opt['max_age'] ?? self::MAX_AGE );
        $parallel = max( 1, min( 16, (int)( $opt['parallel'] ?? 8 ) ) );
        $deadline = isset( $opt['seconds'] ) ? $t0 + (int)$opt['seconds'] : null;
        $requested = $csp;
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $csp = $p->supportAccountId;
        $dir = $this->dir( $csp );
        $this->setMeta( $csp, array( 'state' => 'running', 'started' => $t0, 'error' => null ) );
        // the accounts of the user; the default account: the one the portal opens without a choice
        $old = $this->accounts() ?? array();
        $default = $requested === '' ? $csp : (string)( $old['default'] ?? '' );
        try
        {
            $acc = $p->accountList();
            $log( 'accounts: ' . count( $acc ) );
        }
        catch( RuntimeException $e )
        {
            $acc = (array)( $old['accounts'] ?? array() );
            $log( 'accounts: ' . $e->getMessage() );
        }
        $this->write( $this->root . '/accounts.json', array( 'at' => time(), 'default' => $default, 'accounts' => $acc ) );
        // the asset list; the details kept where they are fresh
        $list = PanwDataSupportAssets::assets( $p, '' );
        $old = $this->assets( $csp );
        $assets = array();
        foreach( $list as $a )
        {
            $row = PanwDataSupportAssets::baseRow( $csp, $a );
            if( $row['serial'] === '' )
                continue;
            $keep = $old[$row['serial']] ?? null;
            $row['type_id'] = (int)( $a['type_id'] ?? 0 );
            $row['category_id'] = (int)( $a['category_id'] ?? 1 );
            $row['details_at'] = null;
            $row['details_error'] = null;
            if( is_array( $keep ) && !empty( $keep['details_at'] ) )
                foreach( array( 'licences', 'auth_codes', 'expires', 'address', 'support', 'details_at' ) as $k )
                    $row[$k] = $keep[$k] ?? $row[$k];
            $assets[$row['serial']] = $row;
        }
        $this->write( $dir . '/assets.json', array( 'at' => time(), 'assets' => $assets ) );
        $log( 'assets: ' . count( $assets ) . ' (' . ( count( array_diff_key( $old, $assets ) ) ) . ' no longer listed)' );
        // the details: many at once, saved every BATCH
        $todo = array();
        foreach( $assets as $sn => $r )
            if( $full || empty( $r['details_at'] ) || (int)$r['details_at'] < time() - $maxAge )
                $todo[] = $sn;
        $done = $failed = 0;
        $stopped = FALSE;
        foreach( array_chunk( $todo, self::BATCH ) as $chunk )
        {
            if( $deadline !== null && time() >= $deadline )
            {
                $stopped = TRUE;
                break;
            }
            $calls = array();
            foreach( $chunk as $sn )
                foreach( PanwDataSupportAssets::detailCalls( $p, array( 'serial_number' => $sn, 'type_id' => $assets[$sn]['type_id'], 'category_id' => $assets[$sn]['category_id'] ) ) as $c )
                    $calls[] = $c;
            $answers = $p->apiMany( $calls, $parallel );
            foreach( $chunk as $n => $sn )
            {
                $lic = $answers[2 * $n] ?? null;
                $det = $answers[2 * $n + 1] ?? null;
                if( is_array( $lic ) && is_array( $det ) )
                {
                    $assets[$sn] = PanwDataSupportAssets::withDetails( $assets[$sn], $lic, $det );
                    $assets[$sn]['details_at'] = time();
                    $assets[$sn]['details_error'] = null;
                    $done++;
                }
                else
                {
                    $assets[$sn]['details_error'] = mb_substr( ( $lic instanceof Throwable ? $lic->getMessage() : '' ) . ( $det instanceof Throwable ? ' ' . $det->getMessage() : '' ), 0, 300 );
                    $failed++;
                }
            }
            $this->write( $dir . '/assets.json', array( 'at' => time(), 'assets' => $assets ) );
            $log( 'details: ' . ( $done + $failed ) . ' of ' . count( $todo ) . ( $failed ? ' (' . $failed . ' failed)' : '' ) );
        }
        // the members
        $members = null;
        try
        {
            $rows = array();
            foreach( PanwDataSupportMembers::fetch( $p ) as $m )
                if( is_array( $m ) )
                    $rows[] = PanwDataSupportMembers::row( $m, $csp );
            $this->write( $dir . '/members.json', array( 'at' => time(), 'rows' => $rows ) );
            $members = count( $rows );
            $log( 'members: ' . $members );
        }
        catch( RuntimeException $e )
        {
            $log( 'members: ' . $e->getMessage() );
        }
        // the devices (Products → Devices): the licences per device, with the ids of their licence files
        $devices = null;
        try
        {
            $rows = array();
            foreach( $p->devices() as $d )
            {
                $r = PanwDataSupportDevices::row( $d, $csp );
                if( $r['serial'] !== '' )
                    $rows[$r['serial']] = $r;
            }
            $this->write( $dir . '/devices.json', array( 'at' => time(), 'rows' => $rows ) );
            $devices = count( $rows );
            $log( 'devices: ' . $devices );
        }
        catch( RuntimeException $e )
        {
            $log( 'devices: ' . $e->getMessage() );
        }
        $withDetails = count( array_filter( $assets, function( $r ) { return !empty( $r['details_at'] ); } ) );
        return $this->setMeta( $csp, array( 'state' => $failed || $stopped || $members === null || $devices === null ? 'partial' : 'ok', 'synced_at' => time(), 'seconds' => time() - $t0,
            'assets' => count( $assets ), 'with_details' => $withDetails, 'details_failed' => $failed, 'stopped' => $stopped, 'members' => $members,
            'members_at' => $members !== null ? time() : ( $this->meta( $csp )['members_at'] ?? null ), 'devices' => $devices,
            'devices_at' => $devices !== null ? time() : ( $this->meta( $csp )['devices_at'] ?? null ), 'error' => null ) );
    }

    /** the details of one asset again, now (refresh of one row): the row afterwards */
    public function refresh( PanwSso $sso, string $csp, string $serial ): array
    {
        $assets = $this->assets( $csp );
        if( !isset( $assets[$serial] ) )
            throw new InvalidArgumentException( 'not an asset of the copy of ' . $csp . ' - sync first' );
        $p = PanwSupportPortal::open( $sso, $csp );
        $r = $assets[$serial];
        $ans = $p->apiMany( PanwDataSupportAssets::detailCalls( $p, array( 'serial_number' => $serial, 'type_id' => $r['type_id'] ?? 0, 'category_id' => $r['category_id'] ?? 1 ) ), 2 );
        foreach( $ans as $a )
            if( $a instanceof Throwable )
                throw new RuntimeException( $a->getMessage() );
        $assets[$serial] = PanwDataSupportAssets::withDetails( $r, $ans[0], $ans[1] ) + array( 'details_at' => time() );
        $assets[$serial]['details_at'] = time();
        $assets[$serial]['details_error'] = null;
        $this->write( $this->dir( $csp ) . '/assets.json', array( 'at' => time(), 'assets' => $assets ) );
        return $assets[$serial];
    }

    /**
     * a table of the copy (as PanwData::table): $what assets | members | accounts; $filter: serial, q (search);
     * columns, rows, total, offset, choices (csp: the accounts, serial: the assets), meta of the copy
     */
    public function table( string $what, string $csp, array $filter, int $offset, int $limit ): array
    {
        $acc = $this->accounts() ?? array( 'accounts' => array(), 'default' => '' );
        if( $csp === '' )
            $csp = (string)( $acc['default'] ?? '' );
        $choices = array( 'csp' => array() );
        $metaOf = array();
        foreach( (array)$acc['accounts'] as $a )
            $choices['csp'][] = array( 'value' => $a['id'], 'label' => $a['id'] . ' - ' . $a['name'] . ( $a['id'] === ( $acc['default'] ?? '' ) ? ' (default)' : '' ) );
        foreach( $this->csps() as $c )
            if( !in_array( $c, array_column( $choices['csp'], 'value' ), TRUE ) )
                $choices['csp'][] = array( 'value' => $c, 'label' => $c );
        $q = mb_strtolower( trim( (string)( $filter['q'] ?? '' ) ) );
        $match = function( array $r ) use ( $q ) {
            return $q === '' || strpos( mb_strtolower( implode( ' ', array_map( 'strval', array_filter( $r, 'is_scalar' ) ) ) ), $q ) !== FALSE;
        };
        if( $what === 'accounts' )
        {
            $rows = array_values( array_filter( (array)$acc['accounts'], $match ) );
            $cols = ( new PanwDataSupportAccounts() )->columns();
            $meta = array( 'synced_at' => $acc['at'] ?? null );
        }
        elseif( $what === 'devices' )
        {
            $all = $csp !== '' ? $this->devices( $csp ) : array();
            $serial = trim( (string)( $filter['serial'] ?? '' ) );
            $rows = array();
            foreach( $all as $sn => $r )
                if( ( $serial === '' || strcasecmp( (string)$sn, $serial ) === 0 ) && $match( $r ) )
                {
                    $l = $csp !== '' && preg_match( '/^[A-Za-z0-9._-]{1,64}$/', (string)$sn ) ? $this->licences( $csp, (string)$sn ) : null;
                    // the PAN-OS version the device itself said (checked on the device page) - the portal is often behind
                    $live = $csp !== '' && preg_match( '/^[A-Za-z0-9._-]{1,64}$/', (string)$sn ) ? $this->deviceLive( $csp, (string)$sn ) : null;
                    $portal = (string)( $r['panos'] ?? '' );
                    if( $live !== null && ( $live['sw-version'] ?? '' ) !== '' )
                        $r = array( 'panos' => (string)$live['sw-version'] ) + $r;
                    $rows[] = $r + array( 'files_at' => $l !== null ? date( 'Y-m-d H:i', (int)$l['at'] ) : '',
                        'checked' => $live !== null ? date( 'Y-m-d H:i', (int)( $live['at'] ?? 0 ) ) . ' - ' . ( ( $live['how'] ?? '' ) === 'managed' ? 'by Panorama' : 'device' )
                            . ( $portal !== '' && $portal !== ( $live['sw-version'] ?? '' ) ? ', portal: ' . $portal : '' ) : '' );
                }
            $choices['serial'] = array();
            foreach( $all as $sn => $r )
                $choices['serial'][] = array( 'value' => (string)$sn, 'group' => (string)( $r['model'] ?? '' ),
                    'label' => implode( ' - ', array_filter( array( (string)$sn, $r['model'] ?? '', $r['name'] ?? '' ), 'strlen' ) ) );
            $cols = ( new PanwDataSupportDevices() )->columns() + array( 'files_at' => 'Licence files downloaded', 'checked' => 'Checked on the device' );
            $meta = $csp !== '' ? $this->meta( $csp ) : array();
        }
        elseif( $what === 'members' )
        {
            $rows = $csp !== '' ? array_values( array_filter( $this->members( $csp ), $match ) ) : array();
            $cols = ( new PanwDataSupportMembers() )->columns();
            $meta = $csp !== '' ? $this->meta( $csp ) : array();
        }
        else
        {
            $all = $csp !== '' ? $this->assets( $csp ) : array();
            $serial = trim( (string)( $filter['serial'] ?? '' ) );
            $rows = array();
            foreach( $all as $sn => $r )
                if( ( $serial === '' || strcasecmp( (string)$sn, $serial ) === 0 ) && $match( $r ) )
                    $rows[] = $r + array( 'details' => !empty( $r['details_at'] ) ? date( 'Y-m-d H:i', (int)$r['details_at'] ) : ( $r['details_error'] ?? null ? 'failed' : 'not yet' ) );
            $choices['serial'] = array();
            foreach( $all as $sn => $r )
                $choices['serial'][] = array( 'value' => (string)$sn, 'group' => (string)( $r['type'] ?? '' ), 'label' => implode( ' - ', array_filter( array( (string)$sn, $r['model'] ?? '', $r['name'] ?? '' ), 'strlen' ) ) );
            $cols = ( new PanwDataSupportAssets() )->columns() + array( 'details' => 'Details as of' );
            $meta = $csp !== '' ? $this->meta( $csp ) : array();
        }
        $rows = array_map( function( $r ) use ( $cols ) { return array_intersect_key( $r, $cols ); }, $rows );
        return array( 'columns' => $cols, 'rows' => array_slice( $rows, max( 0, $offset ), max( 1, $limit ) ), 'total' => count( $rows ), 'offset' => max( 0, $offset ),
            'choices' => $choices, 'meta' => $meta, 'csp' => $csp, 'accounts_at' => $acc['at'] ?? null );
    }
}
