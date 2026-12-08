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

/**
 * PANW data source: the Updates page of the support portal with the user's own sign-in - software updates (PAN-OS,
 * GlobalProtect, plug-ins, … for the platforms of the CSP account's devices) and dynamic updates (Apps + Threats,
 * Antivirus, WildFire, …): version, release date, release type, file, size, SHA-256, release notes. The download of a
 * file: PanwSupportPortal::downloadUrl + PanwSso::download (the SHA-256 of the portal checked). Live; shown to the user.
 */
class PanwDataSupportUpdates extends PanwDataSource
{
    public function id(): string
    {
        return 'support-updates';
    }

    public function title(): string
    {
        return 'Support portal: software and dynamic updates';
    }

    public function group(): string
    {
        return 'Support portal (sign-in)';
    }

    public function label(): string
    {
        return 'Updates';
    }

    public function description(): string
    {
        return 'The Updates page of the customer support portal with your Palo Alto Networks sign-in: software updates (PAN-OS, GlobalProtect, plug-ins of '
            . 'the platforms of your devices) and dynamic updates (Apps + Threats, Antivirus, WildFire, …) - version, date, file, size, SHA-256, release notes; '
            . 'download of a file (the SHA-256 of the portal checked). Shown to you only.';
    }

    public function hosts(): array
    {
        return array( PanwSupportPortal::HOST, PanwSso::SSO_HOST, 'downloads.paloaltonetworks.com' );
    }

    public function mode(): string
    {
        return 'live';
    }

    public function keyName(): ?string
    {
        return 'panw-sso-session';
    }

    public function columns(): array
    {
        return array( 'version' => 'Version', 'mark' => 'Base / latest', 'released' => 'Released', 'release_type' => 'Release type', 'content' => 'Content', 'file' => 'File', 'size' => 'Size',
            'sha256' => 'SHA-256', 'md5' => 'MD5', 'notes' => 'Release notes', 'models' => 'Models' );
    }

    public function filters(): array
    {
        return array(
            'csp' => array( 'label' => 'CSP account', 'kind' => 'text', 'list' => TRUE, 'empty' => 'your default account' ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'required' => TRUE, 'choices' => array( 'software', 'dynamic' ),
                'labels' => array( 'software' => 'Software updates', 'dynamic' => 'Dynamic updates' ) ),
            'content' => array( 'label' => 'Platform / content', 'kind' => 'text', 'list' => TRUE, 'empty' => 'the first one' ),
            'release' => array( 'label' => 'Releases', 'kind' => 'choice', 'required' => TRUE, 'choices' => array( 'all', 'preferred', 'base', 'latest', 'base-latest' ),
                'labels' => array( 'all' => 'all', 'preferred' => 'preferred only', 'base' => 'base images (x.y.0)', 'latest' => 'latest of each x.y',
                    'base-latest' => 'base images + latest' ) ),
            'q' => array( 'label' => 'Search (version, file)', 'kind' => 'text' ),
            // the PAN-OS platform of a firewall model (instead of content), e.g. PA-3220 -> PAN-OS for the PA-3200 Platform
            'model' => array( 'label' => 'Firewall model (e.g. PA-3220)', 'kind' => 'text' ),
        );
    }

    /**
     * the PAN-OS platform (software type) of a firewall model: the platform of the same number (PA-3220: 3220), else of
     * its series (3200, then 3000: the last digits 0); PA-VM: vm. Null: none of the types fits.
     */
    public static function platformFor( array $types, string $model ): ?array
    {
        $m = strtoupper( trim( $model ) );
        $pan = array_values( array_filter( $types, function( $t ) {
            return strcasecmp( (string)( $t['Product'] ?? '' ), 'panos' ) === 0 || stripos( (string)( $t['label'] ?? '' ), 'PAN-OS' ) === 0;
        } ) );
        $want = array();
        if( preg_match( '/VM/', $m ) )
            $want[] = 'vm';
        elseif( preg_match( '/(\d{3,4})/', $m, $x ) )
        {
            $n = $x[1];
            $want[] = $n;
            for( $i = 1; $i < strlen( $n ); $i++ )
                $want[] = substr( $n, 0, strlen( $n ) - $i ) . str_repeat( '0', $i );
        }
        foreach( array_unique( $want ) as $w )
            foreach( $pan as $t )
                if( strcasecmp( (string)( $t['Platform'] ?? '' ), $w ) === 0 || preg_match( '/\bPA-' . preg_quote( $w, '/' ) . '\b/i', (string)( $t['label'] ?? '' ) ) )
                    return $t;
        return null;
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        throw new RuntimeException( 'the support portal is asked live (with your sign-in) - nothing to update' );
    }

    public function allRows( string $dir ): array
    {
        return array();
    }

    /** the kind of a query: software (default) or dynamic */
    public static function kindOf( array $q ): string
    {
        $k = strtolower( trim( is_string( $q['kind'] ?? null ) ? $q['kind'] : '' ) );
        if( $k === '' )
            return 'software';
        if( !isset( PanwSupportPortal::UPDATE_KINDS[$k] ) )
            throw new InvalidArgumentException( 'kind: software or dynamic' );
        return $k;
    }

    /** the type (platform / content) of the list by its value or label ('' : the first one) - null: not offered */
    public static function typeOf( array $types, string $content ): ?array
    {
        if( trim( $content ) === '' )
            return $types[0] ?? null;
        foreach( $types as $t )
            if( (string)( $t['value'] ?? '' ) === trim( $content ) || strcasecmp( (string)( $t['label'] ?? '' ), trim( $content ) ) === 0 )
                return $t;
        foreach( $types as $t )
            if( stripos( (string)( $t['label'] ?? '' ), trim( $content ) ) !== FALSE )
                return $t;
        return null;
    }

    /** the choices of the platform / content of a kind */
    public static function typeChoices( array $types ): array
    {
        $out = array();
        foreach( $types as $t )
            $out[] = array( 'value' => (string)( $t['value'] ?? $t['label'] ), 'label' => (string)$t['label'], 'group' => (string)( $t['Product'] ?? '' ) );
        return $out;
    }

    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        $csp = trim( is_string( $q['csp'] ?? null ) ? $q['csp'] : '' );
        $kind = self::kindOf( $q );
        $search = mb_strtolower( trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' ) );
        $sso = new PanwSso( $key );
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $types = $p->updateTypes( $kind );
        $model = trim( is_string( $q['model'] ?? null ) ? $q['model'] : '' );
        if( $model !== '' )
        {
            if( $kind !== 'software' )
                throw new InvalidArgumentException( 'model: a PAN-OS platform - kind=software' );
            $type = self::platformFor( $types, $model );
            if( $type === null )
                throw new InvalidArgumentException( 'model: no PAN-OS platform of ' . mb_substr( $model, 0, 40 ) . ' for your account - one of: ' . implode( ', ', array_column( $types, 'label' ) ) );
        }
        else
            $type = self::typeOf( $types, is_string( $q['content'] ?? null ) ? $q['content'] : '' );
        if( $type === null )
            throw new InvalidArgumentException( 'content: not offered for your account - one of: ' . implode( ', ', array_column( $types, 'label' ) ) );
        $release = strtolower( trim( is_string( $q['release'] ?? null ) ? $q['release'] : '' ) );
        if( $release === '' )
            $release = 'all';
        if( !in_array( $release, array( 'all', 'preferred', 'base', 'latest', 'base-latest' ), TRUE ) )
            throw new InvalidArgumentException( 'release: all, preferred, base, latest or base-latest' );
        if( $kind !== 'software' && in_array( $release, array( 'base', 'base-latest' ), TRUE ) )
            throw new InvalidArgumentException( 'release: base images are software releases (kind=software) - for dynamic updates: all, latest' );
        // base / latest: of all releases (also a platform that is end of life - it has no preferred releases)
        $all = array();
        foreach( $p->updateFiles( $kind, $type, $release === 'preferred' ? 'preferred' : 'all' ) as $f )
            $all[] = self::row( $f, $type );
        $all = self::mark( $all, $kind );
        $rows = array();
        foreach( $all as $r )
        {
            if( ( $release === 'base' && strpos( $r['mark'], 'base' ) === FALSE ) || ( $release === 'latest' && strpos( $r['mark'], 'latest' ) === FALSE )
                || ( $release === 'base-latest' && $r['mark'] === '' ) )
                continue;
            if( $search === '' || strpos( mb_strtolower( $r['version'] . ' ' . $r['file'] ), $search ) !== FALSE )
                $rows[] = $r;
        }
        return array( 'total' => count( $rows ), 'rows' => array_slice( $rows, $offset, $limit ), 'key' => $p->session(),
            'choices' => array( 'csp' => $p->accountChoices(), 'content' => self::typeChoices( $types ) ),
            'info' => array( 'csp' => $p->supportAccountId, 'kind' => $kind, 'content' => (string)( $type['value'] ?? '' ), 'content_label' => (string)$type['label'] ) );
    }

    /** the numbers of a version (11.1.6-h1: 11, 1, 6, 1 - a hotfix: 'h'; 8783-9149: 8783, 9149) - null: none */
    public static function versionKey( string $v ): ?array
    {
        if( !preg_match_all( '/\d+/', $v, $m ) )
            return null;
        return array( 'n' => array_map( 'intval', $m[0] ), 'hotfix' => (bool)preg_match( '/-h\d/i', $v ) );
    }

    /**
     * column mark of the rows: software - per release x.y the base image (x.y.0; when x.y.0 is not offered any more the
     * first release of x.y without hotfix, else the first one) and the latest (the highest, hotfix included); dynamic
     * updates - the latest file. The order of the rows stays.
     */
    public static function mark( array $rows, string $kind ): array
    {
        $cmp = function( array $a, array $b ): int {
            for( $i = 0; $i < max( count( $a ), count( $b ) ); $i++ )
                if( ( $a[$i] ?? -1 ) !== ( $b[$i] ?? -1 ) )
                    return ( $a[$i] ?? -1 ) <=> ( $b[$i] ?? -1 );
            return 0;
        };
        $trains = array();
        foreach( $rows as $i => $r )
        {
            $rows[$i]['mark'] = '';
            $k = self::versionKey( (string)$r['version'] );
            if( $k === null )
                continue;
            $train = $kind === 'software' && count( $k['n'] ) >= 2 ? $k['n'][0] . '.' . $k['n'][1] : '*';
            $trains[$train][] = array( 'i' => $i, 'k' => $k );
        }
        foreach( $trains as $list )
        {
            $latest = $list[0];
            $base = null;
            foreach( $list as $x )
            {
                if( $cmp( $x['k']['n'], $latest['k']['n'] ) > 0 )
                    $latest = $x;
                if( !$x['k']['hotfix'] && ( $base === null || $cmp( $x['k']['n'], $base['k']['n'] ) < 0 ) )
                    $base = $x;
            }
            if( $kind === 'software' )
            {
                // no release without hotfix: the first one
                if( $base === null )
                    foreach( $list as $x )
                        if( $base === null || $cmp( $x['k']['n'], $base['k']['n'] ) < 0 )
                            $base = $x;
                $rows[$base['i']]['mark'] = 'base';
            }
            $rows[$latest['i']]['mark'] = trim( $rows[$latest['i']]['mark'] . ' latest' );
        }
        foreach( $rows as $i => $r )
            $rows[$i]['mark'] = str_replace( 'base latest', 'base, latest', $r['mark'] );
        return $rows;
    }

    /** one file of the Updates page as a row */
    public static function row( array $f, array $type ): array
    {
        $t = array( 'PanwSupportPortal', 'text' );
        $notes = $t( $f['releaseNotes'] ?? '' );
        return array( 'version' => $t( $f['versionNumber'] ?? '' ), 'released' => PanwSupportPortal::day( $f['releaseDate'] ?? '' ), 'release_type' => $t( $f['releaseType'] ?? '' ),
            'content' => $t( $f['label'] ?? $type['label'] ?? '' ), 'file' => $t( $f['fileName'] ?? '' ), 'size' => $t( $f['fileSize'] ?? '' ),
            'sha256' => strtolower( $t( $f['shA256Checksum'] ?? '' ) ), 'md5' => strtolower( $t( $f['mD5Checksum'] ?? '' ) ),
            'notes' => preg_match( '#^https://#', $notes ) ? $notes : '', 'models' => $t( $f['modelsSupported'] ?? '' ) );
    }

    /**
     * a file of the Updates page into a folder: the list of its kind / platform asked again, the signed address, the
     * download with the SHA-256 of the portal checked. $file: the file name (as the column File). Answers array( path,
     * bytes, sha256 ). The session of $sso changes (cookies) - the caller keeps it.
     */
    public static function download( PanwSso $sso, string $csp, string $kind, string $content, string $file, string $dir, ?callable $progress = null ): array
    {
        if( !preg_match( '/^[A-Za-z0-9._+-]{1,200}$/', $file ) )
            throw new InvalidArgumentException( 'file: the name of a file of the list (column File)' );
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $kind = self::kindOf( array( 'kind' => $kind ) );
        $type = self::typeOf( $p->updateTypes( $kind ), $content );
        if( $type === null )
            throw new InvalidArgumentException( 'content: not offered for your account' );
        $entry = null;
        foreach( $p->updateFiles( $kind, $type, 'all' ) as $f )
            if( (string)( $f['fileName'] ?? '' ) === $file )
                $entry = $f;
        if( $entry === null )
            throw new InvalidArgumentException( $file . ': not in the list of ' . $type['label'] );
        $sha = strtolower( trim( (string)( $entry['shA256Checksum'] ?? '' ) ) );
        $path = rtrim( $dir, '/' ) . '/' . $file;
        $bytes = $sso->download( $p->downloadUrl( $kind, $type, $entry ), $path, $sha !== '' ? $sha : null, $progress );
        return array( $path, $bytes, $sha !== '' ? $sha : (string)hash_file( 'sha256', $path ) );
    }
}
