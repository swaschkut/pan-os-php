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

/**
 * URL check (type=url-check, utils/README_url-check.md): for each URL of a list
 *  1. the predefined URL categories of PAN-DB - asked a firewall (test url: XML API or SSH) or the Threat Vault website
 *     with the Palo Alto Networks sign-in (panw-data, PAN-DB URL classifications)
 *  2. the custom URL categories of a location of a configuration that match (URL List: the PAN-OS rules for entries -
 *     trailing slash, * and ^; Category Match: all of its categories are categories of the URL)
 *  3. the action of each URL filtering profile: the most strict action of the categories of the URL
 *     (block, override, continue, alert, allow) - "not matched" when the profile lists none of them
 * The configuration (firewall, Panorama, SCM) is only read; the lookups only ask.
 */
class UrlCheck
{
    /** token separators of URL category entries (PAN-OS) */
    const SEPARATORS = './?&=;+';

    /** actions from the most to the least strict */
    const ACTION_ORDER = array( 'block', 'override', 'continue', 'alert', 'allow' );

    /** categories of a test url answer that are no category of the URL */
    const NO_CATEGORY = array( 'cloud-unavailable', 'not-resolved', 'unknown-category', '' );

    /**
     * the URL as it is compared with the entries: without scheme and port, lower case (entries are case-insensitive)
     * - null: no URL (empty, a comment, spaces / control characters / quotes inside)
     */
    public static function normalizeUrl( string $url ): ?string
    {
        $u = trim( $url );
        if( $u === '' || $u[0] === '#' )
            return null;
        $u = preg_replace( '#^[a-z][a-z0-9+.-]*://#i', '', $u );
        if( $u === '' || preg_match( '/[\s\x00-\x1f"\'<>`|\\\\]/', $u ) || strlen( $u ) > 2048 )
            return null;
        $u = strtolower( $u );
        // host:port -> host (the entries have no port)
        $u = preg_replace( '#^([^/?]+):\d+(?=$|[/?])#', '$1', $u );
        // host/ = host (the same page)
        if( preg_match( '#^[^/?]+/$#', $u ) )
            $u = substr( $u, 0, -1 );
        return $u === '' ? null : $u;
    }

    /** the URLs of a list (one per line, # comments, http:// / https:// removed), without duplicates; invalid lines reported */
    public static function readList( array $lines, array &$invalid = array() ): array
    {
        $out = array();
        foreach( $lines as $line )
        {
            $line = trim( (string)$line );
            if( $line === '' || $line[0] === '#' )
                continue;
            $n = self::normalizeUrl( $line );
            if( $n === null )
            {
                $invalid[] = $line;
                continue;
            }
            $out[$n] = $n;
        }
        return array_values( $out );
    }

    /**
     * the regular expression of an entry of a custom URL category of type URL List (null: no valid entry)
     *  - case-insensitive, without http:// / https://
     *  - separators . / ? & = ; + ; * = one or more tokens, ^ = exactly one token (a wildcard is a token of its own)
     *  - an entry that does not end in / or * : PAN-OS appends a trailing slash - the domain (or page) and everything
     *    below it (example.com: example.com, example.com/a, not example.com.au); $implicitAsterisk: the behaviour
     *    without that (PAN-OS 10.1 and earlier): example.com matches example.com.au as well
     */
    public static function entryRegex( string $entry, bool $implicitAsterisk = FALSE ): ?string
    {
        $e = customURLProfile::normalizeEntry( $entry );
        if( $e === null )
            return null;
        $e = strtolower( $e );
        $sep = preg_quote( self::SEPARATORS, '#' );
        $tok = '[^' . $sep . ']+';
        $toks = $tok . '(?:[' . $sep . ']' . $tok . ')*';

        $mode = 'append';
        if( substr( $e, -1 ) === '/' )
        {
            $mode = 'slash';
            $e = substr( $e, 0, -1 );
        }
        elseif( substr( $e, -1 ) === '*' )
            $mode = 'exact';
        if( $e === '' )
            return null;

        $body = '';
        foreach( preg_split( '#([' . $sep . '])#', $e, -1, PREG_SPLIT_DELIM_CAPTURE ) as $part )
        {
            if( $part === '' )
                continue;
            if( strlen( $part ) == 1 && strpos( self::SEPARATORS, $part ) !== FALSE )
                $body .= preg_quote( $part, '#' );
            elseif( $part === '*' )
                $body .= $toks;
            elseif( $part === '^' )
                $body .= $tok;
            elseif( strpbrk( $part, '*^' ) !== FALSE )
                // a wildcard inside a token is no wildcard for PAN-OS: the entry is not valid
                return null;
            else
                $body .= preg_quote( $part, '#' );
        }

        if( $mode === 'exact' )
            return '#^' . $body . '$#';
        if( $mode === 'append' && $implicitAsterisk )
            return '#^' . $body . '(?:[' . $sep . '].*)?$#';
        return '#^' . $body . '(?:/.*)?$#';
    }

    /** the first entry of $entries that matches the (normalized) URL, or null */
    public static function matchingEntry( string $url, array $entries, bool $implicitAsterisk = FALSE ): ?string
    {
        foreach( $entries as $entry )
        {
            $re = self::entryRegex( (string)$entry, $implicitAsterisk );
            if( $re !== null && preg_match( $re, $url ) )
                return (string)$entry;
        }
        return null;
    }

    /**
     * the categories of the answer of "test url <url>" (CLI and XML API answer the same text), e.g.
     *   www.example.com search-engines,low-risk (Base db) expires in 2000 seconds
     *   www.example.com search-engines,low-risk (Cloud db)
     * The cloud answer is used when it has a category, else the one of the firewall (base / dynamic db).
     * @return array array( 'categories' => string[], 'source' => 'Cloud db' | 'Base db' | … | '' )
     */
    public static function parseTestUrl( string $text ): array
    {
        $found = array();
        foreach( preg_split( '/\r?\n/', $text ) as $line )
        {
            $line = trim( $line );
            if( !preg_match( '#^(\S+)\s+(.*?)\s*\(([A-Za-z -]*db)\)#i', $line, $m ) )
                continue;
            $cats = array();
            foreach( preg_split( '/[\s,]+/', strtolower( trim( $m[2] ) ) ) as $c )
                if( !in_array( $c, self::NO_CATEGORY, TRUE ) )
                    $cats[$c] = $c;
            $found[] = array( 'categories' => array_values( $cats ), 'source' => $m[3] );
        }
        foreach( array( 'cloud db', '' ) as $prefer )
            foreach( $found as $f )
                if( count( $f['categories'] ) > 0 && ( $prefer === '' || strtolower( $f['source'] ) === $prefer ) )
                    return $f;
        return array( 'categories' => array(), 'source' => count( $found ) > 0 ? $found[0]['source'] : '' );
    }

    /** the categories of the rows of the Threat Vault website (panw-data source=threat-vault-web, PAN-DB URL classifications) */
    public static function categoriesOfThreatVaultRows( array $rows ): array
    {
        $cats = array();
        foreach( $rows as $r )
        {
            if( !is_array( $r ) || stripos( (string)( $r['kind'] ?? '' ), 'URL' ) === FALSE )
                continue;
            foreach( preg_split( '/[\s,;|]+/', strtolower( (string)( $r['category'] ?? '' ) ) ) as $c )
                if( !in_array( $c, self::NO_CATEGORY, TRUE ) )
                    $cats[$c] = $c;
        }
        return array_values( $cats );
    }

    /**
     * the custom URL categories of a location: its own, those of its attached snippets and of its parents (Panorama:
     * parent device groups, shared; firewall: shared; SCM: parent folders) - the nearest one of a name wins
     * @return customURLProfile[] name => category
     */
    public static function visibleCustomCategories( $location ): array
    {
        $out = array();
        $store = ( is_object( $location ) && isset( $location->customURLProfileStore ) ) ? $location->customURLProfileStore : null;
        $seen = array();
        while( $store !== null && !isset( $seen[spl_object_id( $store )] ) )
        {
            $seen[spl_object_id( $store )] = TRUE;
            $stores = array( $store );
            if( is_object( $store->owner ) && method_exists( $store->owner, 'getAttachedSnippets' ) )
                foreach( $store->owner->getAttachedSnippets() as $snippet )
                    if( isset( $snippet->customURLProfileStore ) && $snippet->customURLProfileStore !== null )
                        $stores[] = $snippet->customURLProfileStore;
            foreach( $stores as $s )
                foreach( $s->securityProfiles() as $c )
                    if( !isset( $out[$c->name()] ) )
                        $out[$c->name()] = $c;
            $store = isset( $store->parentCentralStore ) ? $store->parentCentralStore : null;
        }
        return $out;
    }

    /** the URL filtering profiles of a location and its parents (the nearest one of a name wins) - name => profile */
    public static function visibleUrlProfiles( $location ): array
    {
        $out = array();
        $store = ( is_object( $location ) && isset( $location->URLProfileStore ) ) ? $location->URLProfileStore : null;
        $seen = array();
        while( $store !== null && !isset( $seen[spl_object_id( $store )] ) )
        {
            $seen[spl_object_id( $store )] = TRUE;
            $stores = array( $store );
            if( is_object( $store->owner ) && method_exists( $store->owner, 'getAttachedSnippets' ) )
                foreach( $store->owner->getAttachedSnippets() as $snippet )
                    if( isset( $snippet->URLProfileStore ) && $snippet->URLProfileStore !== null )
                        $stores[] = $snippet->URLProfileStore;
            foreach( $stores as $s )
                foreach( $s->securityProfiles() as $p )
                    if( get_class( $p ) === 'URLProfile' && !isset( $out[$p->name()] ) )
                        $out[$p->name()] = $p;
            $store = isset( $store->parentCentralStore ) ? $store->parentCentralStore : null;
        }
        return $out;
    }

    /**
     * the custom URL categories (of $customs) that match the URL
     * @param customURLProfile[] $customs
     * @param string[] $predefined the predefined categories of the URL
     * @return array name => array( 'type' => 'URL List' | 'Category Match', 'by' => entry / categories )
     */
    public static function matchingCustomCategories( string $url, array $predefined, array $customs, bool $implicitAsterisk = FALSE ): array
    {
        $out = array();
        foreach( $customs as $name => $c )
        {
            $type = $c->categoryType();
            $members = array_map( 'strval', (array)$c->getmembers() );
            if( strcasecmp( $type, 'Category Match' ) === 0 )
            {
                if( count( $members ) > 0 && count( array_diff( array_map( 'strtolower', $members ), $predefined ) ) == 0 )
                    $out[$name] = array( 'type' => 'Category Match', 'by' => implode( ' + ', $members ) );
            }
            else
            {
                $e = self::matchingEntry( $url, $members, $implicitAsterisk );
                if( $e !== null )
                    $out[$name] = array( 'type' => 'URL List', 'by' => $e );
            }
        }
        return $out;
    }

    /**
     * the action of a URL filtering profile for the categories of a URL: the most strict action of the categories the
     * profile lists (a predefined category the profile does not list: allow; a custom category it does not list: none -
     * no influence)
     * @param string[] $categories predefined and custom categories of the URL
     * @return array array( 'action' => block|…|allow, 'by' => string[] categories with that action, 'matched' => bool,
     *               'actions' => category => action of the profile )
     */
    public static function profileAction( URLProfile $profile, array $categories ): array
    {
        $listed = is_array( $profile->_all_all ) ? $profile->_all_all : array();
        $actions = array();
        foreach( $categories as $c )
            if( isset( $listed[$c] ) && in_array( $listed[$c], self::ACTION_ORDER, TRUE ) )
                $actions[$c] = $listed[$c];
        if( count( $actions ) == 0 )
            return array( 'action' => 'allow', 'by' => array(), 'matched' => FALSE, 'actions' => array() );
        foreach( self::ACTION_ORDER as $a )
        {
            $by = array_keys( array_filter( $actions, function( $x ) use ( $a ) { return $x === $a; } ) );
            if( count( $by ) > 0 )
                return array( 'action' => $a, 'by' => $by, 'matched' => TRUE, 'actions' => $actions );
        }
        return array( 'action' => 'allow', 'by' => array(), 'matched' => FALSE, 'actions' => $actions );
    }

    /**
     * the check of one URL
     * @param array $lookup array( 'categories' => string[], 'source' => string, 'error' => string|null )
     * @param customURLProfile[] $customs
     * @param URLProfile[] $profiles
     */
    public static function check( string $url, array $lookup, array $customs, array $profiles, bool $implicitAsterisk = FALSE ): array
    {
        $predefined = array_values( array_unique( array_map( 'strtolower', (array)( $lookup['categories'] ?? array() ) ) ) );
        $custom = self::matchingCustomCategories( $url, $predefined, $customs, $implicitAsterisk );
        $all = array_merge( array_keys( $custom ), $predefined );
        $res = array();
        foreach( $profiles as $name => $p )
            $res[$name] = self::profileAction( $p, $all );
        return array( 'url' => $url, 'predefined' => $predefined, 'source' => (string)( $lookup['source'] ?? '' ),
            'error' => $lookup['error'] ?? null, 'custom' => $custom, 'profiles' => $res );
    }

    /** the HTML table of the results: one row per URL, one column per profile */
    public static function htmlTable( array $results, array $profileNames, string $lookupName, string $location ): array
    {
        $h = function( $s ) { return htmlspecialchars( (string)$s, ENT_QUOTES, 'UTF-8' ); };
        $headers = '<th>URL</th><th>predefined categories</th><th>lookup</th><th>custom URL categories</th>';
        foreach( $profileNames as $p )
            $headers .= '<th>' . $h( $p ) . '</th>';
        $lines = '';
        foreach( $results as $r )
        {
            $cells = array();
            $cells[] = $h( $r['url'] );
            $cells[] = count( $r['predefined'] ) > 0 ? implode( '<br />', array_map( $h, $r['predefined'] ) ) : 'uncategorized';
            $cells[] = $h( $lookupName . ( $r['source'] !== '' && $r['source'] !== $lookupName ? ' (' . $r['source'] . ')' : '' ) . ( $r['error'] !== null ? ' - error: ' . $r['error'] : '' ) );
            $c = array();
            foreach( $r['custom'] as $name => $m )
                $c[] = $h( $name . ' (' . ( $m['type'] === 'URL List' ? 'entry ' : '' ) . $m['by'] . ')' );
            $cells[] = count( $c ) > 0 ? implode( '<br />', $c ) : '-';
            foreach( $profileNames as $p )
            {
                $a = $r['profiles'][$p] ?? null;
                if( $a === null )
                    $cells[] = '-';
                elseif( !$a['matched'] )
                    $cells[] = 'not matched (allow)';
                else
                    $cells[] = $h( $a['action'] ) . '<br />' . $h( implode( ', ', $a['by'] ) );
            }
            $lines .= '<tr><td>' . implode( '</td><td>', $cells ) . "</td></tr>\n";
        }
        return array( $headers, $lines );
    }

    /** test url of the firewall through the XML API (op command); the text of the answer */
    public static function lookupFirewallApi( PanAPIConnector $con, string $url ): array
    {
        try
        {
            $res = $con->sendOpRequest( '<test><url>' . htmlspecialchars( $url, ENT_XML1, 'UTF-8' ) . '</url></test>' );
        }
        catch( Exception $e )
        {
            return array( 'categories' => array(), 'source' => '', 'error' => $e->getMessage() );
        }
        $text = '';
        if( $res instanceof DOMDocument || $res instanceof DOMElement )
        {
            $r = $res->getElementsByTagName( 'result' );
            $text = $r->length > 0 ? $r->item( 0 )->textContent : $res->textContent;
        }
        elseif( is_string( $res ) )
            $text = $res;
        return self::parseTestUrl( $text ) + array( 'error' => null );
    }

    /** the PAN-DB category of the Threat Vault website, with the sign-in of panw-data (sso=login) */
    public static function lookupPanwSso( string $url ): array
    {
        try
        {
            $t = PANWDATA__::liveQuery( 'threat-vault-web', array( 'source_type' => 'pan-db-url-classifications', 'q' => $url, 'limit' => 50 ) );
        }
        catch( Exception $e )
        {
            return array( 'categories' => array(), 'source' => '', 'error' => $e->getMessage() );
        }
        return array( 'categories' => self::categoriesOfThreatVaultRows( (array)( $t['rows'] ?? array() ) ), 'source' => 'PAN-DB', 'error' => null );
    }

    /** the categories of a file (url,category1|category2 or url;category … - one URL per line): lookup=file */
    public static function readLookupFile( array $lines ): array
    {
        $out = array();
        foreach( $lines as $line )
        {
            $line = trim( (string)$line );
            if( $line === '' || $line[0] === '#' )
                continue;
            $parts = preg_split( '/[,;\t]/', $line, 2 );
            $u = self::normalizeUrl( $parts[0] );
            if( $u === null )
                continue;
            $cats = array();
            foreach( preg_split( '/[\s,;|]+/', strtolower( $parts[1] ?? '' ) ) as $c )
                if( !in_array( $c, self::NO_CATEGORY, TRUE ) )
                    $cats[$c] = $c;
            $out[$u] = array( 'categories' => array_values( $cats ), 'source' => 'file', 'error' => null );
        }
        return $out;
    }
}

/**
 * test url through SSH: one CLI session for all URLs (prompt, set cli pager off, then test url <url> per URL).
 * The password is typed (hidden) or a private key file is used - never stored, never printed.
 */
class UrlCheckSsh
{
    /** @var Net_SSH2 */
    private $ssh;
    const PROMPT = '/[\r\n][^\r\n]*[>#] ?$/';

    public function __construct( string $host, string $user, $passwordOrKey, int $timeout = 30, int $port = 22 )
    {
        $this->ssh = new Net_SSH2( $host, $port, $timeout );
        if( !@$this->ssh->login( $user, $passwordOrKey ) )
            throw new RuntimeException( 'SSH: login as ' . $user . ' on ' . $host . ' failed' );
        $this->ssh->setTimeout( $timeout );
        $this->ssh->read( self::PROMPT, NET_SSH2_READ_REGEX );
        $this->command( 'set cli pager off' );
    }

    /** the output of one command (up to the next prompt) */
    public function command( string $cmd ): string
    {
        $this->ssh->write( $cmd . "\n" );
        $out = (string)$this->ssh->read( self::PROMPT, NET_SSH2_READ_REGEX );
        // without the echo of the command and the prompt
        $out = str_replace( "\r", '', $out );
        $lines = explode( "\n", $out );
        if( count( $lines ) > 0 && strpos( $lines[0], $cmd ) !== FALSE )
            array_shift( $lines );
        array_pop( $lines );
        return implode( "\n", $lines );
    }

    public function lookup( string $url ): array
    {
        try
        {
            return UrlCheck::parseTestUrl( $this->command( 'test url ' . $url ) ) + array( 'error' => null );
        }
        catch( Exception $e )
        {
            return array( 'categories' => array(), 'source' => '', 'error' => $e->getMessage() );
        }
    }

    public function close(): void
    {
        $this->ssh->disconnect();
    }
}
