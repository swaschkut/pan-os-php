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
 */

/**
 * A stand-in PAN-OS XML API ( firewall or Panorama ) for the tests of the API mode ( tests/test_actions_api.php ):
 * HTTPS on 127.0.0.1 with a self-signed certificate ( pan-os-php talks https to every port but 80 ), one request after
 * the other. It holds the candidate configuration as a DOM and applies the configuration requests of pan-os-php to it
 * the way the device does ( set, edit, delete, rename, move, clone, multi-move ) - so the result of an action in API
 * mode can be compared with the result of the same action offline. No real device, no network.
 *
 *   php tests/pan_api_mock.php <port> <state folder>
 *
 * state folder:
 *   config.xml      the configuration it starts with ( Panorama or firewall - <devices><entry><device-group> decides )
 *   key             the API key it accepts ( X-PAN-KEY header or key= )
 *   devices.xml     Panorama, optional: the answer <devices>…</devices> of "show devices all"; "connected" holds the entries with
 *                   <connected>yes</connected> only
 *   candidate.xml   written after every changing request: the candidate configuration now
 *   requests.jsonl  every request: type, action, xpath, cmd, answer status, message of an error
 *   reset           when this file exists, the next request starts again from config.xml ( and the file is removed )
 */

if( PHP_SAPI !== 'cli' || count( $argv ) < 3 )
{
    fwrite( STDERR, "usage: php tests/pan_api_mock.php <port> <state folder>\n" );
    exit( 2 );
}
$port = (int)$argv[1];
$state = rtrim( $argv[2], '/' );

// a self-signed certificate for 127.0.0.1 ( pan-os-php does not check the certificate of a device )
$pem = $state . '/mock.pem';
if( !is_file( $pem ) )
{
    $key = openssl_pkey_new( array( 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ) );
    $csr = openssl_csr_new( array( 'commonName' => '127.0.0.1' ), $key, array( 'digest_alg' => 'sha256' ) );
    $cert = openssl_csr_sign( $csr, null, $key, 2, array( 'digest_alg' => 'sha256' ) );
    openssl_x509_export( $cert, $certPem );
    openssl_pkey_export( $key, $keyPem );
    file_put_contents( $pem, $certPem . $keyPem );
    chmod( $pem, 0600 );
}
$ctx = stream_context_create( array( 'ssl' => array( 'local_cert' => $pem, 'allow_self_signed' => TRUE, 'verify_peer' => FALSE ) ) );
$server = stream_socket_server( 'tls://127.0.0.1:' . $port, $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx );
if( $server === FALSE )
{
    fwrite( STDERR, "pan_api_mock: cannot listen on port {$port}: {$errstr}\n" );
    exit( 3 );
}
file_put_contents( $state . '/ready', (string)getmypid() );

$doc = null;
$load = function() use ( $state, &$doc ) {
    $doc = new DOMDocument();
    $doc->preserveWhiteSpace = FALSE;
    $doc->load( $state . '/config.xml' );
};
$load();

while( TRUE )
{
    $conn = @stream_socket_accept( $server, -1 );
    if( $conn === FALSE )
        continue;
    stream_set_timeout( $conn, 30 );
    // one request per connection ( the answer says Connection: close )
    $head = '';
    while( !feof( $conn ) && strpos( $head, "\r\n\r\n" ) === FALSE )
    {
        $line = fgets( $conn );
        if( $line === FALSE )
            break;
        $head .= $line;
    }
    if( $head === '' )
    {
        @fclose( $conn );
        continue;
    }
    $lines = explode( "\r\n", trim( $head ) );
    $first = explode( ' ', array_shift( $lines ) );
    $headers = array();
    foreach( $lines as $l )
    {
        $kv = explode( ':', $l, 2 );
        if( count( $kv ) == 2 )
            $headers[strtolower( trim( $kv[0] ) )] = trim( $kv[1] );
    }
    $body = '';
    $length = (int)( $headers['content-length'] ?? 0 );
    while( strlen( $body ) < $length && !feof( $conn ) )
    {
        $chunk = fread( $conn, $length - strlen( $body ) );
        if( $chunk === FALSE || $chunk === '' )
            break;
        $body .= $chunk;
    }
    $query = array();
    parse_str( (string)parse_url( $first[1] ?? '', PHP_URL_QUERY ), $query );
    $post = array();
    if( stripos( $headers['content-type'] ?? '', 'multipart/form-data' ) !== FALSE )
    {
        // multipart: the fields ( a config import - only its name is kept )
        foreach( preg_split( '/-{2,}[^\r\n]*\r\n/', $body ) as $partText )
            if( preg_match( '/name="([^"]+)"(?:; filename="[^"]*")?\r\n(?:[^\r\n]+\r\n)*\r\n(.*)\r\n$/s', $partText, $m ) )
                $post[$m[1]] = $m[2];
    }
    else
        parse_str( $body, $post );
    $p = $post + $query;

    if( is_file( $state . '/reset' ) )
    {
        @unlink( $state . '/reset' );
        $load();
    }
    // an error of the stand-in itself is answered as an error of the device ( the stand-in goes on )
    try
    {
        $answer = mockAnswer( $doc, $p, $headers, $state );
    }
    catch( Throwable $e )
    {
        $answer = array( 'error', '<response status="error"><msg><line>stand-in: ' . htmlspecialchars( $e->getMessage() ) . '</line></msg></response>',
            'stand-in error: ' . $e->getMessage(), FALSE );
    }
    file_put_contents( $state . '/requests.jsonl', json_encode( array( 'type' => $p['type'] ?? '', 'action' => $p['action'] ?? '', 'xpath' => $p['xpath'] ?? '',
        'cmd' => isset( $p['cmd'] ) ? substr( $p['cmd'], 0, 300 ) : '', 'element' => isset( $p['element'] ) ? substr( $p['element'], 0, 600 ) : '',
        'where' => $p['where'] ?? '', 'dst' => $p['dst'] ?? '', 'newname' => $p['newname'] ?? '', 'from' => $p['from'] ?? '', 'target' => $p['target'] ?? '', 'status' => $answer[0], 'message' => $answer[2] ) ) . "\n", FILE_APPEND );
    $out = $answer[1];
    fwrite( $conn, "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: " . strlen( $out ) . "\r\nConnection: close\r\n\r\n" . $out );
    @fclose( $conn );
    if( $answer[3] )
        file_put_contents( $state . '/candidate.xml', $doc->saveXML() );
}

/** @return array( status, body, message, changed ) */
function mockAnswer( DOMDocument $doc, array $p, array $headers, string $state ): array
{
    $ok = function( string $result = '' ) { return array( 'success', '<response status="success"><result>' . $result . '</result></response>', '', FALSE ); };
    $error = function( string $msg ) { return array( 'error', '<response status="error" code="12"><msg><line>' . htmlspecialchars( $msg ) . '</line></msg></response>', $msg, FALSE ); };
    $changed = function() { return array( 'success', '<response status="success" code="20"><msg>command succeeded</msg></response>', '', TRUE ); };

    $type = $p['type'] ?? '';
    if( $type === 'keygen' )
        return $ok( '<key>' . htmlspecialchars( trim( (string)file_get_contents( $state . '/key' ) ) ) . '</key>' );
    $key = $headers['x-pan-key'] ?? ( $p['key'] ?? '' );
    if( $key !== trim( (string)file_get_contents( $state . '/key' ) ) )
        return array( 'error', '<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>', 'key', FALSE );

    $xp = new DOMXPath( $doc );
    $panorama = $xp->query( '/config/devices/entry/device-group' )->length > 0 || $xp->query( '/config/panorama' )->length > 0;
    $version = (string)$doc->documentElement->getAttribute( 'version' );
    if( $version === '' )
        $version = '10.2.0';

    if( $type === 'op' )
    {
        $cmd = preg_replace( '/\s+/', '', (string)( $p['cmd'] ?? '' ) );
        if( strpos( $cmd, '<show><system><info>' ) === 0 )
            return $ok( '<system><hostname>' . ( $panorama ? 'panorama' : 'firewall' ) . '</hostname><ip-address>127.0.0.1</ip-address><serial>' . ( $panorama ? '000700000001' : '001100000001' )
                . '</serial><sw-version>' . $version . '</sw-version><model>' . ( $panorama ? 'Panorama' : 'PA-440' ) . '</model><multi-vsys>' . ( $xp->query( '/config/devices/entry/vsys/entry' )->length > 1 ? 'on' : 'off' )
                . '</multi-vsys><uptime>1 days</uptime><app-version>1-1</app-version><av-version>1-1</av-version><threat-version>1-1</threat-version><wildfire-version>1-1</wildfire-version>'
                . '<system-mode>' . ( $panorama ? 'panorama' : 'normal' ) . '</system-mode></system>' );
        // running / candidate / merged / saved candidate-config: the configuration it holds now
        if( strpos( $cmd, '<show><config>' ) === 0 )
            return $ok( $doc->saveXML( $doc->documentElement ) );
        if( strpos( $cmd, '<show><devices>' ) === 0 )
        {
            $devices = new DOMDocument();
            if( !is_file( $state . '/devices.xml' ) )
                return $ok( '<devices/>' );
            $devices->load( $state . '/devices.xml' );
            if( strpos( $cmd, '<connected' ) !== FALSE )
                foreach( iterator_to_array( ( new DOMXPath( $devices ) )->query( '/devices/entry[not(connected="yes")]' ) ) as $n )
                    $n->parentNode->removeChild( $n );
            return $ok( $devices->saveXML( $devices->documentElement ) );
        }
        // every other operational command: an empty answer ( logged - the test lists them )
        return array( 'success', '<response status="success"><result/></response>', 'op not simulated: ' . substr( $cmd, 0, 120 ), FALSE );
    }
    if( $type === 'export' && ( $p['category'] ?? '' ) === 'configuration' )
        return array( 'success', $doc->saveXML( $doc->documentElement ), '', FALSE );
    if( $type === 'commit' )
        return $ok( '<job>1</job>' );
    if( $type === 'import' )
        return $ok();
    if( $type !== 'config' )
        return $error( 'request type not simulated: ' . $type );

    $action = $p['action'] ?? '';
    $xpath = (string)( $p['xpath'] ?? '' );
    if( $xpath === '' )
        return $error( 'xpath missing' );
    $nodes = @$xp->query( $xpath );
    if( $nodes === FALSE )
        return $error( 'xpath not valid: ' . $xpath );

    if( $action === 'get' || $action === 'show' )
    {
        $inner = '';
        foreach( $nodes as $n )
            $inner .= $doc->saveXML( $n );
        return array( 'success', '<response status="success"><result total-count="' . $nodes->length . '" count="' . $nodes->length . '">' . $inner . '</result></response>', '', FALSE );
    }
    if( $action === 'set' )
    {
        $element = (string)( $p['element'] ?? '' );
        $parent = mockEnsurePath( $doc, $xpath );
        if( $parent === null )
            return $error( 'set: xpath can not be created: ' . $xpath );
        $frag = mockFragment( $doc, $element );
        if( $frag === null )
            return $error( 'set: element is no XML: ' . substr( $element, 0, 200 ) );
        foreach( $frag as $child )
            mockMerge( $parent, $child );
        return $changed();
    }
    // edit of an entry that does not exist yet: created below its parent ( as the device does )
    if( $action === 'edit' && $nodes->length === 0 )
    {
        $frag = mockFragment( $doc, (string)( $p['element'] ?? '' ) );
        $parentPath = preg_replace( '#/[A-Za-z0-9_.:-]+(\[@name=([\'"])[^\'"]*\2\])?$#', '', $xpath );
        $parent = $parentPath !== '' && $parentPath !== $xpath ? mockEnsurePath( $doc, $parentPath ) : null;
        if( $frag === null || count( $frag ) !== 1 || $parent === null )
            return $error( 'edit: object doesn\'t exist and can not be created: ' . $xpath );
        $parent->appendChild( $frag[0] );
        return $changed();
    }
    // delete of something that is not there: the device answers success ( code 7, "Object doesn't exist" ), no change
    if( $action === 'delete' && $nodes->length === 0 )
        return array( 'success', '<response status="success" code="7"><msg>Object doesn\'t exist</msg></response>', '', FALSE );
    if( $nodes->length === 0 )
        return $error( $action . ': object doesn\'t exist: ' . $xpath );
    $node = $nodes->item( 0 );
    if( $action === 'edit' )
    {
        $frag = mockFragment( $doc, (string)( $p['element'] ?? '' ) );
        if( $frag === null || count( $frag ) !== 1 )
            return $error( 'edit: one element expected' );
        $node->parentNode->replaceChild( $frag[0], $node );
        return $changed();
    }
    if( $action === 'delete' )
    {
        foreach( iterator_to_array( $nodes ) as $n )
        {
            // a device group: Panorama removes its entry of the readonly part as well
            if( $n instanceof DOMElement && $n->nodeName === 'entry' && $n->parentNode->nodeName === 'device-group' )
                foreach( iterator_to_array( $xp->query( "/config/readonly/devices/entry/device-group/entry[@name='" . $n->getAttribute( 'name' ) . "']" ) ) as $ro )
                    $ro->parentNode->removeChild( $ro );
            $n->parentNode->removeChild( $n );
        }
        return $changed();
    }
    if( $action === 'rename' )
    {
        $new = (string)( $p['newname'] ?? '' );
        if( $new === '' || !( $node instanceof DOMElement ) )
            return $error( 'rename: newname missing' );
        foreach( $node->parentNode->childNodes as $sibling )
            if( $sibling instanceof DOMElement && $sibling !== $node && $sibling->getAttribute( 'name' ) === $new )
                return $error( 'rename: ' . $new . ' already exists' );
        $old = $node->getAttribute( 'name' );
        $node->setAttribute( 'name', $new );
        // the device renames the references as well ( members of groups and rules, tags, zones; a log forwarding profile /
        // schedule / … named in a rule )
        // inside a template: only the template ( its zones are not the ones of the device groups )
        $scope = $doc->documentElement;
        for( $up = $node->parentNode; $up instanceof DOMElement; $up = $up->parentNode )
            if( $up->nodeName === 'entry' && $up->parentNode instanceof DOMElement && in_array( $up->parentNode->nodeName, array( 'template', 'template-stack' ), TRUE ) )
                $scope = $up;
        if( $node->nodeName === 'entry' )
            foreach( iterator_to_array( $xp->query( './/member | .//log-setting | .//schedule | .//virtual-router | .//certificate-profile', $scope ) ) as $m )
                if( $m->textContent === $old && $m->childNodes->length <= 1 )
                    $m->nodeValue = $new;
        return $changed();
    }
    if( $action === 'clone' )
    {
        $from = @$xp->query( (string)( $p['from'] ?? '' ) );
        $new = (string)( $p['newname'] ?? '' );
        if( $from === FALSE || $from->length === 0 || $new === '' )
            return $error( 'clone: from / newname' );
        $copy = $from->item( 0 )->cloneNode( TRUE );
        $copy->setAttribute( 'name', $new );
        $node->appendChild( $copy );
        return $changed();
    }
    if( $action === 'move' )
    {
        $where = (string)( $p['where'] ?? '' );
        $parent = $node->parentNode;
        if( $where === 'top' )
        {
            if( $parent->firstChild !== $node )
                $parent->insertBefore( $node, $parent->firstChild );
        }
        elseif( $where === 'bottom' )
            $parent->appendChild( $node );
        elseif( $where === 'before' || $where === 'after' )
        {
            $dst = null;
            foreach( $parent->childNodes as $sibling )
                if( $sibling instanceof DOMElement && $sibling->getAttribute( 'name' ) === (string)( $p['dst'] ?? '' ) )
                    $dst = $sibling;
            if( $dst === null )
                return $error( 'move: dst not found: ' . ( $p['dst'] ?? '' ) );
            // already there: nothing to do
            if( $dst === $node || ( $where === 'after' && $dst->nextSibling === $node ) || ( $where === 'before' && $node->nextSibling === $dst ) )
                return $changed();
            if( $where === 'before' )
                $parent->insertBefore( $node, $dst );
            elseif( $dst->nextSibling === null )
                $parent->appendChild( $node );
            else
                $parent->insertBefore( $node, $dst->nextSibling );
        }
        else
            return $error( 'move: where = top / bottom / before / after' );
        return $changed();
    }
    if( $action === 'multi-move' || $action === 'multi-clone' )
    {
        // <selected-list><source xpath="…"><member>name</member></source></selected-list><all-errors>no</all-errors>
        $frag = mockFragment( $doc, (string)( $p['element'] ?? '' ) );
        if( $frag === null || $frag[0]->nodeName !== 'selected-list' )
            return $error( $action . ': element <selected-list> expected' );
        foreach( iterator_to_array( $frag[0]->getElementsByTagName( 'member' ) ) as $member )
        {
            $srcXpath = $member->parentNode->getAttribute( 'xpath' ) . "/entry[@name='" . $member->textContent . "']";
            $src = @$xp->query( $srcXpath );
            if( $src === FALSE || $src->length === 0 )
                return $error( $action . ': source not found: ' . $srcXpath );
            $n = $src->item( 0 );
            if( $action === 'multi-clone' )
                $n = $n->cloneNode( TRUE );
            else
                $n->parentNode->removeChild( $n );
            $node->appendChild( $n );
        }
        return $changed();
    }
    return $error( 'config action not simulated: ' . $action );
}

/** the element at an xpath of the form /a/b[@name='x']/c, created where it is missing ( as set does ) */
function mockEnsurePath( DOMDocument $doc, string $xpath ): ?DOMElement
{
    $xp = new DOMXPath( $doc );
    $found = @$xp->query( $xpath );
    if( $found !== FALSE && $found->length > 0 && $found->item( 0 ) instanceof DOMElement )
        return $found->item( 0 );
    if( !preg_match_all( '#/([A-Za-z0-9_.:-]+)(?:\[@name=([\'"])(.*?)\2\])?#', $xpath, $steps, PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL ) )
        return null;
    $node = $doc;
    foreach( $steps as $s )
    {
        $name = $s[3];
        $next = null;
        foreach( $node->childNodes as $c )
            if( $c instanceof DOMElement && $c->nodeName === $s[1] && ( $name === null || $c->getAttribute( 'name' ) === $name ) )
            {
                $next = $c;
                break;
            }
        if( $next === null )
        {
            if( $node instanceof DOMDocument )
                return null;
            $next = $doc->createElement( $s[1] );
            if( $name !== null )
                $next->setAttribute( 'name', $name );
            $node->appendChild( $next );
        }
        $node = $next;
    }
    return $node instanceof DOMElement ? $node : null;
}

/** @return DOMElement[]|null the elements of an XML fragment, imported into $doc */
function mockFragment( DOMDocument $doc, string $xml ): ?array
{
    $tmp = new DOMDocument();
    $tmp->preserveWhiteSpace = FALSE;
    if( trim( $xml ) === '' || !@$tmp->loadXML( '<mock-root>' . $xml . '</mock-root>' ) )
        return null;
    $out = array();
    foreach( $tmp->documentElement->childNodes as $c )
        if( $c instanceof DOMElement )
            $out[] = $doc->importNode( $c, TRUE );
    return $out;
}

/** set: an element merged into its parent - same tag ( and same name ) merged, members added, text replaced */
function mockMerge( DOMElement $parent, DOMElement $child ): void
{
    $same = null;
    if( $child->nodeName !== 'member' )
        foreach( $parent->childNodes as $c )
            if( $c instanceof DOMElement && $c->nodeName === $child->nodeName && $c->getAttribute( 'name' ) === $child->getAttribute( 'name' ) )
            {
                $same = $c;
                break;
            }
    if( $child->nodeName === 'member' )
    {
        foreach( $parent->childNodes as $c )
            if( $c instanceof DOMElement && $c->nodeName === 'member' && $c->textContent === $child->textContent )
                return;
        $parent->appendChild( $child );
        return;
    }
    if( $same === null )
    {
        $parent->appendChild( $child );
        return;
    }
    $hasElements = FALSE;
    foreach( $child->childNodes as $c )
        if( $c instanceof DOMElement )
            $hasElements = TRUE;
    // an empty element on an existing one: nothing changes ( set only adds )
    if( !$hasElements && trim( $child->textContent ) === '' && $child->attributes->length <= ( $child->hasAttribute( 'name' ) ? 1 : 0 ) )
        return;
    if( !$hasElements )
    {
        // a value: replaced
        $parent->replaceChild( $child, $same );
        return;
    }
    foreach( iterator_to_array( $child->childNodes ) as $c )
        if( $c instanceof DOMElement )
            mockMerge( $same, $c );
}
