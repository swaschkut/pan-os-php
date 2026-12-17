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
 * Model Context Protocol (MCP) server, protocol part only: JSON-RPC 2.0 messages in, answers out. No transport, no
 * pan-os-php logic - the same class serves the config-viewer (Streamable HTTP, api.php/mcp) and a local server on
 * stdin / stdout (runStdio()). The tools are registered by the caller (addTool) with their JSON schema and a handler.
 *
 * Dual-era (MCP 2026-07-28, "Versioning and Compatibility"): a request whose params._meta carries
 * io.modelcontextprotocol/protocolVersion is served statelessly by the modern revision (MODERN_VERSIONS): server/discover,
 * tools/list, tools/call - every result with resultType "complete" and the server in
 * _meta.io.modelcontextprotocol/serverInfo, the lists with ttlMs / cacheScope; an unknown version gets
 * UnsupportedProtocolVersion (-32022); initialize / ping do not exist there. A request without it is served by the legacy
 * revisions (PROTOCOL_VERSIONS: initialize, notifications/initialized, ping, tools/list, tools/call) as before.
 * handleHttp() adds the checks of the Streamable HTTP transport (MCP-Protocol-Version, Mcp-Method, Mcp-Name: HeaderMismatch
 * -32020, HTTP status 400 / 404 of the modern errors).
 *
 * Notifications get no answer. No batches (removed from MCP in 2025-06-18), no resources / prompts yet. The server never
 * sends requests to the client (no sampling, roots, elicitation, logging - deprecated in 2026-07-28 anyway).
 *
 * A handler gets the arguments (checked against the required properties and the JSON types of the schema) and returns
 * an array (sent as structuredContent and as JSON text) or a string. An exception of a handler is a tool error
 * (isError: TRUE) with the text of McpToolException / the text the error callback makes of any other exception - the
 * model sees the error and can correct its call; a protocol error is only for a wrong message.
 */
class McpToolException extends Exception
{
}

class McpServer
{
    /** legacy protocol versions (initialize handshake) this server speaks, newest first */
    const PROTOCOL_VERSIONS = array( '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05' );
    /** modern protocol versions (per-request _meta, no handshake), newest first */
    const MODERN_VERSIONS = array( '2026-07-28' );

    /** the _meta keys of a modern request / result */
    const META_VERSION = 'io.modelcontextprotocol/protocolVersion';
    const META_CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
    const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';

    const PARSE_ERROR = -32700;
    const INVALID_REQUEST = -32600;
    const METHOD_NOT_FOUND = -32601;
    const INVALID_PARAMS = -32602;
    const INTERNAL_ERROR = -32603;
    /** 2026-07-28: the HTTP headers do not match the body, or a required header is missing */
    const HEADER_MISMATCH = -32020;
    /** 2026-07-28: the requested protocol version is not supported (data: supported, requested) */
    const UNSUPPORTED_PROTOCOL_VERSION = -32022;

    /**
     * modern lists (server/discover, tools/list): how long a client may cache them, and for whom - 'private': the tools
     * depend on the credential (e.g. the API token of the viewer)
     */
    public $listTtlMs = 300000;
    public $cacheScope = 'private';

    /** @var array name => array( 'def' => tool definition for tools/list, 'handler' => callable ) */
    private $tools = array();
    private $name;
    private $version;
    private $instructions;
    /** @var callable|null fn( Throwable $e ): string - the text of an unexpected exception of a handler */
    public $errorText = null;
    /**
     * @var callable|null fn( string $tool, array $args ): void - called before every tool (after the argument check);
     * an exception is a tool error as one of the handler (e.g. a permission the caller checks for every tool)
     */
    public $beforeCall = null;
    /** the protocol version agreed in initialize (null: not initialized yet) */
    public $protocolVersion = null;

    public function __construct( string $name, string $version, string $instructions = '' )
    {
        $this->name = $name;
        $this->version = $version;
        $this->instructions = $instructions;
    }

    /**
     * @param array $inputSchema JSON schema of the arguments (type object)
     * @param callable $handler fn( array $args ): array|string
     * @param array $annotations e.g. array( 'readOnlyHint' => TRUE )
     */
    public function addTool( string $name, string $description, array $inputSchema, callable $handler, array $annotations = array(), string $title = '' ): void
    {
        if( !preg_match( '/^[A-Za-z0-9_.-]{1,128}$/', $name ) )
            throw new InvalidArgumentException( 'MCP tool name not valid: ' . $name );
        $inputSchema += array( 'type' => 'object', 'properties' => array() );
        // an empty properties list must be a JSON object, not []
        $inputSchema['properties'] = (object)$inputSchema['properties'];
        $def = array( 'name' => $name, 'description' => $description, 'inputSchema' => $inputSchema );
        if( $title !== '' )
            $def['title'] = $title;
        if( count( $annotations ) > 0 )
            $def['annotations'] = (object)$annotations;
        $this->tools[$name] = array( 'def' => $def, 'handler' => $handler );
    }

    public function toolNames(): array
    {
        return array_keys( $this->tools );
    }

    /**
     * one message as text (a line of stdio, the body of a POST)
     * @return string|null the answer as JSON, null for a notification / an answer of the client
     */
    public function handleJson( string $raw ): ?string
    {
        $msg = json_decode( $raw, TRUE );
        if( !is_array( $msg ) )
            return self::encode( self::error( null, self::PARSE_ERROR, 'parse error: one JSON-RPC message expected' ) );
        $r = $this->handle( $msg );
        return $r === null ? null : self::encode( $r );
    }

    /** @return array|null the answer, null for a notification / an answer of the client */
    public function handle( array $msg ): ?array
    {
        $isList = array_keys( $msg ) === range( 0, count( $msg ) - 1 ) && count( $msg ) > 0;
        if( $isList )
            return self::error( null, self::INVALID_REQUEST, 'batches are not supported' );
        $hasId = array_key_exists( 'id', $msg );
        $id = $msg['id'] ?? null;
        if( ( $msg['jsonrpc'] ?? null ) !== '2.0' || ( $hasId && !is_string( $id ) && !is_int( $id ) ) )
            return self::error( is_string( $id ) || is_int( $id ) ? $id : null, self::INVALID_REQUEST, 'invalid JSON-RPC 2.0 message' );
        // an answer of the client (to a request of the server - this server sends none): nothing to do
        if( !isset( $msg['method'] ) && ( array_key_exists( 'result', $msg ) || array_key_exists( 'error', $msg ) ) )
            return null;
        if( !is_string( $msg['method'] ?? null ) )
            return $hasId ? self::error( $id, self::INVALID_REQUEST, 'method missing' ) : null;
        $method = $msg['method'];
        $params = $msg['params'] ?? array();
        if( !is_array( $params ) )
            return $hasId ? self::error( $id, self::INVALID_PARAMS, 'params must be an object' ) : null;
        // notifications (initialized, cancelled, …) never get an answer
        if( !$hasId )
            return null;

        // modern request (2026-07-28): the version in _meta, no handshake, every request on its own
        $meta = is_array( $params['_meta'] ?? null ) ? $params['_meta'] : array();
        if( array_key_exists( self::META_VERSION, $meta ) )
            return $this->handleModern( $id, $method, $params, $meta );

        switch( $method )
        {
            case 'server/discover':
                return self::result( $id, $this->discover() );
            case 'initialize':
                $asked = $params['protocolVersion'] ?? null;
                $this->protocolVersion = is_string( $asked ) && in_array( $asked, self::PROTOCOL_VERSIONS, TRUE ) ? $asked : self::PROTOCOL_VERSIONS[0];
                $result = array( 'protocolVersion' => $this->protocolVersion,
                    'capabilities' => array( 'tools' => array( 'listChanged' => FALSE ) ),
                    'serverInfo' => array( 'name' => $this->name, 'version' => $this->version ) );
                if( $this->instructions !== '' )
                    $result['instructions'] = $this->instructions;
                return self::result( $id, $result );
            case 'ping':
                return self::result( $id, new stdClass() );
            case 'tools/list':
                return self::result( $id, array( 'tools' => array_values( array_map( function( $t ) { return $t['def']; }, $this->tools ) ) ) );
            case 'tools/call':
                return $this->callTool( $id, $params );
        }
        return self::error( $id, self::METHOD_NOT_FOUND, 'method not found: ' . substr( $method, 0, 100 ) );
    }

    /** all versions this server speaks: modern and legacy, newest first */
    public static function supportedVersions(): array
    {
        return array_merge( self::MODERN_VERSIONS, self::PROTOCOL_VERSIONS );
    }

    /** the modern protocol version of a request (params._meta), null: a legacy request */
    public static function requestVersion( array $msg )
    {
        $meta = $msg['params']['_meta'] ?? null;
        return is_array( $meta ) && array_key_exists( self::META_VERSION, $meta ) ? $meta[self::META_VERSION] : null;
    }

    /** server/discover: versions, capabilities, identity (2026-07-28: every server MUST implement it) */
    private function discover(): array
    {
        $r = array( 'supportedVersions' => self::MODERN_VERSIONS, 'capabilities' => array( 'tools' => new stdClass() ),
            '_meta' => array( self::META_SERVER_INFO => array( 'name' => $this->name, 'version' => $this->version ) ) );
        if( $this->instructions !== '' )
            $r['instructions'] = $this->instructions;
        return $r + array( 'ttlMs' => $this->listTtlMs, 'cacheScope' => $this->cacheScope );
    }

    /** a request of a modern client: version in _meta checked, the methods of 2026-07-28, results with resultType / serverInfo */
    private function handleModern( $id, string $method, array $params, array $meta ): array
    {
        $asked = $meta[self::META_VERSION];
        if( !is_string( $asked ) || !in_array( $asked, self::MODERN_VERSIONS, TRUE ) )
            return array( 'jsonrpc' => '2.0', 'id' => $id, 'error' => array( 'code' => self::UNSUPPORTED_PROTOCOL_VERSION, 'message' => 'Unsupported protocol version',
                'data' => array( 'supported' => self::supportedVersions(), 'requested' => is_scalar( $asked ) ? (string)$asked : '' ) ) );
        if( !is_array( $meta[self::META_CLIENT_CAPABILITIES] ?? null ) )
            return self::error( $id, self::INVALID_PARAMS, '_meta: ' . self::META_CLIENT_CAPABILITIES . ' (an object) is required' );
        switch( $method )
        {
            case 'server/discover':
                $r = self::result( $id, $this->discover() );
                break;
            case 'tools/list':
                $r = self::result( $id, array( 'tools' => array_values( array_map( function( $t ) { return $t['def']; }, $this->tools ) ),
                    'ttlMs' => $this->listTtlMs, 'cacheScope' => $this->cacheScope ) );
                break;
            case 'tools/call':
                $r = $this->callTool( $id, $params );
                break;
            default:
                // initialize, ping, logging/setLevel: not part of 2026-07-28
                return self::error( $id, self::METHOD_NOT_FOUND, 'method not found: ' . substr( $method, 0, 100 ) );
        }
        if( isset( $r['result'] ) && is_array( $r['result'] ) )
        {
            $r['result'] = array( 'resultType' => 'complete' ) + $r['result'];
            $r['result']['_meta'] = array( self::META_SERVER_INFO => array( 'name' => $this->name, 'version' => $this->version ) )
                + ( is_array( $r['result']['_meta'] ?? null ) ? $r['result']['_meta'] : array() );
        }
        return $r;
    }

    /**
     * One message of the Streamable HTTP transport: the headers checked against the body, the answer with its HTTP status.
     * Modern request: MCP-Protocol-Version must be the version of _meta, Mcp-Method the method, Mcp-Name the tool name
     * (tools/call; resources/read, prompts/get: uri / name) - else 400 HeaderMismatch (-32020); 400 for an unsupported
     * version, 404 for an unknown method. Legacy request: a header naming a modern version needs the _meta of a modern
     * request (400 HeaderMismatch), an unknown version 400 UnsupportedProtocolVersion; otherwise as before.
     *
     * @param callable $header fn( string $name ): ?string - a request header (case-insensitive), null when missing
     * @return array( int $status, ?string $body ) - body null: 202 without body (notification)
     */
    public function handleHttp( string $raw, callable $header ): array
    {
        $msg = json_decode( $raw, TRUE );
        $id = is_array( $msg ) && ( is_string( $msg['id'] ?? null ) || is_int( $msg['id'] ?? null ) ) ? $msg['id'] : null;
        $hv = (string)( $header( 'MCP-Protocol-Version' ) ?? '' );
        $mismatch = function( string $text ) use ( $id ) {
            return array( 400, self::encode( self::error( $id, self::HEADER_MISMATCH, 'Header mismatch: ' . $text ) ) );
        };
        $isRequest = is_array( $msg ) && array_key_exists( 'id', $msg ) && isset( $msg['method'] );
        $version = is_array( $msg ) ? self::requestVersion( $msg ) : null;
        if( $version !== null && $isRequest )
        {
            if( $hv === '' )
                return $mismatch( 'MCP-Protocol-Version header missing' );
            if( !is_string( $version ) || $hv !== $version )
                return $mismatch( 'MCP-Protocol-Version header value \'' . substr( $hv, 0, 30 ) . '\' does not match the protocol version of _meta' );
            $hm = $header( 'Mcp-Method' );
            if( $hm === null || $hm === '' )
                return $mismatch( 'Mcp-Method header missing' );
            if( $hm !== $msg['method'] )
                return $mismatch( 'Mcp-Method header value does not match the method of the body' );
            $nameField = array( 'tools/call' => 'name', 'prompts/get' => 'name', 'resources/read' => 'uri' )[$msg['method']] ?? null;
            if( $nameField !== null )
            {
                $hn = $header( 'Mcp-Name' );
                if( $hn === null || $hn === '' )
                    return $mismatch( 'Mcp-Name header missing' );
                // a value outside the header-safe characters: =?base64?…?=
                if( preg_match( '/^=\?base64\?(.*)\?=$/', $hn, $m ) )
                {
                    $hn = base64_decode( $m[1], TRUE );
                    if( $hn === FALSE )
                        return $mismatch( 'Mcp-Name header: invalid base64 value' );
                }
                if( $hn !== ( $msg['params'][$nameField] ?? null ) )
                    return $mismatch( 'Mcp-Name header value does not match the ' . $nameField . ' of the body' );
            }
        }
        elseif( $hv !== '' && $isRequest )
        {
            if( in_array( $hv, self::MODERN_VERSIONS, TRUE ) )
                return $mismatch( 'MCP-Protocol-Version ' . $hv . ' needs ' . self::META_VERSION . ' in params._meta' );
            if( !in_array( $hv, self::PROTOCOL_VERSIONS, TRUE ) )
                return array( 400, self::encode( array( 'jsonrpc' => '2.0', 'id' => $id, 'error' => array( 'code' => self::UNSUPPORTED_PROTOCOL_VERSION,
                    'message' => 'Unsupported protocol version', 'data' => array( 'supported' => self::supportedVersions(), 'requested' => substr( $hv, 0, 30 ) ) ) ) ) );
        }
        $answer = $this->handleJson( $raw );
        if( $answer === null )
            return array( 202, null );
        $status = 200;
        if( $version !== null )
        {
            $code = json_decode( $answer, TRUE )['error']['code'] ?? null;
            if( $code === self::UNSUPPORTED_PROTOCOL_VERSION )
                $status = 400;
            elseif( $code === self::METHOD_NOT_FOUND )
                $status = 404;
        }
        return array( $status, $answer );
    }

    private function callTool( $id, array $params ): array
    {
        $name = $params['name'] ?? null;
        if( !is_string( $name ) || !isset( $this->tools[$name] ) )
            return self::error( $id, self::INVALID_PARAMS, 'unknown tool: ' . ( is_string( $name ) ? substr( $name, 0, 100 ) : '' ) );
        $args = $params['arguments'] ?? array();
        if( !is_array( $args ) )
            return self::error( $id, self::INVALID_PARAMS, 'arguments must be an object' );
        $problem = self::checkArgs( $this->tools[$name]['def']['inputSchema'], $args );
        if( $problem !== null )
            return self::result( $id, self::toolError( $problem ) );
        try
        {
            if( $this->beforeCall !== null )
                call_user_func( $this->beforeCall, $name, $args );
            $out = call_user_func( $this->tools[$name]['handler'], $args );
        }
        catch( McpToolException $e )
        {
            return self::result( $id, self::toolError( $e->getMessage() ) );
        }
        catch( Throwable $e )
        {
            $text = $this->errorText !== null ? (string)call_user_func( $this->errorText, $e ) : 'internal error';
            return self::result( $id, self::toolError( $text ) );
        }
        if( is_string( $out ) )
            return self::result( $id, array( 'content' => array( array( 'type' => 'text', 'text' => $out ) ), 'isError' => FALSE ) );
        $out = is_array( $out ) ? $out : array( 'result' => $out );
        // structuredContent must be a JSON object: a list goes under 'items'
        if( count( $out ) > 0 && array_keys( $out ) === range( 0, count( $out ) - 1 ) )
            $out = array( 'items' => $out );
        return self::result( $id, array( 'content' => array( array( 'type' => 'text', 'text' => self::encode( $out ) ) ),
            'structuredContent' => (object)$out, 'isError' => FALSE ) );
    }

    /**
     * the arguments against the schema: required properties, no unknown ones (additionalProperties FALSE), the JSON type
     * and enum of each one, minimum / maximum of numbers
     * @return string|null the problem, null: fine
     */
    public static function checkArgs( array $schema, array $args ): ?string
    {
        $props = (array)( $schema['properties'] ?? array() );
        foreach( (array)( $schema['required'] ?? array() ) as $req )
            if( !array_key_exists( $req, $args ) )
                return 'argument missing: ' . $req;
        foreach( $args as $k => $v )
        {
            if( !isset( $props[$k] ) )
            {
                if( ( $schema['additionalProperties'] ?? TRUE ) === FALSE )
                    return 'unknown argument: ' . substr( (string)$k, 0, 100 );
                continue;
            }
            $p = (array)$props[$k];
            $type = $p['type'] ?? null;
            $ok = TRUE;
            if( $type === 'string' ) $ok = is_string( $v );
            elseif( $type === 'integer' ) $ok = is_int( $v ) || ( is_float( $v ) && floor( $v ) == $v );
            elseif( $type === 'number' ) $ok = is_int( $v ) || is_float( $v );
            elseif( $type === 'boolean' ) $ok = is_bool( $v );
            elseif( $type === 'array' ) $ok = is_array( $v ) && ( count( $v ) === 0 || array_keys( $v ) === range( 0, count( $v ) - 1 ) );
            elseif( $type === 'object' ) $ok = is_array( $v ) && ( count( $v ) === 0 || array_keys( $v ) !== range( 0, count( $v ) - 1 ) );
            if( !$ok )
                return 'argument ' . $k . ': ' . $type . ' expected';
            if( isset( $p['enum'] ) && !in_array( $v, (array)$p['enum'], TRUE ) )
                return 'argument ' . $k . ': one of ' . implode( ', ', array_map( 'strval', (array)$p['enum'] ) );
            if( ( $type === 'integer' || $type === 'number' ) && ( ( isset( $p['minimum'] ) && $v < $p['minimum'] ) || ( isset( $p['maximum'] ) && $v > $p['maximum'] ) ) )
                return 'argument ' . $k . ': ' . ( $p['minimum'] ?? '' ) . ' - ' . ( $p['maximum'] ?? '' );
            if( $type === 'string' && isset( $p['maxLength'] ) && strlen( $v ) > $p['maxLength'] )
                return 'argument ' . $k . ': at most ' . $p['maxLength'] . ' characters';
        }
        return null;
    }

    /**
     * stdio transport: one JSON-RPC message per line on $in, the answers one per line on $out (nothing else may be
     * written to $out - logs go to STDERR). Ends at the end of $in.
     */
    /**
     * stdio transport: one JSON-RPC message per line in, one answer per line out (nothing for a notification).
     * $log: fn( string $message, ?string $answer, float $seconds ) - called for every message (the local MCP server writes
     * its protocol with it)
     */
    public function runStdio( $in = STDIN, $out = STDOUT, ?callable $log = null ): void
    {
        // a pipe / file: wait with stream_select (1 s) - PHP repeats a blocking fgets() after a signal, so a signal handler
        // (e.g. SIGTERM of the MCP client) would only run with the next line of input
        $select = ( stream_get_meta_data( $in )['stream_type'] ?? '' ) === 'STDIO';
        while( TRUE )
        {
            if( $select )
            {
                $r = array( $in );
                $w = null;
                $e = null;
                if( !@stream_select( $r, $w, $e, 1 ) )
                    continue;
            }
            if( ( $line = fgets( $in ) ) === FALSE )
                break;
            $line = trim( $line );
            if( $line === '' )
                continue;
            $t = microtime( TRUE );
            $answer = $this->handleJson( $line );
            if( $log !== null )
                $log( $line, $answer, microtime( TRUE ) - $t );
            if( $answer !== null )
            {
                fwrite( $out, $answer . "\n" );
                fflush( $out );
            }
        }
    }

    /** more text for the instructions (initialize / server/discover), e.g. of a local server */
    public function addInstructions( string $text ): void
    {
        $this->instructions = trim( $this->instructions . ' ' . $text );
    }

    public static function toolError( string $text ): array
    {
        return array( 'content' => array( array( 'type' => 'text', 'text' => $text ) ), 'isError' => TRUE );
    }

    public static function result( $id, $result ): array
    {
        return array( 'jsonrpc' => '2.0', 'id' => $id, 'result' => $result );
    }

    public static function error( $id, int $code, string $message ): array
    {
        return array( 'jsonrpc' => '2.0', 'id' => $id, 'error' => array( 'code' => $code, 'message' => $message ) );
    }

    public static function encode( $data ): string
    {
        return (string)json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE );
    }
}
