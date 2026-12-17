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
 * Live API queries without a network path from pan-os-php to the device (e.g. the device is reached only from a
 * jump host where pan-os-php does not run):
 *
 *  1. api-plan=<file.ps1>    pan-os-php runs on the offline configuration (in=<file.xml>) and answers every API
 *                            request itself; each request is written into a PowerShell script instead of being sent
 *  2. the script runs on the jump host (Windows PowerShell 5.1 or PowerShell 7, nothing to install): it asks for the
 *                            API user (or an API key), sends the read-only requests to the device and writes the
 *                            answers into a bundle (zip) - without the key
 *  3. api-replay=<bundle>    pan-os-php runs on the same configuration again and takes every answer from the bundle
 *
 * Every API request of pan-os-php goes through PanAPIConnector::sendRequest(), so this works for every live filter /
 * action that only reads (rule is.unused.fast, timestamp-last-hit.fast, hit-count.fast, …). A request that changes
 * the device is refused (import from devices is read-only).
 *
 * The plan needs answers to go on: "show system info" and "show devices connected" are answered from the
 * configuration (every managed firewall connected, the PAN-OS version of the configuration); every other request gets
 * an empty success answer. The replay uses the real answers - a request the plan did not have (e.g. a firewall that
 * was connected later) ends the run with the list of the missing requests: make a new plan.
 */
class PanAPIOffline
{
    /** @var string|null  null | 'plan' | 'replay' */
    public static $mode = null;

    /** @var string  file of the plan (PowerShell script) */
    public static $planFile = '';

    /** @var array[]  requests of the plan: key => array( 'id', 'target', 'params' ) */
    public static $plan = array();

    /** @var string[]  answers of the bundle: key => raw XML */
    public static $answers = array();

    /** @var array  meta data of the bundle (created, host, …) */
    public static $bundleInfo = array();

    /** @var PANConf|PanoramaConf|null  configuration that answers the plan */
    public static $config = null;

    /** @var string  host proposed by the script (api-host= or the management IP of the configuration) */
    public static $host = '';

    /** @var string  the command line of the plan (shown in the script) */
    public static $commandLine = '';

    public static function active(): bool
    {
        return self::$mode !== null;
    }

    /**
     * plan mode: requests are answered here and written to $file at the end of the run
     */
    public static function startPlan( string $file, $config, string $host ): void
    {
        self::$mode = 'plan';
        self::$planFile = $file;
        self::$config = $config;
        self::$host = $host;
        self::$plan = array();
        register_shutdown_function( array( 'PanAPIOffline', 'writePlan' ) );
    }

    /**
     * replay mode: the answers come from $bundle (zip of the script, or the folder unpacked)
     */
    public static function startReplay( string $bundle ): void
    {
        self::$mode = 'replay';
        self::$answers = array();
        $files = self::readBundle( $bundle );
        if( !isset( $files['bundle.json'] ) )
            derr( "api-replay: '" . $bundle . "' has no bundle.json - a zip / folder written by the script of api-plan= is needed", null, FALSE );
        $index = json_decode( $files['bundle.json'], TRUE );
        if( !is_array( $index ) || !isset( $index['calls'] ) || !is_array( $index['calls'] ) )
            derr( "api-replay: bundle.json of '" . $bundle . "' can not be read", null, FALSE );
        self::$bundleInfo = $index;
        $failed = 0;
        foreach( $index['calls'] as $call )
        {
            if( !isset( $call['key'] ) || ( $call['status'] ?? '' ) !== 'ok' || !isset( $files[$call['file'] ?? ''] ) )
            {
                $failed++;
                continue;
            }
            self::$answers[$call['key']] = $files[$call['file']];
        }
        PH::print_stdout( " - api-replay: " . count( self::$answers ) . " answers of " . ( $index['host'] ?? '?' ) . ", recorded " . ( $index['created'] ?? '?' )
            . ( $failed > 0 ? " (" . $failed . " requests without an answer - see bundle.json)" : "" ) );
    }

    /**
     * the request as name => value (the key of the API is never part of it)
     * @param string|array $parameters  as PanAPIConnector::sendRequest() gets them
     */
    public static function params( $parameters ): array
    {
        if( is_array( $parameters ) )
            $params = $parameters;
        else
        {
            $params = array();
            foreach( explode( '&', (string)$parameters ) as $pair )
            {
                if( $pair === '' )
                    continue;
                $p = strpos( $pair, '=' );
                $name = $p === FALSE ? $pair : substr( $pair, 0, $p );
                $value = $p === FALSE ? '' : substr( $pair, $p + 1 );
                // as the device reads the URL: %xx decoded (a '+' stays - pan-os-php sends it as it is)
                $params[rawurldecode( $name )] = rawurldecode( $value );
            }
        }
        unset( $params['key'], $params['target'] );
        foreach( $params as $name => $value )
            $params[$name] = (string)$value;
        ksort( $params );
        return $params;
    }

    /** the key of a request: target (serial of a firewall behind Panorama) + its parameters */
    public static function key( ?string $serial, array $params ): string
    {
        return ( $serial === null || $serial === '' ? '-' : $serial ) . '|' . json_encode( $params, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
    }

    /** a request that only reads: op 'show …', config get / show, version */
    public static function isReadOnly( array $params ): bool
    {
        $type = $params['type'] ?? '';
        if( $type === 'op' )
            return strpos( ltrim( $params['cmd'] ?? '' ), '<show>' ) === 0;
        if( $type === 'config' )
            return in_array( $params['action'] ?? '', array( 'get', 'show' ), TRUE );
        return $type === 'version';
    }

    /**
     * the answer (raw XML) of a request - from the plan or from the bundle
     * @param PanAPIConnector $connector
     */
    public static function reply( $connector, $parameters, bool $withFile ): string
    {
        $params = self::params( $parameters );
        $serial = $connector->serial ?? null;
        if( $withFile || !self::isReadOnly( $params ) )
            derr( "api-" . self::$mode . ": only reading API requests can be planned / replayed - '" . self::describe( $serial, $params ) . "' changes the device", null, FALSE );
        $key = self::key( $serial, $params );

        if( self::$mode === 'replay' )
        {
            if( !isset( self::$answers[$key] ) )
                derr( "api-replay: the bundle has no answer for: " . self::describe( $serial, $params )
                    . "\n   (the configuration changed since the plan, a firewall was not connected / answered, or another command) - make a new plan with api-plan=", null, FALSE );
            return self::$answers[$key];
        }

        if( !isset( self::$plan[$key] ) )
            self::$plan[$key] = array( 'id' => count( self::$plan ) + 1, 'target' => $serial, 'params' => $params );
        self::planHost();
        return self::planAnswer( $serial, $params );
    }

    /** the host of the script: api-host= or the management IP of the configuration (read while it is loaded) */
    private static function planHost(): void
    {
        if( self::$host !== '' || self::$config === null || !isset( self::$config->xmlroot ) || !( self::$config->xmlroot instanceof DOMNode ) )
            return;
        $xp = new DOMXPath( self::$config->xmlroot->ownerDocument );
        self::$host = trim( (string)$xp->evaluate( 'string(/config/devices/entry/deviceconfig/system/ip-address)' ) );
    }

    /** readable form of a request (messages) */
    public static function describe( ?string $serial, array $params ): string
    {
        $text = ( $params['type'] ?? '?' ) . ( isset( $params['action'] ) ? ' ' . $params['action'] : '' ) . ' ' . ( $params['cmd'] ?? $params['xpath'] ?? '' );
        return trim( $text ) . ( $serial !== null && $serial !== '' ? ' (firewall ' . $serial . ')' : '' );
    }

    /**
     * the answer of the plan: show system info / show devices connected from the configuration, everything else an
     * empty success
     */
    private static function planAnswer( ?string $serial, array $params ): string
    {
        $cmd = preg_replace( '/\s+/', '', $params['cmd'] ?? '' );
        $esc = function( $s ) { return htmlspecialchars( (string)$s, ENT_XML1 | ENT_QUOTES, 'UTF-8' ); };
        $version = self::configVersion();

        if( $cmd === '<show><system><info></info></system></show>' || $cmd === '<show><system><info/></system></show>' )
        {
            $isPanorama = ( $serial === null || $serial === '' ) && self::$config !== null && self::$config->isPanorama();
            return '<response status="success"><result><system>'
                . '<hostname>' . $esc( $serial ?: 'planned' ) . '</hostname><ip-address>' . $esc( self::$host ) . '</ip-address>'
                . '<serial>' . $esc( $serial ?: 'planned' ) . '</serial><sw-version>' . $esc( $version ) . '</sw-version>'
                . '<uptime>planned</uptime><model>' . ( $isPanorama ? 'Panorama' : 'planned' ) . '</model><multi-vsys>on</multi-vsys>'
                . '<app-version>planned</app-version><av-version>planned</av-version><wildfire-version>planned</wildfire-version><threat-version>planned</threat-version>'
                . '</system></result></response>';
        }
        if( $cmd === '<show><devices><connected/></devices></show>' || $cmd === '<show><devices><connected></connected></devices></show>' )
        {
            // every firewall of the configuration counts as connected - the real list comes with the replay
            $entries = '';
            foreach( self::configSerials() as $s )
                $entries .= '<entry name="' . $esc( $s ) . '"><serial>' . $esc( $s ) . '</serial><hostname>' . $esc( $s ) . '</hostname>'
                    . '<ip-address>planned</ip-address><model>planned</model><sw-version>' . $esc( $version ) . '</sw-version></entry>';
            return '<response status="success"><result><devices>' . $entries . '</devices></result></response>';
        }
        return '<response status="success"><result></result></response>';
    }

    /** PAN-OS version of the configuration as "11.2.0" (plan answers) */
    private static function configVersion(): string
    {
        $v = self::$config !== null && isset( self::$config->version ) ? (int)self::$config->version : 0;
        if( $v <= 0 )
            return '10.1.0';
        return intdiv( $v, 10 ) . '.' . ( $v % 10 ) . '.0';
    }

    /** serial numbers of the firewalls of a Panorama configuration (mgt-config devices - loaded before the device groups) */
    private static function configSerials(): array
    {
        $out = array();
        if( self::$config === null || !self::$config->isPanorama() || !isset( self::$config->managedFirewallsStore ) )
            return $out;
        foreach( self::$config->managedFirewallsStore->getAll() as $fw )
            $out[(string)$fw->name()] = TRUE;
        unset( $out[''] );
        return array_keys( $out );
    }

    /** files of a bundle: zip or folder => name => content */
    private static function readBundle( string $bundle ): array
    {
        $files = array();
        if( is_dir( $bundle ) )
        {
            $it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $bundle, FilesystemIterator::SKIP_DOTS ) );
            foreach( $it as $f )
                if( $f->isFile() )
                    $files[str_replace( '\\', '/', substr( $f->getPathname(), strlen( rtrim( $bundle, '/\\' ) ) + 1 ) )] = (string)file_get_contents( $f->getPathname() );
            return $files;
        }
        if( !is_file( $bundle ) )
            derr( "api-replay: '" . $bundle . "' not found", null, FALSE );
        if( !class_exists( 'ZipArchive' ) )
            derr( "api-replay: the PHP extension zip is missing - unpack the bundle and give its folder: api-replay=<folder>", null, FALSE );
        $zip = new ZipArchive();
        if( $zip->open( $bundle ) !== TRUE )
            derr( "api-replay: '" . $bundle . "' is no zip file", null, FALSE );
        for( $i = 0; $i < $zip->numFiles; $i++ )
        {
            $name = str_replace( '\\', '/', (string)$zip->getNameIndex( $i ) );
            if( substr( $name, -1 ) === '/' )
                continue;
            $files[$name] = (string)$zip->getFromIndex( $i );
        }
        $zip->close();
        return $files;
    }

    /** end of a run in plan mode: the PowerShell script */
    public static function writePlan(): void
    {
        if( self::$mode !== 'plan' || self::$planFile === '' )
            return;
        // a plan file that exists: its requests and commands stay, the new ones are added - one script for several
        // commands (e.g. is.unused.fast and timestamp-last-hit.fast), one bundle for all of them
        $old = self::readPlan( self::$planFile );
        $commands = $old['commands'];
        if( !in_array( self::$commandLine, $commands, TRUE ) )
            $commands[] = self::$commandLine;
        $calls = array();
        foreach( $old['calls'] as $call )
            if( isset( $call['key'] ) && !isset( self::$plan[$call['key']] ) )
                $calls[] = $call;
        foreach( self::$plan as $key => $call )
        {
            // the query as the device reads it: name=value, the values URL encoded
            $query = array();
            foreach( $call['params'] as $name => $value )
                $query[] = rawurlencode( $name ) . '=' . rawurlencode( $value );
            $calls[] = array( 'id' => 0, 'key' => $key, 'target' => $call['target'], 'query' => implode( '&', $query ),
                'description' => self::describe( $call['target'], $call['params'] ) );
        }
        foreach( $calls as $i => $call )
            $calls[$i]['id'] = $i + 1;
        $json = json_encode( $calls, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        $script = self::script( $json, count( $calls ), $commands );
        if( @file_put_contents( self::$planFile, $script ) === FALSE )
        {
            PH::print_stdout( "api-plan: can not write '" . self::$planFile . "'" );
            return;
        }
        PH::print_stdout();
        PH::print_stdout( PH::boldText( "api-plan:" ) . " " . count( $calls ) . " read-only API requests written to '" . self::$planFile . "'"
            . ( count( $commands ) > 1 ? " (" . count( $commands ) . " commands)" : "" ) . "." );
        PH::print_stdout( "   The results of this run are a plan only (no device answered). Next:" );
        PH::print_stdout( "   1. copy the script to a computer that reaches " . ( self::$host !== '' ? self::$host : 'the device' ) . " and run it there:" );
        PH::print_stdout( "        powershell -ExecutionPolicy Bypass -File " . basename( self::$planFile ) . " [-ApiHost <host>] [-Out bundle.zip]" );
        PH::print_stdout( "   2. bring back the zip and run the same command with api-replay=<bundle.zip> instead of api-plan=" );
        self::$mode = null;
    }

    /** requests and commands of an existing plan file (a script written by writePlan()) */
    private static function readPlan( string $file ): array
    {
        $out = array( 'calls' => array(), 'commands' => array() );
        $text = is_file( $file ) ? (string)file_get_contents( $file ) : '';
        if( $text === '' || strpos( $text, '# pan-os-php API plan' ) !== 0 )
            return $out;
        if( preg_match( "/^\\\$calls = @'\r?\n(.*?)\r?\n'@/ms", $text, $m ) )
        {
            $calls = json_decode( $m[1], TRUE );
            if( is_array( $calls ) )
                $out['calls'] = $calls;
        }
        if( preg_match_all( '/^#   (pan-os-php .*)$/m', $text, $m ) )
            $out['commands'] = $m[1];
        return $out;
    }

    /** the PowerShell script of a plan (Windows PowerShell 5.1 / PowerShell 7; nothing to install) */
    private static function script( string $json, int $count, array $commands ): string
    {
        $host = str_replace( array( "'", '"', '`', '$' ), '', self::$host );
        $created = date( 'Y-m-d H:i:s' );
        $command = implode( "\n", array_map( function( $c ) { return '#   ' . str_replace( array( "\r", "\n" ), ' ', $c ); }, $commands ) );
        $json = str_replace( "'@", "' @", $json );
        return <<<PS1
# pan-os-php API plan - $count read-only API requests, made $created for:
$command
#
# Run it on a computer that reaches the device (Windows PowerShell 5.1 or PowerShell 7, nothing to install):
#   powershell -ExecutionPolicy Bypass -File <this file> [-ApiHost <host>] [-Out <bundle.zip>] [-UseApiKey]
# It asks for the API user and password (or with -UseApiKey for an API key), sends the requests below - only "show" /
# "get" requests, nothing is changed on the device - and writes the answers into the bundle (zip). The key and the
# password are kept in memory only: neither the bundle nor this script holds them.
# Then in pan-os-php: the same command with api-replay=<bundle.zip> instead of api-plan=<this file>.
param(
    [string]\$ApiHost = '$host',
    [string]\$Out = 'pan-os-php-api-bundle.zip',
    [switch]\$UseApiKey
)
\$ErrorActionPreference = 'Stop'
if( \$ApiHost -eq '' ) { \$ApiHost = Read-Host 'Host of Panorama / firewall (IP or name)' }

\$calls = @'
$json
'@ | ConvertFrom-Json

# the device has a self-signed certificate (pan-os-php does not check it either)
\$tlsArgs = @{}
if( \$PSVersionTable.PSVersion.Major -ge 6 ) { \$tlsArgs['SkipCertificateCheck'] = \$true }
else
{
    if( -not ([System.Management.Automation.PSTypeName]'PanOsPhpTrustAll').Type )
    {
        Add-Type @"
using System.Net; using System.Security.Cryptography.X509Certificates;
public class PanOsPhpTrustAll : ICertificatePolicy { public bool CheckValidationResult( ServicePoint s, X509Certificate c, WebRequest r, int p ) { return true; } }
"@
    }
    [System.Net.ServicePointManager]::CertificatePolicy = New-Object PanOsPhpTrustAll
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
}
\$base = "https://\$ApiHost/api/"

# the API key of this run - in memory only
if( \$UseApiKey )
{
    \$secure = Read-Host 'API key' -AsSecureString
    \$key = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto([System.Runtime.InteropServices.Marshal]::SecureStringToBSTR(\$secure))
}
else
{
    \$cred = Get-Credential -Message "API user of \$ApiHost"
    \$reply = Invoke-WebRequest -Uri \$base -Method Post -UseBasicParsing @tlsArgs -Body @{ type = 'keygen'; user = \$cred.UserName; password = \$cred.GetNetworkCredential().Password }
    \$key = ([xml]\$reply.Content).response.result.key
    if( -not \$key ) { throw "no API key: the device answered without a key (user / password?)" }
}

\$work = Join-Path ([System.IO.Path]::GetTempPath()) ('pan-os-php-bundle-' + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path (Join-Path \$work 'responses') | Out-Null
\$utf8 = New-Object System.Text.UTF8Encoding(\$false)
\$index = @()
foreach( \$call in \$calls )
{
    \$uri = \$base + '?' + \$call.query
    if( \$call.target ) { \$uri += '&target=' + [uri]::EscapeDataString(\$call.target) }
    \$file = 'responses/{0:D4}.xml' -f [int]\$call.id
    \$entry = [ordered]@{ id = \$call.id; key = \$call.key; file = \$file; description = \$call.description; status = 'ok'; message = '' }
    try
    {
        \$reply = Invoke-WebRequest -Uri \$uri -Method Get -UseBasicParsing @tlsArgs -Headers @{ 'X-PAN-KEY' = \$key }
        \$text = if( \$reply.Content -is [byte[]] ) { [System.Text.Encoding]::UTF8.GetString(\$reply.Content) } else { [string]\$reply.Content }
        [System.IO.File]::WriteAllText((Join-Path \$work \$file), \$text, \$utf8)
        if( \$text -notmatch '<response[^>]*status="success"' ) { \$entry.status = 'error'; \$entry.message = 'the device answered without success' }
    }
    catch
    {
        \$entry.status = 'error'
        \$entry.message = \$_.Exception.Message
    }
    Write-Host ('{0,4}/{1} {2} {3}' -f \$call.id, \$calls.Count, \$entry.status, \$call.description)
    \$index += New-Object PSObject -Property \$entry
}
\$key = \$null

\$meta = [ordered]@{ format = 'pan-os-php-api-bundle'; version = 1; host = \$ApiHost; created = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'); calls = \$index }
[System.IO.File]::WriteAllText((Join-Path \$work 'bundle.json'), (\$meta | ConvertTo-Json -Depth 5), \$utf8)
if( Test-Path \$Out ) { Remove-Item \$Out }
Compress-Archive -Path (Join-Path \$work '*') -DestinationPath \$Out
Remove-Item -Recurse -Force \$work
\$bad = @(\$index | Where-Object { \$_.status -ne 'ok' }).Count
Write-Host ("bundle: {0} ({1} answers, {2} errors)" -f (Resolve-Path \$Out), (\$index.Count - \$bad), \$bad)

PS1;
    }
}
