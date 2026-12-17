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

require_once dirname(__FILE__) . '/../../lib/misc-classes/UrlCheck.php';
require_once dirname(__FILE__) . '/ExportToHtmlHelper.php';

/**
 * type=url-check (utils/README_url-check.md): a list of URLs against the custom URL categories and URL filtering
 * profiles of a location - the predefined category of each URL from a firewall (test url: XML API or SSH), from the
 * Threat Vault website (Palo Alto Networks sign-in) or from a file. Result: an HTML table. Nothing is changed.
 */
class URL_CHECK__ extends UTIL
{
    const LOOKUPS = array( 'firewall', 'ssh', 'panw-sso', 'file' );

    public function utilStart()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'the configuration with the custom URL categories and URL filtering profiles: config.xml | api://<firewall / Panorama> | scm-api://<TSG> | scm-export://<export folder>', 'argDesc' => '[filename]|[api://IP]|[scm-api://TSG]|[scm-export://folder]');
        $this->supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'not used (nothing is changed)', 'argDesc' => '');
        $this->supportedArguments['location'] = array('niceName' => 'location', 'shortHelp' => 'the location whose categories and profiles are used: vsys1 / shared / <device group> / <SCM folder or snippet> (default: vsys1, shared, Prisma Access)', 'argDesc' => '[location]');
        $this->supportedArguments['file'] = array('niceName' => 'file', 'shortHelp' => 'the URLs, one per line (# comment; http:// / https:// removed)', 'argDesc' => '[filename]');
        $this->supportedArguments['url'] = array('niceName' => 'url', 'shortHelp' => 'URLs, separated by |', 'argDesc' => '[url|url]');
        $this->supportedArguments['profiles'] = array('niceName' => 'profiles', 'shortHelp' => 'URL filtering profiles (URL access management profiles), separated by , (default: all of the location and its parents)', 'argDesc' => '[name,name]');
        $this->supportedArguments['lookup'] = array('niceName' => 'lookup', 'shortHelp' => 'where the predefined category comes from: firewall (XML API, test url) | ssh (CLI, test url) | panw-sso (Threat Vault website, pan-os-php type=panw-data sso=login) | file (lookup-file=)', 'argDesc' => implode( '|', self::LOOKUPS ) );
        $this->supportedArguments['lookup-host'] = array('niceName' => 'lookup-host', 'shortHelp' => 'lookup=firewall / ssh: management address of the firewall (default with in=api://<firewall>: that firewall)', 'argDesc' => '[IP / host name]');
        $this->supportedArguments['lookup-file'] = array('niceName' => 'lookup-file', 'shortHelp' => 'lookup=file: url,category|category per line', 'argDesc' => '[filename]');
        $this->supportedArguments['ssh-user'] = array('niceName' => 'ssh-user', 'shortHelp' => 'lookup=ssh: user name (the password comes from the key store - entry ssh_<user>@<host> - or is asked, hidden, and saved after the login)', 'argDesc' => '[user]');
        $this->supportedArguments['ssh-key'] = array('niceName' => 'ssh-key', 'shortHelp' => 'lookup=ssh: private key file instead of the password', 'argDesc' => '[filename]');
        $this->supportedArguments['ssh-port'] = array('niceName' => 'ssh-port', 'shortHelp' => 'lookup=ssh: port (default 22)', 'argDesc' => '[port]');
        $this->supportedArguments['nosave-login'] = array('niceName' => 'nosave-login', 'shortHelp' => 'lookup=ssh: the password typed in is not saved in the key store (entry ssh_<user>@<host>)');
        $this->supportedArguments['timeout'] = array('niceName' => 'timeout', 'shortHelp' => 'lookup=ssh: seconds to wait for an answer (default 30)', 'argDesc' => '[seconds]');
        $this->supportedArguments['implicit-asterisk'] = array('niceName' => 'implicit-asterisk', 'shortHelp' => 'URL list entries without trailing / or * as PAN-OS 10.1 and earlier: example.com matches example.com.au too (default: PAN-OS appends a trailing slash)');
        $this->supportedArguments['html'] = array('niceName' => 'html', 'shortHelp' => 'the result table (default url-check.html)', 'argDesc' => '[filename]');
        $this->supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['shadow-json'] = array('niceName' => 'shadow-json', 'shortHelp' => 'output as JSON');
        $this->supportedArguments['shadow-nojson'] = array('niceName' => 'shadow-nojson', 'shortHelp' => 'output as text');

        $this->usageMsg = PH::boldText("USAGE: ") . "pan-os-php type=url-check in=<config> location=<location> file=urls.txt [profiles=A,B] lookup=firewall lookup-host=<mgmt IP> [html=url-check.html]\n"
            . "       pan-os-php type=url-check in=<config> location=<location> file=urls.txt lookup=ssh lookup-host=<mgmt IP> ssh-user=<user>\n"
            . "       pan-os-php type=url-check in=scm-export://export/<TSG> location=\"Mobile Users\" file=urls.txt lookup=panw-sso   (sign-in: pan-os-php type=panw-data sso=login)\n";

        $this->prepareSupportedArgumentsArray();
        PH::processCliArgs();
        $this->help( PH::$args );
        $this->arg_validation();

        $lookup = isset( PH::$args['lookup'] ) ? strtolower( (string)PH::$args['lookup'] ) : '';
        if( !in_array( $lookup, self::LOOKUPS, TRUE ) )
            $this->display_error_usage_exit( 'lookup=' . implode( '|', self::LOOKUPS ) );

        // the URLs first: nothing is loaded for an empty list
        $invalid = array();
        $lines = array();
        if( isset( PH::$args['file'] ) )
        {
            if( !is_file( PH::$args['file'] ) || !is_readable( PH::$args['file'] ) )
                derr( "file '" . PH::$args['file'] . "' not found / not readable", null, FALSE );
            $lines = file( PH::$args['file'], FILE_IGNORE_NEW_LINES );
        }
        if( isset( PH::$args['url'] ) )
            $lines = array_merge( $lines, explode( '|', (string)PH::$args['url'] ) );
        $urls = UrlCheck::readList( $lines, $invalid );
        foreach( $invalid as $i )
            PH::print_stdout( " x not a URL, skipped: " . $i );
        if( count( $urls ) == 0 )
            $this->display_error_usage_exit( 'no URL: file=<one URL per line> and / or url=<url|url>' );

        // the configuration: every location is loaded (the categories and profiles of the parents are needed),
        // with the SCM types of type=securityprofile (url-categories, url-access-profiles)
        $location = isset( PH::$args['location'] ) ? (string)PH::$args['location'] : null;
        PH::$args['location'] = 'any';
        $this->utilType = 'securityprofile';
        $this->init_arguments();
        $this->load_config();
        if( $location === null )
            $location = $this->configType == 'panos' ? 'vsys1' : ( $this->configType == 'panorama' ? 'shared' : 'Prisma Access' );
        $loc = $this->findLocation( $location );

        $profiles = UrlCheck::visibleUrlProfiles( $loc );
        if( isset( PH::$args['profiles'] ) )
        {
            $want = array();
            foreach( explode( ',', (string)PH::$args['profiles'] ) as $n )
            {
                $n = trim( $n );
                if( $n === '' )
                    continue;
                if( !isset( $profiles[$n] ) )
                    derr( "URL filtering profile '" . $n . "' not found in '" . $location . "' or its parents - available: " . implode( ', ', array_keys( $profiles ) ), null, FALSE );
                $want[$n] = $profiles[$n];
            }
            $profiles = $want;
        }
        $customs = UrlCheck::visibleCustomCategories( $loc );
        PH::print_stdout( " - location '" . $location . "': " . count( $customs ) . " custom URL categories, URL filtering profiles: " . ( count( $profiles ) > 0 ? implode( ', ', array_keys( $profiles ) ) : 'none' ) );

        $results = $this->run( $lookup, $urls, $customs, $profiles );

        $html = isset( PH::$args['html'] ) ? (string)PH::$args['html'] : 'url-check.html';
        list( $headers, $rows ) = UrlCheck::htmlTable( $results, array_keys( $profiles ), $lookup, $location );
        ExportToHtmlHelper::writeHtmlExport( $html, $headers, $rows );
        PH::print_stdout( " - " . count( $results ) . " URLs checked, written to " . $html );
    }

    /** the location object of a name (firewall: vsys / shared, Panorama: device group / shared, SCM: folder / snippet) */
    private function findLocation( string $name )
    {
        $pan = $this->pan;
        $loc = null;
        if( $this->configType == 'panos' )
            $loc = strtolower( $name ) === 'shared' ? $pan : $pan->findVirtualSystem( $name );
        elseif( $this->configType == 'panorama' )
            $loc = strtolower( $name ) === 'shared' ? $pan : $pan->findDeviceGroup( $name );
        else
        {
            $n = $name === 'Shared' ? 'Prisma Access' : $name;
            foreach( array( 'findContainer', 'findSnippet', 'findDeviceCloud', 'findDeviceOnPrem' ) as $f )
                if( $loc === null && method_exists( $pan, $f ) )
                    $loc = $pan->$f( $n );
        }
        if( $loc === null )
            $this->locationNotFound( $name );
        return $loc;
    }

    /** the lookups and the check of every URL */
    private function run( string $lookup, array $urls, array $customs, array $profiles ): array
    {
        $implicit = isset( PH::$args['implicit-asterisk'] );
        $ask = null;
        $close = null;
        if( $lookup === 'file' )
        {
            if( !isset( PH::$args['lookup-file'] ) || !is_file( PH::$args['lookup-file'] ) )
                derr( "lookup=file needs lookup-file=<file> (url,category|category per line)", null, FALSE );
            $known = UrlCheck::readLookupFile( file( PH::$args['lookup-file'], FILE_IGNORE_NEW_LINES ) );
            $ask = function( $u ) use ( $known ) {
                return $known[$u] ?? array( 'categories' => array(), 'source' => 'file', 'error' => 'not in the file' );
            };
        }
        elseif( $lookup === 'panw-sso' )
        {
            require_once dirname(__FILE__) . '/PANWDATA__.php';
            if( !PANWDATA__::signedIn() )
                derr( "lookup=panw-sso: sign in first - pan-os-php type=panw-data sso=login", null, FALSE );
            $ask = function( $u ) { return UrlCheck::lookupPanwSso( $u ); };
        }
        else
        {
            $host = isset( PH::$args['lookup-host'] ) ? (string)PH::$args['lookup-host'] : '';
            if( $host === '' && isset( $this->configInput['type'] ) && $this->configInput['type'] === 'api' && $lookup === 'firewall' )
                $host = (string)$this->configInput['connector']->apihost;
            if( $host === '' )
                derr( "lookup=" . $lookup . " needs lookup-host=<management address of the firewall>", null, FALSE );
            if( $lookup === 'firewall' )
            {
                // the API key of the key store (asked and stored once, as for every api://)
                $con = PanAPIConnector::findOrCreateConnectorFromHost( $host );
                $ask = function( $u ) use ( $con ) { return UrlCheck::lookupFirewallApi( $con, $u ); };
            }
            else
            {
                $user = isset( PH::$args['ssh-user'] ) ? (string)PH::$args['ssh-user'] : '';
                $handle = fopen( 'php://stdin', 'r' );
                if( $user === '' )
                {
                    PH::print_stdout( "** SSH user name for " . $host . ":" );
                    $user = trim( (string)fgets( $handle ) );
                }
                if( isset( PH::$args['ssh-key'] ) )
                {
                    try
                    {
                        $secret = SshCliSession::loadKey( (string)PH::$args['ssh-key'] );
                    }
                    catch( RuntimeException $e )
                    {
                        derr( $e->getMessage(), null, FALSE );
                    }
                }
                // the password: the key store (SshKeyStore, entry ssh_<user>@<host>), else asked - saved after the login
                $sshPort = isset( PH::$args['ssh-port'] ) ? (int)PH::$args['ssh-port'] : 22;
                $save = FALSE;
                if( !isset( PH::$args['ssh-key'] ) )
                {
                    try
                    {
                        $secret = SshKeyStore::password( $user, $host, $sshPort );
                    }
                    catch( RuntimeException $e )
                    {
                        $secret = null;
                    }
                    if( $secret !== null )
                        PH::print_stdout( " - password of " . $user . "@" . $host . " from the key store - wrong? pan-os-php type=key-manager delete=" . SshKeyStore::loginEntry( $user, $host ) );
                    else
                    {
                        $secret = PanAPIConnector::hiddenPWvalidation( $user, TRUE, $handle );
                        $save = !isset( PH::$args['nosave-login'] );
                    }
                }
                try
                {
                    $ssh = new UrlCheckSsh( $host, $user, $secret, isset( PH::$args['timeout'] ) ? (int)PH::$args['timeout'] : 30, $sshPort );
                }
                catch( RuntimeException $e )
                {
                    derr( $e->getMessage(), null, FALSE );
                }
                if( $save && is_string( $secret ) && $secret !== '' )
                    try
                    {
                        SshKeyStore::savePassword( $user, $host, $sshPort, $secret );
                        PH::print_stdout( " - password saved in the key store: " . SshKeyStore::loginEntry( $user, $host ) );
                    }
                    catch( RuntimeException $e )
                    {
                        PH::print_stdout( " ! password not saved: " . $e->getMessage() );
                    }
                unset( $secret );
                $ask = function( $u ) use ( $ssh ) { return $ssh->lookup( $u ); };
                $close = function() use ( $ssh ) { $ssh->close(); };
            }
        }

        $results = array();
        foreach( $urls as $i => $u )
        {
            $l = $ask( $u );
            $r = UrlCheck::check( $u, $l, $customs, $profiles, $implicit );
            $results[] = $r;
            $acts = array();
            foreach( $r['profiles'] as $p => $a )
                $acts[] = $p . ': ' . ( $a['matched'] ? $a['action'] : 'not matched' );
            PH::print_stdout( " - " . ( $i + 1 ) . "/" . count( $urls ) . " " . $u . " | " . ( count( $r['predefined'] ) ? implode( ',', $r['predefined'] ) : 'uncategorized' )
                . ( count( $r['custom'] ) ? " | custom: " . implode( ',', array_keys( $r['custom'] ) ) : '' ) . ( count( $acts ) ? " | " . implode( ' ; ', $acts ) : '' )
                . ( $r['error'] !== null ? " | error: " . $r['error'] : '' ) );
            PH::print_stdout( $r, false, 'url-check' );
        }
        if( $close !== null )
            $close();
        return $results;
    }
}
