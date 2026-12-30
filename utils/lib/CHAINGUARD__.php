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
 * type=chainguard - keep the trusted CAs of PAN-OS / Panorama / SCM in line with the browser root stores
 * (pan-chainguard functionality, library: lib/misc-classes/ChainGuard.php).
 * The configuration is not downloaded - only the connector of in= is used.
 */
class CHAINGUARD__ extends UTIL
{
    public $utilType = null;

    const ACTIONS = array( 'show', 'show-tree', 'update', 'delete', 'update-trusted', 'missing-roots',
        'build-archive', 'enable-default-cas', 'disable-default-cas', 'commit', 'lookup' );

    /** @var bool */
    private $cgDryRun = FALSE;
    /** @var string */
    private $cacheDir;

    public function utilStart()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['in'] = array( 'niceName' => 'in', 'shortHelp' => 'firewall / Panorama: in=api://192.168.1.1 (or api://serial@panorama) | SCM: in=scm-api://<TSG-ID> | build-archive / lookup: not needed', 'argDesc' => 'api://[IP]|api://[serial]@[IP]|scm-api://[TSG]' );
        $this->supportedArguments['actions'] = array( 'niceName' => 'actions', 'shortHelp' => implode( ' | ', self::ACTIONS ), 'argDesc' => 'show' );
        $this->supportedArguments['template'] = array( 'niceName' => 'template', 'shortHelp' => 'Panorama: template for the certificates (without: Panorama itself)', 'argDesc' => '[template]' );
        $this->supportedArguments['vsys'] = array( 'niceName' => 'vsys', 'shortHelp' => 'multi-vsys firewall / template vsys (template vsys: PAN-OS 12.1+)', 'argDesc' => '[vsys1]' );
        $this->supportedArguments['snippet'] = array( 'niceName' => 'snippet', 'shortHelp' => 'SCM: snippet for the certificates (best practice)', 'argDesc' => '[snippet]' );
        $this->supportedArguments['folder'] = array( 'niceName' => 'folder', 'shortHelp' => 'SCM: folder instead of a snippet', 'argDesc' => '[folder]' );
        $this->supportedArguments['certs'] = array( 'niceName' => 'certs', 'shortHelp' => 'certificate archive: ccadb (default: built from CCADB itself with policy= - the records and the PEMs of the CAs of Mozilla / Chrome / Apple / Microsoft, kept one day in cachedir=) | [file.tgz] (actions=build-archive) | content (only when named: pan-chainguard-content of Palo Alto Networks)', 'argDesc' => 'ccadb|[file.tgz]|content' );
        $this->supportedArguments['certtypes'] = array( 'niceName' => 'certtypes', 'shortHelp' => 'certificates of update: root,intermediate (default) | root | intermediate', 'argDesc' => 'root,intermediate' );
        $this->supportedArguments['policy'] = array( 'niceName' => 'policy', 'shortHelp' => 'root store policy (JSON or JSON file), default {"sources":["mozilla","chrome","apple","microsoft"],"operation":"union","trust_bits":[]}', 'argDesc' => '[JSON]|[file]' );
        $this->supportedArguments['skipdefault'] = array( 'niceName' => 'skipDefault', 'shortHelp' => 'PAN-OS: do not import roots which are already Default Trusted CAs (exports the default CAs once, cached)' );
        $this->supportedArguments['nointermediates'] = array( 'niceName' => 'noIntermediates', 'shortHelp' => 'certs=ccadb / build-archive: roots only' );
        $this->supportedArguments['nocrtsh'] = array( 'niceName' => 'noCrtSh', 'shortHelp' => 'certs=ccadb / build-archive: no download from crt.sh of a certificate whose PEM CCADB does not have' );
        $this->supportedArguments['cachedir'] = array( 'niceName' => 'cacheDir', 'shortHelp' => 'folder for CCADB / archive downloads (default: <tmp>/pan-os-php-chainguard-<user id>)', 'argDesc' => '[folder]' );
        $this->supportedArguments['out'] = array( 'niceName' => 'out', 'shortHelp' => 'build-archive: file of the new archive (.tgz)', 'argDesc' => '[file.tgz]' );
        $this->supportedArguments['dryrun'] = array( 'niceName' => 'dryRun', 'shortHelp' => 'show what would change, change nothing' );
        $this->supportedArguments['commit'] = array( 'niceName' => 'commit', 'shortHelp' => 'commit after update / delete / update-trusted (PAN-OS: partial commit, SCM: snippet description)' );
        $this->supportedArguments['admin'] = array( 'niceName' => 'admin', 'shortHelp' => 'PAN-OS commit: only the changes of this admin (recommended: an own chainguard admin)', 'argDesc' => '[admin]' );
        $this->supportedArguments['fingerprint'] = array( 'niceName' => 'fingerprint', 'shortHelp' => 'lookup: (partial) SHA-256 or a name (CG_<CN>_<hash>, LINK-<hash>)', 'argDesc' => '[sha256]' );
        $this->supportedArguments['debugapi'] = array( 'niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen' );
        $this->supportedArguments['help'] = array( 'niceName' => 'help', 'shortHelp' => 'this message' );

        $this->usageMsg = PH::boldText( "USAGE: " ) . "php " . basename( __FILE__ ) . " type=chainguard in=api://192.168.1.1 actions=update certtypes=root dryrun\n"
            . "  firewall:         type=chainguard in=api://fw actions=update certtypes=root,intermediate commit admin=chainguard\n"
            . "  Panorama template: type=chainguard in=api://panorama template=TPL-DECRYPT actions=update commit\n"
            . "  SCM snippet:      type=chainguard in=scm-api://1234567890 snippet=pan-chainguard actions=update certtypes=root\n"
            . "  missing roots:    type=chainguard in=api://fw actions=missing-roots\n"
            . "  archive:          type=chainguard actions=build-archive policy='{\"sources\":[\"mozilla\",\"chrome\"]}' out=certs.tgz\n";

        $this->prepareSupportedArgumentsArray();

        PH::processCliArgs();
        $this->help( PH::$args );
        $this->arg_validation();

        $this->main();
    }

    private function log()
    {
        $debug = isset( PH::$args['debugapi'] );
        return function( $level, $msg ) use ( $debug ) {
            if( $level === 'debug' && !$debug )
                return;
            PH::print_stdout( ( $level === 'warning' ? ' * WARNING: ' : ' - ' ) . $msg );
        };
    }

    private function flag( $name )
    {
        return isset( PH::$args[$name] ) && PH::$args[$name] !== 'no' && PH::$args[$name] !== 'false';
    }

    private function arg( $name )
    {
        return isset( PH::$args[$name] ) && is_string( PH::$args[$name] ) && PH::$args[$name] !== '' ? PH::$args[$name] : null;
    }

    public function main()
    {
        $action = $this->arg( 'actions' ) !== null ? strtolower( $this->arg( 'actions' ) ) : 'show';
        if( !in_array( $action, self::ACTIONS, TRUE ) )
            $this->display_error_usage_exit( 'actions=' . $action . ' is not supported - ' . implode( '|', self::ACTIONS ) );
        $this->cgDryRun = $this->flag( 'dryrun' );
        $this->cacheDir = $this->arg( 'cachedir' ) !== null ? $this->arg( 'cachedir' ) : PH::privateTempDir( 'pan-os-php-chainguard' );
        $log = $this->log();

        try
        {
            if( $action === 'build-archive' )
                return $this->buildArchive( $log );
            if( $action === 'lookup' )
                return $this->lookup( $log );

            $cg = new ChainGuard( $this->target( $log ), $log );
            PH::print_stdout( " - target: " . $cg->target()->describe() . ( $this->cgDryRun ? " (dry run)" : "" ) );
            $changed = FALSE;

            switch( $action )
            {
                case 'show':
                    $s = $cg->status( TRUE );
                    $this->printStatus( $s );
                    unset( $s['list'] );
                    PH::print_stdout( $s, FALSE, 'chainguard' );
                    break;

                case 'show-tree':
                    $tree = $cg->tree();
                    $this->printTree( $tree, '' );
                    PH::print_stdout( $tree, FALSE, 'chainguard' );
                    break;

                case 'update':
                    $types = $this->arg( 'certtypes' ) !== null ? array_map( 'trim', explode( ',', strtolower( $this->arg( 'certtypes' ) ) ) ) : array( 'root', 'intermediate' );
                    $skip = array();
                    if( $this->flag( 'skipdefault' ) )
                        $skip = $this->defaultFingerprints( $cg->target(), $log );
                    $res = $cg->update( $this->archive( $log ), $types, $this->cgDryRun, $skip );
                    PH::print_stdout( $this->cgDryRun
                        ? " - update dry run: " . $res['to-delete'] . " to delete, " . $res['to-add'] . " to add"
                        : " - " . $res['deleted'] . " certificates deleted, " . $res['added'] . " added, " . count( $res['skipped'] ) . " skipped, "
                            . $res['trusted'] . " as trusted root CA (" . $res['trusted-added'] . " set now)" );
                    PH::print_stdout( $res, FALSE, 'chainguard' );
                    $changed = $res['changed'];
                    break;

                case 'delete':
                    $res = $cg->delete( $this->cgDryRun );
                    PH::print_stdout( $this->cgDryRun ? " - delete dry run: " . $res['to-delete'] . " to delete" : " - " . $res['deleted'] . " certificates deleted" );
                    PH::print_stdout( $res, FALSE, 'chainguard' );
                    $changed = $res['deleted'] > 0;
                    break;

                case 'update-trusted':
                    $res = $cg->updateTrusted( $this->cgDryRun );
                    PH::print_stdout( " - " . $res['to-add'] . " certificates " . ( $this->cgDryRun ? "to enable" : "enabled" ) . " as trusted root CA, " . $res['to-remove'] . " removed" );
                    PH::print_stdout( $res, FALSE, 'chainguard' );
                    $changed = $res['to-add'] + $res['to-remove'] > 0;
                    break;

                case 'missing-roots':
                    $db = ChainGuardCcadb::fromCcadb( $this->cacheDir, 86400, $log );
                    $roots = $db->rootStore( $this->policy() );
                    $default = $cg->target() instanceof ChainGuardPanosTarget ? $this->defaultFingerprints( $cg->target(), $log ) : array();
                    $missing = $cg->missingRoots( $roots, $default );
                    PH::print_stdout( " - root store: " . count( $roots ) . " roots, " . count( $missing ) . " missing on the target (no Default Trusted CA, no own (CG_ / LINK-) certificate)" );
                    $out = array();
                    foreach( $missing as $sha => $d )
                    {
                        PH::print_stdout( "   " . ChainGuardUtil::nameFromCn( $sha, $d['name'], $cg->target()->nameLength() ) . "  " . $d['name'] . "  [" . $d['owner'] . "] (" . implode( ',', $d['sources'] ) . ")" );
                        $out[] = array( 'sha256' => $sha, 'name' => $d['name'], 'owner' => $d['owner'], 'sources' => $d['sources'], 'valid-to' => $d['valid_to'] );
                    }
                    PH::print_stdout( $out, FALSE, 'chainguard' );
                    break;

                case 'enable-default-cas':
                case 'disable-default-cas':
                    $t = $cg->target();
                    if( !$t instanceof ChainGuardPanosTarget )
                        derr( 'actions=' . $action . ': PAN-OS / Panorama only', null, FALSE );
                    $n = $action === 'enable-default-cas' ? $t->enableDefaultRootCas( $this->cgDryRun ) : $t->disableDefaultRootCas( $this->cgDryRun );
                    PH::print_stdout( " - " . $n . " Default Trusted CAs " . ( $this->cgDryRun ? "to " : "" ) . ( $action === 'enable-default-cas' ? "enable" : "disable" ) . ( $this->cgDryRun ? "" : "d" ) );
                    $changed = $n > 0;
                    break;

                case 'commit':
                    $changed = TRUE;
                    break;
            }

            if( ( $action === 'commit' || $this->flag( 'commit' ) ) && !$this->cgDryRun )
            {
                if( $changed || $action === 'commit' )
                {
                    PH::print_stdout( " - commit" . ( $this->arg( 'admin' ) !== null ? " (admin " . $this->arg( 'admin' ) . ")" : "" ) );
                    $cg->commit( $this->arg( 'admin' ) );
                }
                else
                    PH::print_stdout( " - nothing changed, no commit" );
            }
        }
        catch( ChainGuardException $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }
    }

    /** target from in= (only the connector, the configuration is not downloaded) */
    private function target( $log )
    {
        $in = $this->arg( 'in' );
        if( $in === null )
            $this->display_error_usage_exit( '"in" is missing from arguments' );
        if( strpos( $in, 'api://' ) === FALSE )
            $this->display_error_usage_exit( 'in= must be api://... or scm-api://... (live device / tenant)' );
        $io = PH::processIOMethod( $in, FALSE );
        if( $io['status'] !== 'ok' )
            derr( $io['msg'], null, FALSE );
        $connector = $io['connector'];
        if( isset( PH::$args['debugapi'] ) )
            $connector->setShowApiCalls( TRUE );
        $connector->setUTILtype( 'chainguard' );

        if( $io['type'] === 'scm-api' )
        {
            if( $this->arg( 'template' ) !== null || $this->arg( 'vsys' ) !== null )
                $this->display_error_usage_exit( 'SCM: snippet= or folder=, not template= / vsys=' );
            return new ChainGuardScmTarget( $connector, $this->arg( 'snippet' ), $this->arg( 'folder' ), $log );
        }
        if( $io['type'] !== 'api' )
            $this->display_error_usage_exit( 'in=' . $in . ' is not supported' );
        if( $this->arg( 'snippet' ) !== null || $this->arg( 'folder' ) !== null )
            $this->display_error_usage_exit( 'snippet= / folder= are SCM arguments' );
        $connector->setUTILaction( 'chainguard' );
        return new ChainGuardPanosTarget( $connector, $this->arg( 'template' ), $this->arg( 'vsys' ), $log );
    }

    private function policy()
    {
        return ChainGuardCcadb::validatePolicy( $this->arg( 'policy' ) !== null ? $this->arg( 'policy' ) : ChainGuardCcadb::ALL_VENDORS_POLICY );
    }

    private function archive( $log )
    {
        $certs = $this->arg( 'certs' ) !== null ? $this->arg( 'certs' ) : 'ccadb';
        if( $certs === 'content' )
        {
            PH::print_stdout( " - certificate archive: pan-chainguard-content (named with certs=content)" );
            return ChainGuardCertArchive::fromUrl( ChainGuardCertArchive::CONTENT_URL, $this->cacheDir . '/certificates-content.tgz', 6 * 3600 );
        }
        if( $certs === 'ccadb' )
        {
            PH::print_stdout( " - certificate archive: built from CCADB" );
            $b = ChainGuard::buildArchive( $this->cacheDir, $this->policy(), !$this->flag( 'nointermediates' ), null, FALSE, !$this->flag( 'nocrtsh' ), $log );
            return $b['archive'];
        }
        PH::print_stdout( " - certificate archive: " . $certs );
        return ChainGuardCertArchive::fromFile( $certs );
    }

    private function defaultFingerprints( $target, $log )
    {
        if( !$target instanceof ChainGuardPanosTarget )
            return array();
        $t = $target->connector;
        $t->refreshSystemInfos();
        $cache = $this->cacheDir . '/default-cas-' . preg_replace( '/[^A-Za-z0-9._-]/', '_', $t->info_model . '-' . $t->info_PANOS_version ) . '.json';
        if( !is_dir( $this->cacheDir ) )
            @mkdir( $this->cacheDir, 0700, TRUE );
        PH::print_stdout( " - Default Trusted CAs: " . ( is_file( $cache ) ? "from cache " . $cache : "export (once per model / version)" ) );
        return $target->defaultTrustedFingerprints( $cache );
    }

    private function buildArchive( $log )
    {
        $out = $this->arg( 'out' );
        if( $out === null )
            $this->display_error_usage_exit( 'build-archive: out=[file.tgz] is missing' );
        $old = null;
        if( $this->arg( 'certs' ) !== null && !in_array( $this->arg( 'certs' ), array( 'content', 'ccadb' ), TRUE ) )
            $old = ChainGuardCertArchive::fromFile( $this->arg( 'certs' ) );
        $b = ChainGuard::buildArchive( $this->cacheDir, $this->policy(), !$this->flag( 'nointermediates' ), $old, $this->arg( 'certs' ) === 'content', !$this->flag( 'nocrtsh' ), $log );
        $b['archive']->save( $out );
        PH::print_stdout( " - " . count( $b['roots'] ) . " roots, " . count( $b['intermediates'] ) . " intermediates -> " . $out . " (" . $b['archive']->count() . " certificates)" );
        foreach( $b['stats'] as $k => $v )
            PH::print_stdout( "   " . $k . ": " . $v );
        if( count( $b['missing'] ) > 0 )
            PH::print_stdout( " * WARNING: " . count( $b['missing'] ) . " certificates not found" );
        PH::print_stdout( array( 'file' => $out, 'roots' => count( $b['roots'] ), 'intermediates' => count( $b['intermediates'] ), 'stats' => $b['stats'], 'missing' => $b['missing'] ), FALSE, 'chainguard' );
    }

    private function lookup( $log )
    {
        $fp = $this->arg( 'fingerprint' );
        if( $fp === null )
            $this->display_error_usage_exit( 'lookup: fingerprint= is missing' );
        $db = ChainGuardCcadb::fromCcadb( $this->cacheDir, 86400, $log );
        $res = $db->lookup( $fp );
        foreach( $res as $sha => $c )
            PH::print_stdout( " - " . $sha . " " . $c['type'] . " \"" . $c['name'] . "\" owner \"" . $c['owner'] . "\"" . ( $c['type'] === 'intermediate' ? " issuer \"" . $c['parent_name'] . "\"" : " (" . implode( ',', $c['status'] ) . ")" ) );
        if( count( $res ) === 0 )
            PH::print_stdout( " - not found in CCADB (or not valid)" );
        PH::print_stdout( array_values( $res ), FALSE, 'chainguard' );
    }

    private function printStatus( $s )
    {
        PH::print_stdout( " - " . $s['certificates'] . " managed device certificates (" . $s['roots'] . " roots, " . $s['expired'] . " expired)" );
        PH::print_stdout( " - " . $s['trusted-root-ca'] . " of them trusted root CA" );
        if( count( $s['not-trusted'] ) > 0 )
            PH::print_stdout( " * WARNING: " . count( $s['not-trusted'] ) . " certificates not trusted - run actions=update-trusted" );
        if( !empty( $s['disabled-default-cas'] ) )
            PH::print_stdout( " * WARNING: " . $s['disabled-default-cas'] . " Default Trusted CAs are disabled - actions=enable-default-cas enables them" );
        foreach( $s['list'] as $name => $c )
            PH::print_stdout( "   " . $name . ( $c['subject'] === $c['issuer'] ? " R" : " I" ) . ( $c['expired'] === TRUE ? " (expired)" : "" )
                . " \"" . ( $c['subject-cn'] !== null ? $c['subject-cn'] : $c['subject'] ) . "\" issuer \"" . ( $c['issuer-cn'] !== null ? $c['issuer-cn'] : $c['issuer'] ) . "\"" );
    }

    private function printTree( $nodes, $indent )
    {
        foreach( $nodes as $n )
        {
            PH::print_stdout( $indent . "- " . $n['name'] . " \"" . $n['subject'] . "\"" . ( $n['expired'] === TRUE ? " (expired)" : "" ) );
            $this->printTree( $n['children'], $indent . "    " );
        }
    }
}
