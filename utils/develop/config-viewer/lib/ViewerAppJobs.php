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
 * Part of ViewerApp (trait: the same class - $this, private methods and self:: are those of ViewerApp):
 * jobs (runs of pan-os-php with result files): create a run with its checked arguments, list, result files.
 */
trait ViewerAppJobs
{
    // ------------------------------------------------------------------ jobs: create a run, its arguments, list, result files

    /**
     * @param bool $mayWait a page of a plug-in starts many runs at once: when the queue of the project is full, a run type
     *                      of JOB_WAIT_TYPES waits (state 'waiting', checked like any other run) instead of a refusal (429)
     */
    public function jobCreate( array $user, $pid, $cid, $type, array $in, bool $mayWait = FALSE ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        if( !is_string( $type ) || !in_array( $type, $this->jobTypes(), TRUE ) )
            throw new ViewerException( 'not found', 404 );
        $plugin = $this->pluginRuns()[$type] ?? null;
        // a run works on the whole configuration
        self::needUnlimited( $p, 'a ' . $type . ' run' );
        // a run type of a plug-in with 'input' => 'none' has no version (its input is a project file); an import neither
        $noVersion = ( $plugin !== null && $plugin['input'] === 'none' ) || in_array( $type, array( 'import', 'appid', 'geoip', 'dlpref', 'ldap', 'ldap-discover', 'egress-ip', 'scm-pa', 'panw-data', 'panw-support', 'device-commit', 'device-push' ), TRUE )
            // the PSK list: of a version and / or (with an SCM key) of the firewalls managed by SCM
            || ( $type === 'psk-list' && $cid === null );
        // the project of the installation-wide runs has only App-ID / MaxMind / PANW data runs; MaxMind and PANW data are
        // installation-wide only
        if( ( $p['pid'] === self::SYSTEM_PID && !in_array( $type, array( 'appid', 'geoip', 'dlpref', 'panw-data', 'panw-support' ), TRUE ) )
            || ( in_array( $type, array( 'geoip', 'dlpref', 'panw-data', 'panw-support' ), TRUE ) && $p['pid'] !== self::SYSTEM_PID ) )
            throw new ViewerException( 'not found', 404 );
        if( $noVersion !== ( $cid === null ) )
            throw new ViewerException( 'not found', 404 );
        $c = $noVersion ? array( 'id' => 0 ) : $this->configGet( $p, $cid );

        $args = array();
        if( $type === 'import' )
        {
            // the configuration of a firewall / Panorama (XML API) or an SCM tenant, read only, with an API key of this
            // user; becomes a new version. Needs: network for runs (administrator), network of this project (owner),
            // the target allowed by the lists of the administrator, write permission.
            $this->projectGet( $user, $pid, 'write' );
            // a sync: one list (type) of the SCM tenant, of every location or of one - the rest from the last import
            $sync = !empty( $in['sync'] ) && $in['sync'] !== 'false' ? $this->syncCheck( $user, $p, $in ) : null;
            if( $sync !== null && self::str( $in['kid'] ?? '' ) === '' )
                $in['kid'] = $sync['kid'];
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$k || !in_array( $k['kind'], array( 'panos', 'scm' ), TRUE ) )
                throw new ViewerException( 'kid: one of your API keys of a firewall / Panorama or an SCM tenant (Account, My API keys)', 400 );
            if( $sync !== null && ( $k['kind'] !== 'scm' || (string)$k['target'] !== $sync['tsg'] ) )
                throw new ViewerException( 'kid: a sync needs one of your API keys of the SCM tenant TSG ' . $sync['tsg'], 400 );
            // an API token: only with the permission "read" of the token for this key, unlocked by the user (todo/mcp-server.md, step 4)
            $this->tokenKeyCheck( $user, $k, 'read' );
            // the order of the reasons: installation, project, target
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->networkRefusal( $k['kind'], $k['target'], $user ), 403 );
            if( empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( ( $why = $this->networkRefusal( $k['kind'], $k['target'], $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            $source = $in['source'] ?? 'candidate';
            if( !in_array( $source, array( 'candidate', 'running' ), TRUE ) || ( $k['kind'] === 'scm' && $source !== 'candidate' ) )
                throw new ViewerException( 'source: candidate or running (PAN-OS)', 400 );
            // only references here - the runner builds the steps and the key store of the run when it starts
            $role = self::bindRole( $p, $k['kind'], $k['target'], $in['role'] ?? null );
            // one import of a project at a time (a second click while the first is queued / running)
            $busy = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = 'import' AND state IN ('queued', 'running') ORDER BY id LIMIT 1", array( $p['id'] ) )->fetch();
            if( $busy )
                throw new ViewerException( 'an import of this project is already queued / running (run ' . substr( $busy['jid'], 0, 8 ) . ') - see Runs and project files', 409 );
            $args = array( 'x-import-key=' . $k['kid'], 'x-import-target=' . $k['kind'] . ':' . $k['target'], 'x-import-source=' . $source );
            // started with an API token: the runner checks the token again when the run starts (taken back in between: no import)
            if( isset( $user['token'] ) )
                $args[] = 'x-import-token=' . $user['token']['tid'];
            if( $role !== null )
                $args[] = 'x-role=' . $role;
            // SCM: the scope of the import - given with the import (chosen the first time / changed by the owner) or the
            // one of the project; fixed in the arguments of the run
            if( $sync !== null )
            {
                $args[] = 'x-import-sync=' . $sync['area'];
                if( $sync['location'] !== null )
                    $args[] = 'x-import-syncloc=' . $sync['location'];
                $args[] = 'x-import-syncbase=' . $sync['base'];
            }
            elseif( $k['kind'] === 'scm' )
            {
                if( isset( $in['scope'] ) )
                {
                    $given = self::scopeCheck( $in['scope'] );
                    if( $given !== self::scopeOf( $p ) )
                    {
                        if( self::scopeOf( $p ) !== null && $p['role'] !== 'owner' )
                            throw new ViewerException( 'not allowed: the scope of the SCM import is changed by the owner', 403 );
                        $this->q( 'UPDATE projects SET import_scope = ? WHERE id = ?', array( json_encode( $given ), $p['id'] ) );
                    }
                    $scope = $given;
                }
                else
                    $scope = self::scopeOf( $p ) ?? self::DEFAULT_SCOPE;
                $args[] = 'x-import-areas=' . implode( ',', array_merge( array( 'config' ), self::scopeAreas( $scope ) ) );
                $args[] = 'x-import-egress=' . ( !empty( $scope['egress'] ) ? 'yes' : 'no' );
                if( count( $scope['config_scope'] ?? array() ) > 0 )
                    $args[] = 'x-import-cscope=' . implode( ',', $scope['config_scope'] );
            }
        }
        // writing to a firewall / Panorama with an API key of the user (todo/mcp-server.md, step 4a): ViewerAppDevice
        $deviceState = null;
        if( in_array( $type, self::DEVICE_TYPES, TRUE ) )
        {
            list( $args, $devicePlaybook, $deviceState ) = $this->deviceJobArgs( $user, $p, $c, $type, $in );
            if( $devicePlaybook !== null )
                $playbookJoined = $devicePlaybook;
        }
        if( $type === 'egress-ip' )
        {
            // SCM tab: the egress IPs of a Prisma Access tenant, live with the egress-IP API key of this user (key store
            // kind egress IP, target = TSG). Network as for an import of the tenant (tsg:<TSG> on the allow list).
            $this->projectGet( $user, $pid, 'write' );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$k || $k['kind'] !== 'egressip' )
                throw new ViewerException( 'kid: one of your egress-IP API keys (Account, My API keys, kind egress IP)', 400 );
            $role = self::bindRole( $p, 'scm', $k['target'], $in['role'] ?? null );
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->networkRefusal( 'scm', $k['target'], $user ), 403 );
            if( empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( ( $why = $this->networkRefusal( 'scm', $k['target'], $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            self::egressLib();
            try
            {
                $req = SCMEgressIP::request( null, array( 'servicetype' => self::str( $in['servicetype'] ?? 'all' ), 'addrtype' => self::str( $in['addrtype'] ?? 'all' ),
                    'location' => self::str( $in['location'] ?? 'all' ) ) );
            }
            catch( Exception $e )
            {
                throw new ViewerException( $e->getMessage(), 400 );
            }
            $env = self::str( $in['env'] ?? 'prod8' );
            if( !SCMEgressIP::validEnv( $env ) )
                throw new ViewerException( 'env: prod8 (default), prod6, prod (older tenants) or another prod<N>', 400 );
            $args = array( 'x-egress-key=' . $k['kid'], 'x-egress-target=egressip:' . $k['target'], 'servicetype=' . $req['serviceType'],
                'addrtype=' . $req['addrType'], 'location=' . $req['location'], 'env=' . $env );
            if( $role !== null )
                $args[] = 'x-role=' . $role;
        }
        if( $type === 'scm-pa' )
        {
            // SCM tab, Prisma Access (Infrastructure, …) read live: scm_pa_export.php of the area of the page with the
            // SCM key of this user (key store kind SCM, target = TSG), read only. Network as for an import of the tenant.
            $this->projectGet( $user, $pid, 'write' );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $page = self::str( $in['page'] ?? '' );
            if( $page !== 'all' && !isset( self::SCM_PA_PAGES[$page] ) )
                throw new ViewerException( 'page: all | ' . implode( ' | ', array_keys( self::SCM_PA_PAGES ) ), 400 );
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$k || $k['kind'] !== 'scm' )
                throw new ViewerException( 'kid: one of your SCM keys (Account, My API keys, kind SCM)', 400 );
            $role = self::bindRole( $p, 'scm', $k['target'], $in['role'] ?? null );
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->networkRefusal( 'scm', $k['target'], $user ), 403 );
            if( empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( ( $why = $this->networkRefusal( 'scm', $k['target'], $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            $args = array( 'x-scmpa-key=' . $k['kid'], 'x-scmpa-target=scm:' . $k['target'], 'x-scmpa-page=' . $page );
            // Cloud Identity Engine: the groups of the directories only when asked for (a large directory takes minutes)
            if( $page === 'cie' && !empty( $in['cie_groups'] ) )
                $args[] = 'x-scmpa-ciegroups=1';
            if( $role !== null )
                $args[] = 'x-role=' . $role;
        }
        if( $type === 'psk-list' )
        {
            // the IKE gateways and pre-shared keys (type=scm-ngfw-psk-list): of this version (offline) and / or, with an SCM
            // key of this user, of the firewalls managed by the SCM tenant (newest local configuration, read only) - then
            // both compared by the SHA-1 of the pre-shared key. The PSK lists (clear text) are sensitive results:
            // downloadable once. Write permission, not with an API token.
            $this->projectGet( $user, $pid, 'write' );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $kid = self::str( $in['kid'] ?? '' );
            if( $kid === '' && $cid === null )
                throw new ViewerException( 'a version and / or kid (one of your SCM keys) is needed', 400 );
            if( $kid !== '' )
            {
                $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( $kid, $user['id'] ) )->fetch();
                if( !$k || $k['kind'] !== 'scm' )
                    throw new ViewerException( 'kid: one of your SCM keys (Account, My API keys, kind SCM)', 400 );
                $role = self::bindRole( $p, 'scm', $k['target'], $in['role'] ?? null );
                if( !$this->networkGet()['enabled'] )
                    throw new ViewerException( (string)$this->networkRefusal( 'scm', $k['target'], $user ), 403 );
                if( empty( $p['network'] ) )
                    throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
                if( ( $why = $this->networkRefusal( 'scm', $k['target'], $user ) ) !== null )
                    throw new ViewerException( $why, 403 );
                $args = array( 'x-psk-key=' . $k['kid'], 'x-psk-target=scm:' . $k['target'] );
                if( $role !== null )
                    $args[] = 'x-role=' . $role;
            }
        }
        if( $type === 'ldap-discover' )
        {
            // help for a first LDAP query: the domain controllers of an AD domain (DNS SRV) and the base DN (RootDSE of
            // the first that answers - anonymous, no password, no key). Network as for an import; the allow list must
            // cover the hosts of the domain (e.g. *.example.local) - only servers in the domain are asked.
            $this->projectGet( $user, $pid, 'write' );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $domain = strtolower( trim( self::str( $in['domain'] ?? '' ) ) );
            if( strlen( $domain ) > 253 || !preg_match( '/^([a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$/', $domain ) )
                throw new ViewerException( 'domain: the DNS name of the AD domain, e.g. example.local', 400 );
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->networkRefusal( 'panos', 'dc.' . $domain, $user ), 403 );
            if( empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( $this->networkRefusal( 'panos', $domain, $user ) !== null && ( $why = $this->networkRefusal( 'panos', 'dc.' . $domain, $user ) ) !== null )
                throw new ViewerException( $why . ' - the administrator puts *.' . $domain . ' on the allow list', 403 );
            $args = array( 'x-ldap-discover-target=' . $domain, 'mode=discover', 'domain=' . $domain, 'out=%JOB%/ldap.json' );
            if( isset( $in['ldaps'] ) && ( $in['ldaps'] === FALSE || $in['ldaps'] === 'no' || $in['ldaps'] === 'false' ) )
                $args[] = 'ldaps=no';
        }
        if( $type === 'ldap' || $type === 'ldap-users' )
        {
            // an LDAP query of the user (type=ldap-query) or the users of the security rules of this version
            // (type=rule actions=user-check-ldap: show the ones that do not exist any more, or remove them - a result
            // configuration). The password: the user's key store entry ldap_user<bind user>. Network as for an import.
            $this->projectGet( $user, $pid, 'write' );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $qr = $this->q( 'SELECT * FROM ldap_queries WHERE qid = ? AND user_id = ?', array( self::str( $in['qid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$qr )
                throw new ViewerException( 'qid: one of your saved LDAP queries', 400 );
            $k = $this->q( "SELECT * FROM user_keys WHERE user_id = ? AND kind = 'ldap' AND target = ?", array( $user['id'], strtolower( $qr['bind_user'] ) ) )->fetch();
            if( !$k )
                throw new ViewerException( 'no LDAP account ' . $qr['bind_user'] . ' under Account, My API keys (kind LDAP account: bind user + password)', 400 );
            $q = self::ldapQueryCheck( array( 'name' => $qr['name'], 'server' => $qr['server'], 'domain' => $qr['domain'] ?? '', 'ldaps' => (int)( $qr['ldaps'] ?? 1 ), 'bind_user' => $qr['bind_user'], 'base_dn' => $qr['base_dn'],
                'attribute' => $qr['attribute'], 'mode' => $type === 'ldap' ? $qr['mode'] : 'validation', 'users' => $qr['users'], 'group' => $qr['grp'], 'transitive' => $qr['transitive'] ) );
            // automatic server: the target is the domain (auto:<domain>) - the allow list must cover its hosts
            $target = $q['server'] === '' ? 'auto:' . $q['domain'] : $q['host'];
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->ldapRefusal( $target, $user ), 403 );
            if( empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( ( $why = $this->ldapRefusal( $target, $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            $args = array( 'x-' . $type . '-key=' . $k['kid'], 'x-' . $type . '-target=' . $target );
            if( $type === 'ldap' )
            {
                if( $q['mode'] === 'validation' && $q['users'] === '' )
                    throw new ViewerException( 'the query has no users to check', 400 );
                array_push( $args, 'mode=' . $q['mode'], 'ldapServer=' . ( $q['server'] === '' ? 'auto' : $q['server'] ), 'ldapUser=' . $q['bind_user'], 'dn=' . $q['base_dn'], 'filtercriteria=' . $q['attribute'] );
                if( $q['server'] === '' )
                {
                    $args[] = 'domain=' . $q['domain'];
                    if( !$q['ldaps'] )
                        $args[] = 'ldaps=no';
                }
                if( $q['users'] !== '' )
                    $args[] = 'users=' . $q['users'];
                if( $q['grp'] !== '' )
                    $args[] = 'group=' . $q['grp'];
                if( $q['transitive'] )
                    $args[] = 'transitive=yes';
                array_push( $args, 'out=%JOB%/ldap.json', 'csv=%JOB%/ldap.csv' );
            }
            else
            {
                $remove = ( $in['action'] ?? 'show' ) === 'remove';
                // the arguments of the action (separated by ',', no ':' / '/'): show|remove, bind user, server as
                // ldaps%host[%port], base DN (';' instead of ','), attribute, existentUser
                if( preg_match( '#[:/]#', $q['bind_user'] . $q['base_dn'] ) )
                    throw new ViewerException( 'bind user and base DN: no ":" or "/" for the check of the rules', 400 );
                if( $q['server'] === '' )
                    // automatic: auto%<domain> (LDAPS) / auto-ldap%<domain>
                    $server = ( $q['ldaps'] ? 'auto' : 'auto-ldap' ) . '%' . $q['domain'];
                else
                {
                    preg_match( '#^(ldaps?)://([^:]+)(?::([0-9]+))?$#', $q['server'], $s );
                    $server = $s[1] . '%' . $s[2] . ( isset( $s[3] ) ? '%' . $s[3] : '' );
                }
                $args[] = 'location=any';
                $args[] = 'actions=user-check-ldap:' . ( $remove ? 'remove' : 'show' ) . ',' . $q['bind_user'] . ',' . $server . ',' . str_replace( ',', ';', $q['base_dn'] ) . ',' . $q['attribute'] . ',false';
                if( $remove )
                    $args[] = 'out=%JOB%/out.xml';
            }
        }
        if( $type === 'panw-support' )
        {
            // the support portal: the sync of the copy of the user (PanwSupportStore) with the user's sign-in - every user
            // for himself; the session goes into the key store of the run when it starts (panwSupportSteps)
            $this->panwLoad();
            $args = $this->panwSupportJobArgs( $user, $p, $in );
        }
        if( $type === 'panw-data' )
        {
            // PANW data (tab "PANW data"): download of a source into the installation - administrator or user allowed to
            // update, network for runs, the hosts of the source on the allow list of the installation; no key
            $this->panwAdmin( $user );
            $src = $this->panwSource( $in['source'] ?? '' );
            if( $src->mode() !== 'cache' )
                throw new ViewerException( $src->title() . ' is asked live - nothing to update', 400 );
            // start addresses of this update (the price lists of the licences): given, else the ones of the data there is
            // (an "Update all" keeps the lists); every host on the allow list, nothing in offline mode
            $start = array();
            if( isset( $in['start'] ) && $in['start'] !== '' && $in['start'] !== array() )
            {
                if( !$src->startOption() )
                    throw new ViewerException( $src->title() . ': no addresses of its own (start)', 400 );
                $raw = is_array( $in['start'] ) ? $in['start'] : preg_split( '/[\s,]+/', (string)$in['start'] );
                try
                {
                    $start = PanwDataLicences::lists( array_map( 'strval', array_filter( $raw, 'is_scalar' ) ), null );
                }
                catch( InvalidArgumentException $e )
                {
                    throw new ViewerException( $e->getMessage(), 400 );
                }
            }
            $metaNow = PanwData::meta( $this->panwRoot( $src->id() )['root'], $src->id() );
            if( $src->startOption() && count( $start ) === 0 && is_array( $metaNow['sources'] ?? null ) )
                $start = array_values( array_filter( array_map( function( $x ) { return is_array( $x ) ? (string)( $x['url'] ?? '' ) : ''; }, $metaNow['sources'] ), 'strlen' ) );
            if( $this->offlineOn() )
                throw new ViewerException( self::OFFLINE_WHY, 403 );
            foreach( $src->hostsFor( $metaNow, $start ) as $h )
                if( ( $why = $this->networkRefusal( 'panos', $h ) ) !== null )
                    throw new ViewerException( $why, 403 );
            if( $this->q( "SELECT 1 FROM jobs WHERE project_id = ? AND type = 'panw-data' AND state IN ('queued', 'running') AND args LIKE ?",
                array( $p['id'], '%"x-panw-source=' . $src->id() . '"%' ) )->fetch() )
                throw new ViewerException( 'an update of ' . $src->id() . ' is queued / running already', 409 );
            $args = array( 'x-panw-source=' . $src->id() );
            if( !empty( $in['full'] ) )
                $args[] = 'x-panw-full=yes';
            if( count( $start ) )
                $args[] = 'x-panw-start=' . implode( ' ', $start );
        }
        if( $type === 'appid' || $type === 'geoip' )
        {
            // App-ID database from a firewall / Panorama (type=download-predefined, read only): for the installation
            // (administrator, project of the installation) or for one project (write); MaxMind GeoLite2 (installation):
            // download with the maxmind-licensekey of the administrator, or an uploaded zip (geoipUpload)
            if( isset( $user['token'] ) )
                throw new ViewerException( 'not allowed with an API token', 403 );
            $central = $p['pid'] === self::SYSTEM_PID;
            if( !$central )
                $this->projectGet( $user, $pid, 'write' );
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            $want = $type === 'appid' ? 'panos' : 'named';
            if( !$k || $k['kind'] !== $want || ( $type === 'geoip' && $k['target'] !== 'maxmind-licensekey' ) )
                throw new ViewerException( 'kid: ' . ( $type === 'appid' ? 'one of your API keys of a firewall / Panorama' : 'your maxmind-licensekey' ) . ' (Account, My API keys)', 400 );
            $host = $type === 'appid' ? $k['target'] : self::MAXMIND_HOST;
            if( !$this->networkGet()['enabled'] )
                throw new ViewerException( (string)$this->networkRefusal( 'panos', $host, $user ), 403 );
            if( !$central && empty( $p['network'] ) )
                throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
            if( ( $why = $this->networkRefusal( 'panos', $host, $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            $args = array( 'x-' . $type . '-key=' . $k['kid'], 'x-' . $type . '-target=' . $host );
        }
        if( $type === 'dlpref' )
        {
            // the reference of the predefined DLP entries of the installation from a tenant (scm_pa_export.php area=dlp
            // dlp-predefined-update, read only): an administrator, with his own SCM key
            if( isset( $user['token'] ) || empty( $user['is_admin'] ) )
                throw new ViewerException( 'not found', 404 );
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$k || $k['kind'] !== 'scm' )
                throw new ViewerException( 'kid: one of your SCM keys (Account, My API keys)', 400 );
            if( ( $why = $this->networkRefusal( 'scm', $k['target'], $user ) ) !== null )
                throw new ViewerException( $why, 403 );
            $args = array( 'x-dlpref-key=' . $k['kid'], 'x-dlpref-target=' . $k['target'] );
        }
        if( in_array( $type, array( 'object-merger', 'rule-merger', 'merger-possible-report' ), TRUE ) )
            $args = $this->mergerArgs( $user, $pid, $type, $in );
        // another pan-os-php image for a built-in run (stats, playbook): by its name in the list of the installation, as
        // for a run type of a plug-in with a field of kind "image" - e.g. the same playbook with an older release
        if( in_array( $type, self::RUN_IMAGE_TYPES, TRUE ) )
        {
            $image = $in['image'] ?? '';
            if( $image !== '' && ( !is_string( $image ) || !in_array( $image, $this->runImages(), TRUE ) ) )
                throw new ViewerException( 'image: one of the images of this installation (' . ( implode( ', ', $this->runImages() ) ?: 'none is set up' ) . ') or empty', 400 );
        }
        if( $type === 'stats' )
        {
            $location = $in['location'] ?? 'any';
            if( !is_string( $location ) || !preg_match( '/^[A-Za-z0-9 _.\-]{1,63}$/', $location ) )
                throw new ViewerException( 'location: letters, digits, space and . _ - only', 400 );
            $args = array( 'location=' . $location, 'actions=display-bpa', 'json-to-folder', 'debugapi' );
        }
        // the device / network settings of the version against a rule set (type=config-validation, read only): the
        // target is the firewall / Panorama itself, a template, a template stack (or every one), the stack of a firewall
        if( $type === 'config-validation' )
        {
            unset( $in['bp'] );
            $target = $in['target'] ?? 'device';
            if( !is_string( $target ) || !preg_match( '/^(device|template-stack:any|(template|template-stack|firewall):[A-Za-z0-9][A-Za-z0-9 _.\-]{0,62})$/', $target ) )
                throw new ViewerException( 'target: device | template:<name> | template-stack:<name> | template-stack:any | firewall:<serial>', 400 );
            $area = $in['area'] ?? '';
            if( !in_array( $area, array( '', null, 'device', 'network' ), TRUE ) )
                throw new ViewerException( 'area: device | network (or empty: both)', 400 );
            $args = array( 'target=' . $target );
            if( $area !== '' && $area !== null )
                $args[] = 'area=' . $area;
            // a rule set of the project instead of the ones shipped with pan-os-php - checked again now
            $rf = $in['rules'] ?? null;
            if( $rf !== null && $rf !== '' )
            {
                $f = $this->fileGet( $p, $rf, 'validation' );
                if( ( $why = self::validationRulesCheck( json_decode( (string)file_get_contents( $f['path'] ), TRUE ) ) ) !== null )
                    throw new ViewerException( 'validation rules: ' . $why, 400 );
                $args[] = 'rules=%FILES%/' . $f['file'];
            }
            if( !empty( $in['all'] ) )
                $args[] = 'all';
            // the report as result files of the run (its folder is the working directory)
            $args[] = 'actions=validate/exportToHtml:config-validation.html/exportToJson:config-validation.json';
        }
        if( $type === 'diff' )
        {
            // two versions of the project: this one (file1, the original) and 'other' (file2, the newer one); no in= -
            // with in= type=diff compares inside one file. Set commands from file1 to file2 on request.
            // … or the result configurations of two finished runs of the project (run1 = file1, run2 = file2), e.g. the
            // same playbook on the same version with two pan-os-php images - without making versions of the results.
            // The version of the request is the one run1 ran on.
            // … or two parts of this one version: the XPath with {{name}} (e.g. …/device-group/entry[@name='{{name}}']),
            // name1 = file1, name2 = file2 - type=diff file1=<version> filter=<XPath> name1= name2= (e.g. two device groups)
            $twoNames = isset( $in['name1'] ) || isset( $in['name2'] );
            if( $twoNames )
            {
                if( isset( $in['run1'] ) || isset( $in['run2'] ) || ( $in['other'] ?? null ) !== null || ( $in['filter'] ?? null ) !== null && $in['filter'] !== '' )
                    throw new ViewerException( 'diff: two names compare two parts of this version - no other version, runs or diff filter', 400 );
                foreach( array( 'name1', 'name2' ) as $k )
                    if( !is_string( $in[$k] ?? null ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9 _.:\-]{0,62}$/', $in[$k] ) )
                        throw new ViewerException( 'diff: ' . $k . ' - the name of a device group / vsys / template / … (letters, digits, space . _ : -)', 400 );
                if( $in['name1'] === $in['name2'] )
                    throw new ViewerException( 'diff: two different names', 400 );
                $xt = $in['xpath'] ?? '';
                if( !is_string( $xt ) || substr_count( $xt, '{{name}}' ) !== 1 )
                    throw new ViewerException( 'diff: xpath with {{name}} once, e.g. /config/devices/entry[@name=\'localhost.localdomain\']/device-group/entry[@name=\'{{name}}\']', 400 );
                $args = array( 'file1=%PROJECT%/' . $c['file'] );
            }
            elseif( isset( $in['run1'] ) || isset( $in['run2'] ) )
            {
                $r1 = $this->jobResultArg( $p, $in['run1'] ?? null, 'run1' );
                $r2 = $this->jobResultArg( $p, $in['run2'] ?? null, 'run2' );
                if( $r1['job']['jid'] === $r2['job']['jid'] )
                    throw new ViewerException( 'diff: choose two different runs', 400 );
                if( (int)$r1['job']['config_id'] !== (int)$c['id'] )
                    throw new ViewerException( 'diff: the version of the request is the one run1 ran on', 400 );
                $args = array( 'file1=' . $r1['arg'], 'file2=' . $r2['arg'] );
            }
            else
            {
                $other = $this->configGet( $p, $in['other'] ?? null );
                if( (int)$other['id'] === (int)$c['id'] )
                    throw new ViewerException( 'diff: choose two different versions', 400 );
                $args = array( 'file1=%PROJECT%/' . $c['file'], 'file2=%PROJECT%/' . $other['file'] );
            }
            // with outputformatset type=diff prints only the set commands - display-xpath-and-xmlnode keeps the XML
            // differences ( XPATH + / - ) in run.log as well, as without set commands
            if( !empty( $in['setcommands'] ) )
            {
                $args[] = 'outputformatset=set-commands.txt';
                $args[] = 'display-xpath-and-xmlnode';
            }
            if( !empty( $in['noruleordercheck'] ) )
                $args[] = 'noruleordercheck';
            // filter: a diff filter file of the project (filter JSON: include, exclude, added, deleted, …) - checked again now
            $ff = $in['filter'] ?? null;
            if( $ff !== null && $ff !== '' )
            {
                if( ( $in['xpath'] ?? '' ) !== '' && ( $in['xpath'] ?? null ) !== null )
                    throw new ViewerException( 'diff: either a filter file or an XPath', 400 );
                $f = $this->fileGet( $p, $ff, 'difffilter' );
                if( ( $why = DiffLog::filterCheck( json_decode( (string)file_get_contents( $f['path'] ), TRUE ) ) ) !== null )
                    throw new ViewerException( 'diff filter: ' . $why, 400 );
                $args[] = 'filter=%FILES%/' . $f['file'];
            }
            // filter: an XPath of the configuration (never a file - type=diff reads a filter that is a file name)
            $xf = $in['xpath'] ?? '';
            if( $xf !== '' && $xf !== null )
            {
                if( !is_string( $xf ) || strlen( $xf ) > 2000 || preg_match( '/[\x00-\x1F\x7F]|\.\./', $xf )
                    || !preg_match( '#^/(config|policy|template|template-stack|cloud_services|device-group)(/|\[|$)#', $xf ) )
                    throw new ViewerException( 'diff: xpath - an XPath of the configuration, e.g. /config/devices/entry[@name=\'localhost.localdomain\']/device-group', 400 );
                $args[] = 'filter=' . $xf;
                if( $twoNames )
                {
                    $args[] = 'name1=' . $in['name1'];
                    $args[] = 'name2=' . $in['name2'];
                }
            }
        }
        if( $type === 'playbook' )
        {
            // a playbook file of the project or a predefined one (turned on by an administrator), checked again now
            // (PLAYBOOK_* rules); the stage files, the set commands and the result configuration stay in the folder of the run
            $predefined = $in['predefined'] ?? null;
            if( $predefined !== null && $predefined !== '' )
            {
                if( isset( $in['playbook'] ) && $in['playbook'] !== '' )
                    throw new ViewerException( 'playbook or predefined - not both', 400 );
                if( !self::playbookName( $predefined ) || !in_array( $predefined, array_column( $this->playbooksPredefined(), 'name' ), TRUE ) )
                    throw new ViewerException( 'predefined playbook not offered here (an administrator turns them on)', 400 );
                $this->playbookCheck( json_decode( (string)file_get_contents( $this->playbookDir() . '/' . $predefined ), TRUE ) );
                $json = 'json=$$playbook$$/' . $predefined;
            }
            else
            {
                $pb = $this->fileGet( $p, $in['playbook'] ?? null, 'playbook' );
                $this->playbookCheck( json_decode( (string)file_get_contents( $pb['path'] ), TRUE ) );
                $json = 'json=%FILES%/' . $pb['file'];
            }
            $meta = array( 'playbook' => isset( $pb ) ? $pb['fid'] : 'predefined:' . $predefined, 'then' => null, 'bp' => null );
            // "then": a second playbook file of the project whose steps run after the first, in the same run (e.g. the
            // stats and the security profile overviews of the result). Both are checked; the run gets one playbook -
            // the first with the steps of the second appended - written into its folder when it is queued (playbook.json)
            $then = $in['then'] ?? null;
            $fj = json_decode( (string)file_get_contents( isset( $pb ) ? $pb['path'] : $this->playbookDir() . '/' . $predefined ), TRUE );
            $joined = FALSE;
            if( $then !== null && $then !== '' )
            {
                $tf = $this->fileGet( $p, $then, 'playbook' );
                $meta['then'] = $tf['fid'];
                $tj = json_decode( (string)file_get_contents( $tf['path'] ), TRUE );
                $this->playbookCheck( $tj );
                $fj['command'] = array_merge( array_values( $fj['command'] ), array_values( $tj['command'] ) );
                $this->playbookCheck( $fj );
                $joined = TRUE;
            }
            // another release (image): the SCM variants of the steps ("scm": false / { … }, "platform": "scm" | "panos")
            // are resolved here for the version of the run, with the code of this pan-os-php (PLAYBOOK__::platformCommands) -
            // a release before them passes their values on as arguments ("unsupported argument provided") and runs the
            // steps of both platforms. So every release runs the same plain steps.
            if( ( $in['image'] ?? '' ) !== '' && self::playbookHasPlatformKeys( $fj ) )
            {
                if( !class_exists( 'PLAYBOOK__' ) )
                    require_once dirname( __FILE__ ) . '/../../../lib/PLAYBOOK__.php';
                $fj['command'] = array_values( PLAYBOOK__::platformCommands( array_values( $fj['command'] ), PLAYBOOK__::inputIsSCM( $this->projectDir( $p['pid'] ) . '/' . $c['file'] ) ) );
                if( count( $fj['command'] ) === 0 )
                    throw new ViewerException( 'playbook: no step is left for this configuration (every step is for the other platform)', 400 );
                $this->playbookCheck( $fj );
                $joined = TRUE;
            }
            if( $joined )
            {
                $playbookJoined = json_encode( $fj, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
                $json = 'json=%JOB%/playbook.json';
            }
            $args = array_merge( array( $json, 'out=%JOB%/out.xml', 'stagename=stage/step-', 'outputformatset=set-commands.txt' ), self::playbookOptions( $in ) );
        }
        if( $type === 'export' )
            list( $args, $meta ) = $this->exportArgs( $p, $in );
        if( $plugin !== null )
        {
            // a run type of a plug-in: it builds the arguments from checked values (ViewerPluginRun); in= is always
            // the version, files only from this project, results only in the folder of the run
            foreach( $plugin['fields'] as $f )
                if( $f['required'] && ( !isset( $in[$f['name']] ) || $in[$f['name']] === '' || $in[$f['name']] === array() ) )
                    throw new ViewerException( $f['name'] . ' is needed', 400 );
            // a run that needs an approval: only with every area of the newest plan approved - it gets a copy of that plan
            // (a review block: at least one item approved - the run gets the approval as a file and the run it belongs to)
            $review = ( $plugin['approval']['kind'] ?? null ) === 'review' ? $this->reviewGate( $p, $plugin ) : null;
            $approved = $review !== null ? $review['path'] : ( ( $plugin['approval'] ?? null ) !== null ? $this->approvalGate( $p, $plugin ) : null );
            // a run that reaches the tenant of a role: the own SCM key of the person for that tenant, the network rules
            $tenantArgs = ( $plugin['tenant'] ?? null ) !== null ? $this->pluginTenantCheck( $user, $p, $plugin ) : array();
            // store: the secret store of the plug-in in this project - write members, a person (never an API token); one
            // run that changes it at a time
            if( ( $plugin['store'] ?? null ) !== null )
            {
                if( isset( $user['token'] ) )
                    throw new ViewerException( 'a run that reads the secrets of the project is started by a person in the viewer, not by an API token', 403 );
                if( ( $p['role'] ?? 'read' ) === 'read' )
                    throw new ViewerException( 'not allowed: a run that reads the secrets of the project needs the project permission "write"', 403 );
                if( $plugin['store'] === 'write' )
                {
                    $types = array_keys( array_filter( $this->pluginRuns(), function( $r ) use ( $plugin ) { return $r['plugin'] === $plugin['plugin'] && ( $r['store'] ?? null ) === 'write'; } ) );
                    $busy = $this->q( "SELECT jid, type FROM jobs WHERE project_id = ? AND state IN ('waiting','queued','running','approval') AND type IN (" . implode( ',', array_fill( 0, count( $types ), '?' ) ) . ') LIMIT 1',
                        array_merge( array( $p['id'] ), $types ) )->fetch();
                    if( $busy !== FALSE )
                        throw new ViewerException( 'another run that can change the secrets of the project is not finished yet ("' . ( $this->pluginRuns()[$busy['type']]['title'] ?? $busy['type'] )
                            . '", run ' . substr( $busy['jid'], 0, 8 ) . ') - wait for it', 409 );
                }
            }
            // follows: finishes what a run of another run type did - one of them must have ended in this project
            if( ( $plugin['follows'] ?? null ) !== null && !$this->q( "SELECT 1 FROM jobs WHERE project_id = ? AND type = ? AND state IN ('done','failed') LIMIT 1", array( $p['id'], $plugin['follows'] ) )->fetch() )
                throw new ViewerException( 'first "' . ( $this->pluginRuns()[$plugin['follows']]['title'] ?? $plugin['follows'] ) . '": no such run of this project has ended', 409 );
            if( $review !== null )
            {
                // once: one run of this run type per approved result - what was sent is not sent again
                if( !empty( $plugin['once'] ) )
                {
                    $was = $this->q( "SELECT jid, state, started FROM jobs WHERE project_id = ? AND type = ? AND args LIKE ? ORDER BY id DESC",
                        array( $p['id'], $type, '%"x-approval-run=' . $review['jid'] . '"%' ) )->fetchAll();
                    foreach( $was as $w )
                        if( $w['state'] !== 'cancelled' || $w['started'] !== null )
                            throw new ViewerException( 'this result was used already: "' . $plugin['title'] . '" ran for it (run ' . substr( $w['jid'], 0, 8 ) . ', ' . $w['state']
                                . ') - what was sent is not sent again. Read the tenant again and make a new plan.', 409 );
                }
                // needs: a finished run of another run type by the same person for exactly this approval, not too old
                if( ( $plugin['needs'] ?? null ) !== null )
                {
                    $before = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = ? AND user_id = ? AND state = 'done' AND finished >= ? AND args LIKE ? ORDER BY id DESC LIMIT 1",
                        array( $p['id'], $plugin['needs']['run'], $user['id'], time() - $plugin['needs']['max_age'], '%"x-approval=' . $review['name'] . '"%' ) )->fetch();
                    if( $before === FALSE )
                        throw new ViewerException( 'first "' . ( $this->pluginRuns()[$plugin['needs']['run']]['title'] ?? $plugin['needs']['run'] ) . '": it must have finished without an error for exactly these approvals, '
                            . 'started by you, not more than ' . (int)( $plugin['needs']['max_age'] / 60 ) . ' minutes ago', 409 );
                }
                $tenantArgs[] = 'x-approval=' . $review['name'];
                $tenantArgs[] = 'x-approval-run=' . $review['jid'];
            }
            $run = new ViewerPluginRun( $in, function( $fid, $kind ) use ( $p ) { return $this->fileGet( $p, $fid, $kind ); }, $plugin['fields'], $approved,
                $this->pluginRunReader( $p, $plugin, $review['jid'] ?? null ) );
            $args = ( $plugin['args'] )( $run );
            if( !is_array( $args ) )
                throw new ViewerException( 'plug-in: no arguments', 500 );
            foreach( $args as $a )
                if( !is_string( $a ) || strlen( $a ) > 4000 || preg_match( '/[\x00-\x1f]/', $a ) || preg_match( '/^(in|type|projectfolder)=/i', $a )
                    || ( preg_match( '/^out=/i', $a ) && strpos( $a, 'out=%JOB%/' ) !== 0 ) )
                    throw new ViewerException( 'plug-in: an argument is not allowed', 500 );
            // what the viewer notes for the job runner (never an argument of the tool): the key and tenant of the run, its approval
            foreach( $args as $a )
                if( preg_match( '/^x-(tenant-|approval)/', $a ) )
                    throw new ViewerException( 'plug-in: an argument is not allowed', 500 );
            $args = array_merge( array_values( $args ), $tenantArgs );
            if( !$plugin['bp'] )
                unset( $in['bp'] );
            // another image for this run: one of the names of the installation (a request never names an image itself)
            if( ( $plugin['imageField'] ?? null ) !== null )
            {
                $image = $in[$plugin['imageField']] ?? '';
                if( $image !== '' && ( !is_string( $image ) || !in_array( $image, $this->runImages(), TRUE ) ) )
                    throw new ViewerException( $plugin['imageField'] . ': one of the images of this installation (' . ( implode( ', ', $this->runImages() ) ?: 'none is set up' ) . ') or empty', 400 );
            }
        }
        // the BP JSON of the project instead of the one shipped with pan-os-php
        if( isset( $in['bp'] ) )
        {
            $args[] = 'shadow-bpjsonfile=%FILES%/' . $this->fileGet( $p, $in['bp'], 'bp' )['file'];
            if( isset( $meta ) )
                $meta['bp'] = $in['bp'];
        }
        $open = (int)$this->q( "SELECT COUNT(*) AS c FROM jobs WHERE project_id = ? AND state IN ('queued','running')", array( $p['id'] ) )->fetch()['c'];
        $state = 'queued';
        if( $open >= self::JOB_QUEUE_MAX || ( $mayWait && $this->q( "SELECT 1 FROM jobs WHERE project_id = ? AND state = 'waiting' LIMIT 1", array( $p['id'] ) )->fetch() ) )
        {
            // others are waiting already: this one waits behind them (the order of the start stays the order of the runs)
            $waiting = (int)$this->q( "SELECT COUNT(*) AS c FROM jobs WHERE project_id = ? AND state = 'waiting'", array( $p['id'] ) )->fetch()['c'];
            if( !$mayWait || !in_array( $type, self::JOB_WAIT_TYPES, TRUE ) || $waiting >= self::JOB_WAIT_MAX )
            {
                if( $open >= self::JOB_QUEUE_MAX || !$mayWait )
                    throw new ViewerException( 'too many open runs in this project - wait for them or cancel one', 429 );
            }
            else
                $state = 'waiting';
        }
        if( $deviceState !== null )
            $state = $deviceState;
        $jid = self::randomId();
        // sensitive files of the run (fields 'secret' of a plug-in): moved from the upload into the hidden folder of the
        // run before it can start; removed when the run ends (runnerFinish)
        if( $plugin !== null )
            $this->secretMove( $user, $p, $plugin, $in, $jid );
        // PANW data: the cache of the installation into the run (the update reuses what does not change)
        if( $type === 'panw-data' )
            $this->panwSeed( $this->jobDir( $p, $jid ), $src->id() );
        // the support portal: the copy of the user into the run (it goes on from it)
        if( $type === 'panw-support' && !count( preg_grep( '/^x-panws-download=/', $args ) ) )
        {
            $csp = '';
            foreach( $args as $a )
                if( preg_match( '/^x-panws-csp=([0-9]*)$/', $a, $m ) )
                    $csp = $m[1];
            $this->panwSupportSeed( $user, $this->jobDir( $p, $jid ), $csp );
        }
        // a support file: what goes in is put next to the run now (hidden folder .support of the run)
        if( $type === 'support-file' )
            $args = $this->supportStage( $user, $p, $c, $jid, $in );
        // a playbook run with "then": the joined playbook is a file of the run
        if( isset( $playbookJoined ) )
        {
            $dir = $this->jobDir( $p, $jid );
            if( ( !is_dir( $dir ) && !@mkdir( $dir, 0700, TRUE ) ) || file_put_contents( $dir . '/playbook.json', $playbookJoined ) === FALSE )
                throw new ViewerException( 'the playbook of the run can not be stored', 500 );
            @chmod( $dir . '/playbook.json', 0600 );
        }
        $this->q( 'INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, image, meta) VALUES (?,?,?,?,?,?,?,?,?,?)',
            array( $jid, $p['id'], $c['id'], $user['id'], $type, json_encode( $args ), $state, time(), ( $image ?? '' ) !== '' ? $image : null, isset( $meta ) ? json_encode( $meta ) : null ) );
        return $this->jobGet( $user, $pid, $jid );
    }

    /**
     * the arguments of an export (area "Exports" of a version): the query of a list - type, location, template,
     * ruletype / securityprofiletype / devicetype, filter: queryArgs(), the same checks and grants as the list - and one
     * action that writes a file (meta: 'exports' of the type). The file name is set here, in the folder of the run; the
     * other arguments of the action: a value of its choices (several with |) or plain text. The run is type=<type> of the
     * list on the version (runnerTake: the type from meta).
     *
     * @return array( args, meta )
     */
    private function exportArgs( array $p, array $in ): array
    {
        $query = $this->queryArgs( $in, $p );
        $type = substr( (string)array_shift( $query ), 5 );
        $offered = $this->meta()['types'][$type]['exports'] ?? array();
        $want = strtolower( self::str( $in['action'] ?? '' ) );
        $action = null;
        foreach( array_keys( $offered ) as $name )
            if( strtolower( $name ) === $want )
                $action = $name;
        if( $action === null )
            throw new ViewerException( 'action: one of the exports of type ' . $type . ( count( $offered ) ? ': ' . implode( ', ', array_keys( $offered ) ) : ' (none)' ), 400 );
        $def = $offered[$action];
        $given = is_array( $in['args'] ?? null ) ? $in['args'] : array();
        foreach( array_keys( $given ) as $k )
            if( !in_array( $k, array_column( $def['args'], 'name' ), TRUE ) )
                throw new ViewerException( 'args: ' . substr( (string)$k, 0, 60 ) . ' is no argument of ' . $action . ( count( $def['args'] ) ? ' (' . implode( ', ', array_column( $def['args'], 'name' ) ) . ')' : '' ), 400 );
        $values = array();
        foreach( $def['args'] as $a )
        {
            $v = $given[$a['name']] ?? null;
            if( is_array( $v ) )
                $v = implode( '|', array_map( 'strval', array_filter( $v, 'is_scalar' ) ) );
            $v = $v === null || $v === '' ? $a['default'] : trim( (string)$v );
            if( isset( $a['choices'] ) && $v !== $a['default'] )
            {
                foreach( explode( '|', $v ) as $one )
                    if( !in_array( $one, $a['choices'], TRUE ) )
                        throw new ViewerException( $a['name'] . ': ' . ( count( $a['choices'] ) ? 'one or more of ' . implode( ', ', $a['choices'] ) . ' (separated by |)' : 'no value' ), 400 );
            }
            elseif( !preg_match( '/^[A-Za-z0-9 _.|*\-]{0,200}$/', $v ) )
                throw new ViewerException( $a['name'] . ': letters, digits, space and . _ - | * only', 400 );
            $values[] = $v;
        }
        $named = count( $values ) ? array_combine( array_column( $def['args'], 'name' ), $values ) : array();
        // the defaults at the end are left out (the action uses them anyway)
        $defaults = array_column( $def['args'], 'default' );
        while( count( $values ) && end( $values ) === $defaults[count( $values ) - 1] )
            array_pop( $values );
        // the file: <type>[-<rule / profile / device type>]-<action>.<format>, in the folder of the run
        $kind = '';
        foreach( $query as $q )
            if( preg_match( '/^(ruletype|securityprofiletype|profiletype|devicetype)=([a-z0-9-]+)$/', $q, $m ) && $m[2] !== 'any' )
                $kind = '-' . $m[2];
        $file = null;
        if( $def['file'] )
        {
            $file = $type . $kind . '-' . strtolower( $action ) . '.' . $def['format'];
            $fileAt = (int)( $this->actionClass( $type, $action )['file_arg'] ?? 0 );
            array_splice( $values, min( $fileAt, count( $values ) ), 0, array( $file ) );
        }
        $args = array_merge( $query, array( 'actions=' . $action . ( count( $values ) ? ':' . implode( ',', $values ) : '' ) ) );
        $show = array( 'type' => $type, 'action' => $action, 'file' => $file, 'format' => $def['format'], 'args' => $named );
        foreach( $query as $q )
            if( preg_match( '/^(location|template|ruletype|securityprofiletype|profiletype|devicetype|filter)=(.*)$/s', $q, $m ) )
                $show[$m[1]] = $m[2];
        return array( $args, array( 'export' => $show ) );
    }

    /**
     * the exports of a project (area "Exports"): newest first, optional of one version (cid), with what was exported
     * (type, action, location, filter, …) and the result files of a finished export
     */
    public function exportList( array $user, $pid, $cid = null ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'the exports' );
        $where = '';
        $params = array( $p['id'] );
        if( $cid !== null && $cid !== '' )
        {
            $c = $this->configGet( $p, $cid );
            $where = ' AND j.config_id = ?';
            $params[] = $c['id'];
        }
        $rows = $this->q( "SELECT j.*, u.name AS user, c.cid, c.name AS version FROM jobs j LEFT JOIN users u ON u.id = j.user_id LEFT JOIN configs c ON c.id = j.config_id
            WHERE j.project_id = ? AND j.type = 'export'" . $where . " ORDER BY j.id DESC LIMIT 500", $params )->fetchAll();
        return array_map( function( $j ) use ( $p ) {
            $m = json_decode( (string)( $j['meta'] ?? '' ), TRUE );
            $done = in_array( $j['state'], array( 'done', 'failed' ), TRUE );
            return self::jobPublic( $j ) + array( 'version' => $j['version'], 'export' => is_array( $m['export'] ?? null ) ? $m['export'] : null,
                'files' => $done ? $this->jobFiles( $p, $j['jid'] ) : array() );
        }, $rows );
    }

    /**
     * a support file (todo/support-file.md): pan-os-php type=support-file on the version, with - in the hidden folder
     * .support of the run - the files of the viewer for it: the case (a run of the project: its settings, report,
     * result, run.log), project and versions, the last runs, the audit of the project, the browser errors the page
     * collected, the environment of the viewer. Never in it: API keys, the key store, passwords, sessions, licence keys,
     * other projects. Options: names (objects for the excerpt), rules, full (the whole configuration), anonymize (the
     * mapping is a file of the run - for the customer only, never in the support file), note.
     */
    private function supportStage( array $user, array $p, array $c, string $jid, array $in ): array
    {
        $this->projectGet( $user, $p['pid'], 'write' );
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not allowed with an API token', 403 );
        if( !class_exists( 'SupportFile' ) )
            require_once $this->repoDir . '/lib/misc-classes/SupportFile.php';
        try
        {
            SupportFile::currentKey();
        }
        catch( Exception $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
        $stage = $this->jobDir( $p, $jid ) . '/.support';
        if( !is_dir( $stage . '/extra' ) && !@mkdir( $stage . '/extra', 0700, TRUE ) )
            throw new ViewerException( 'the folder of the run can not be created', 500 );
        $put = function( string $name, $data ) use ( $stage ) {
            file_put_contents( $stage . '/extra/' . $name, is_string( $data ) ? $data : json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        };
        $args = array( 'out=%JOB%/support.tsf', 'extra=%JOB%/.support/extra' );
        // the case: a run of this project on this version
        if( isset( $in['run'] ) && $in['run'] !== '' && $in['run'] !== null )
        {
            $r = $this->jobRow( $p, $in['run'] );
            if( (int)$r['config_id'] !== (int)$c['id'] )
                throw new ViewerException( 'run: a run on this version', 400 );
            $rdir = $this->jobDir( $p, $r['jid'] );
            $put( 'run.json', array( 'jid' => $r['jid'], 'type' => $r['type'], 'args' => array_values( array_filter( (array)json_decode( $r['args'], TRUE ), function( $a ) {
                    return is_string( $a ) && strpos( $a, 'x-' ) !== 0; } ) ), 'state' => $r['state'], 'error' => $r['error'], 'created' => (int)$r['created'],
                'started' => $r['started'] !== null ? (int)$r['started'] : null, 'finished' => $r['finished'] !== null ? (int)$r['finished'] : null ) );
            foreach( glob( $rdir . '/run*.log' ) ?: array() as $f )
                if( is_file( $f ) && !is_link( $f ) && filesize( $f ) < 50000000 )
                    $put( basename( $f ), $this->hidePaths( (string)file_get_contents( $f ) ) );
            foreach( array( 'merger.json' => 'report', 'out.xml' => 'result' ) as $f => $arg )
                if( is_file( $rdir . '/' . $f ) && !is_link( $rdir . '/' . $f ) && copy( $rdir . '/' . $f, $stage . '/' . $f ) )
                    $args[] = $arg . '=%JOB%/.support/' . $f;
        }
        // project, versions, last runs, audit of the project - without the names of other users
        // anonymised: no names of the project / the versions (often the name of the customer)
        $anonymous = !empty( $in['anonymize'] ) && $in['anonymize'] !== 'false';
        $vn = 0;
        $put( 'project.json', array( 'name' => $anonymous ? 'project' : $p['name'], 'pid' => $p['pid'], 'created' => (int)( $p['created'] ?? 0 ),
            'versions' => array_map( function( $v ) use ( $anonymous, &$vn ) { $vn++; return array( 'name' => $anonymous ? 'version-' . $vn : $v['name'], 'size' => (int)( $v['size'] ?? 0 ),
                    'note' => $anonymous ? '' : ( $v['note'] ?? '' ), 'created' => (int)( $v['created'] ?? 0 ), 'cid' => $v['cid'] ); },
                $this->q( 'SELECT * FROM configs WHERE project_id = ? ORDER BY id', array( $p['id'] ) )->fetchAll() ),
            'version' => array( 'name' => $anonymous ? '' : ( $c['name'] ?? '' ), 'cid' => $c['cid'] ?? '' ) ) );
        $put( 'runs.json', array_map( function( $j ) { return array( 'jid' => $j['jid'], 'type' => $j['type'], 'state' => $j['state'], 'error' => $j['error'],
                'created' => (int)$j['created'], 'started' => $j['started'] !== null ? (int)$j['started'] : null, 'finished' => $j['finished'] !== null ? (int)$j['finished'] : null,
                'args' => array_values( array_filter( (array)json_decode( $j['args'], TRUE ), function( $a ) { return is_string( $a ) && strpos( $a, 'x-' ) !== 0; } ) ) ); },
            $this->q( 'SELECT * FROM jobs WHERE project_id = ? ORDER BY id DESC LIMIT 50', array( $p['id'] ) )->fetchAll() ) );
        $put( 'audit.json', array_map( function( $a ) { return array( 'ts' => (int)$a['ts'], 'method' => $a['method'], 'route' => $a['route'], 'status' => (int)$a['status'],
                'detail' => $a['detail'] !== null ? json_decode( $a['detail'], TRUE ) : null ); },
            $this->q( 'SELECT ts, method, route, status, detail FROM audit WHERE pid = ? ORDER BY id DESC LIMIT 300', array( $p['pid'] ) )->fetchAll() ) );
        // the viewer: version, settings (no host lists), licence (summary), the browser of the user
        $net = $this->networkGet();
        $browser = array_slice( array_values( array_filter( (array)( $in['browser'] ?? array() ), 'is_array' ) ), 0, 200 );
        $put( 'viewer.json', array( 'git' => trim( (string)@shell_exec( 'git -C ' . escapeshellarg( $this->repoDir ) . ' log -1 --format=%H%x20%cs 2>/dev/null' ) ) ?: null,
            'php' => PHP_VERSION, 'sapi' => PHP_SAPI, 'container' => getenv( 'PANOSPHP_VIEWER_CONTAINER' ) ?: null,
            'network' => array( 'enabled' => $net['enabled'], 'users' => $net['users'], 'conntest' => $net['conntest'], 'allow' => count( $net['allow'] ), 'deny' => count( $net['deny'] ) ),
            'userAgent' => substr( (string)( $_SERVER['HTTP_USER_AGENT'] ?? '' ), 0, 300 ) ) );
        // the diagnostics: the job runner, the queue (counts), maintenance / update / offline - nothing of other projects
        $put( 'diagnostics.json', $this->diagnostics( $p ) );
        if( $browser )
            $put( 'browser.json', array_map( function( $b ) { return array_map( function( $v ) { return is_scalar( $v ) ? substr( (string)$v, 0, 2000 ) : null; }, array_slice( $b, 0, 10, TRUE ) ); }, $browser ) );
        // options
        $names = trim( self::str( $in['names'] ?? '' ) );
        if( $names !== '' )
        {
            if( strlen( $names ) > 20000 || preg_match( '/[\x00-\x1f]/', $names ) )
                throw new ViewerException( 'names: object names, comma separated', 400 );
            $args[] = 'names=' . $names;
        }
        if( isset( $in['rules'] ) && ( $in['rules'] === FALSE || $in['rules'] === 'false' ) )
            $args[] = 'rules=no';
        if( !empty( $in['full'] ) && $in['full'] !== 'false' )
            $args[] = 'full';
        if( !empty( $in['anonymize'] ) && $in['anonymize'] !== 'false' )
        {
            array_push( $args, 'anonymize', 'mapping=%JOB%/mapping-SENSITIVE.json' );
            if( ( $in['ip'] ?? '' ) === 'keep-private' )
                $args[] = 'ip=keep-private';
        }
        $note = trim( self::str( $in['note'] ?? '' ) );
        if( $note !== '' )
            $args[] = 'note=' . substr( preg_replace( '/[\x00-\x1f]+/', ' ', $note ), 0, 4000 );
        return $args;
    }

    /**
     * the arguments of a merger run (Merger tab): object-merger / rule-merger on a copy of the version - the result
     * configuration out.xml (Result as new version), the report as exportJSON (merger.json: the tables of the page) and
     * exportCSV (merger.html, skipped-merger.html: download); merger-possible-report only reports (read). Every value
     * from a fixed list or checked; filters are pan-os-php filters (one argument each, no shell).
     */
    private function mergerArgs( array $user, $pid, string $type, array $in ): array
    {
        if( $type !== 'merger-possible-report' )
            $this->projectGet( $user, $pid, 'write' );
        $bool = function( $k ) use ( $in ) { $v = $in[$k] ?? FALSE; return $v === TRUE || $v === 'yes' || $v === 'true' || $v === 1 || $v === '1'; };
        $location = $in['location'] ?? 'any';
        if( $location === '' || $location === null )
            $location = 'any';
        if( !is_string( $location ) || !preg_match( '/^[A-Za-z0-9 _.\-]{1,63}(,[A-Za-z0-9 _.\-]{1,63}){0,49}$/', $location ) )
            throw new ViewerException( 'location: any, or location names (, separated) with letters, digits, space and . _ -', 400 );
        $filter = function( $k ) use ( $in ) {
            $v = $in[$k] ?? '';
            if( $v === '' || $v === null )
                return null;
            if( !is_string( $v ) || strlen( $v ) > 2000 || preg_match( '/[\x00-\x1F\x7F]/', $v ) || !preg_match( '/^[!(]/', trim( $v ) ) )
                throw new ViewerException( $k . ': a pan-os-php filter, e.g. (name regex /^H-/)', 400 );
            return trim( $v );
        };
        $types = function( array $allowed ) use ( $in ) {
            $v = $in['objecttype'] ?? 'any';
            $list = is_array( $v ) ? $v : explode( ',', (string)$v );
            $list = array_values( array_unique( array_filter( array_map( 'trim', $list ), 'strlen' ) ) );
            if( count( $list ) === 0 || in_array( 'any', $list, TRUE ) )
                return 'any';
            foreach( $list as $t )
                if( !in_array( $t, $allowed, TRUE ) && !( $allowed === array() && preg_match( '/^[a-z0-9-]{1,60}$/', $t ) ) )
                    throw new ViewerException( 'objecttype: any or ' . implode( ', ', $allowed ), 400 );
            return implode( ',', $list );
        };
        $report = array( 'exportjson=merger.json', 'exportcsv=merger.html' );
        if( $type === 'merger-possible-report' )
        {
            // the report types of pan-os-php (address, service, …, securityprofile-<type>): checked by the report
            // over all locations (the report has no location choice)
            $args = array( 'objecttype=' . $types( array() ) );
            if( $bool( 'mergecheck' ) )
                $args[] = 'mergecheck';
            return array_merge( $args, $report );
        }
        $args = array( 'location=' . $location, 'out=%JOB%/out.xml' );
        if( $type === 'object-merger' )
        {
            $args[] = 'objecttype=' . $types( self::MERGER_OBJECTTYPES );
            $dup = $in['dupalgorithm'] ?? '';
            if( $dup !== '' && $dup !== null )
            {
                if( !in_array( $dup, self::MERGER_DUPALGORITHMS, TRUE ) )
                    throw new ViewerException( 'DupAlgorithm: ' . implode( ', ', self::MERGER_DUPALGORITHMS ), 400 );
                $args[] = 'DupAlgorithm=' . $dup;
            }
            $limit = $in['mergecountlimit'] ?? '';
            if( $limit !== '' && $limit !== null )
            {
                if( !preg_match( '/^[0-9]{1,6}$/', (string)$limit ) )
                    throw new ViewerException( 'mergecountlimit: a number', 400 );
                $args[] = 'mergecountlimit=' . (int)$limit;
            }
            foreach( array( 'pickfilter' => 'pickFilter', 'excludefilter' => 'excludeFilter' ) as $k => $name )
                if( ( $f = $filter( $k ) ) !== null )
                    $args[] = $name . '=' . $f;
            if( $bool( 'allowmergingwithupperlevel' ) )
                $args[] = 'allowMergingWithUpperLevel';
            return array_merge( $args, $report );
        }
        // rule-merger
        $method = $in['method'] ?? 'matchFromToSrcDstApp';
        if( !in_array( $method, self::RULEMERGER_METHODS, TRUE ) )
            throw new ViewerException( 'method: ' . implode( ', ', self::RULEMERGER_METHODS ), 400 );
        $args[] = 'method=' . $method;
        $rb = $in['rulebase'] ?? 'pre';
        if( !in_array( $rb, array( 'pre', 'post' ), TRUE ) )
            throw new ViewerException( 'rulebase: pre or post (Panorama)', 400 );
        $args[] = $rb === 'post' ? 'panoramaPostRules' : 'panoramaPreRules';
        foreach( array( 'mergedenyrules' => 'mergeDenyRules', 'stopmergingifdenyseen' => 'stopMergingIfDenySeen', 'mergeadjacentonly' => 'mergeAdjacentOnly' ) as $k => $name )
            if( isset( $in[$k] ) )
                $args[] = $name . '=' . ( $bool( $k ) ? 'yes' : 'no' );
        if( ( $f = $filter( 'filter' ) ) !== null )
            $args[] = 'filter=' . $f;
        $add = $in['additionalmatch'] ?? array();
        $add = is_array( $add ) ? $add : array_filter( explode( ',', (string)$add ), 'strlen' );
        foreach( $add as $a )
            if( !in_array( $a, self::RULEMERGER_ADDITIONAL, TRUE ) )
                throw new ViewerException( 'additionalMatch: ' . implode( ', ', self::RULEMERGER_ADDITIONAL ), 400 );
        if( count( $add ) )
            $args[] = 'additionalMatch=' . implode( ',', array_values( array_unique( $add ) ) );
        return array_merge( $args, $report );
    }

    /**
     * a sync (POST …/import/runs {sync: true, type, ruletype?, location?}): one list of the config viewer - a pan-os-php
     * type, for rules its rule type - read again from the SCM tenant, of every folder / snippet / device or only of
     * $in['location']; everything else comes from the export of the newest import of this project (scm-export
     * config-sync= config-base=). The result is a new version. Returns area, location, base (run), tsg, kid (the
     * user's key of the tenant, when none is given).
     */
    private function syncCheck( array $user, array $p, array $in ): array
    {
        require_once dirname( __FILE__ ) . '/../../sase/scm/lib/SCMPrismaAccessExport.php';
        $type = self::str( $in['type'] ?? '' );
        $ruletype = $type === 'rule' ? self::str( $in['ruletype'] ?? '' ) : '';
        $area = $type . ( $ruletype !== '' ? ':' . $ruletype : '' );
        if( !preg_match( '/^[a-z-]{1,40}(:[a-z]{1,30})?$/', $area ) || SCMPrismaAccessExport::configSyncTypes( $area ) === null )
            throw new ViewerException( 'no sync for this list (' . $area . '): SCM has no type for it or the import does not read it - type: '
                . implode( ', ', array_keys( SCMPrismaAccessExport::CONFIG_SYNC_AREAS ) ) . '; ruletype: ' . implode( ', ', array_keys( SCMPrismaAccessExport::CONFIG_SYNC_RULETYPES ) ), 400 );
        $location = self::str( $in['location'] ?? '' );
        if( $location === '' || $location === 'any' )
            $location = null;
        elseif( strlen( $location ) > 200 || preg_match( '/[\x00-\x1f,]/', $location ) )
            throw new ViewerException( 'location: the name of one folder / snippet / device', 400 );
        // the newest import of the project whose export is still there: what the sync does not read comes from it
        $base = null;
        $tsg = null;
        foreach( $this->q( "SELECT jid, args FROM jobs WHERE project_id = ? AND type = 'import' AND state = 'done' ORDER BY id DESC", array( $p['id'] ) )->fetchAll() as $j )
        {
            $t = self::runTarget( $j );
            if( $t === null || $t[0] !== 'scm' || !preg_match( '/^[0-9]{1,20}$/', (string)$t[1] ) )
                continue;
            if( count( glob( $this->jobDir( $p, $j['jid'] ) . '/scm-export/' . $t[1] . '/*/manifest.json' ) ?: array() ) > 0 )
            {
                $base = $j['jid'];
                $tsg = (string)$t[1];
                break;
            }
        }
        if( $base === null )
            throw new ViewerException( 'a sync needs an SCM import of this project whose export is still there (Runs and project files) - run an import first', 409 );
        $k = $this->q( "SELECT kid FROM user_keys WHERE user_id = ? AND kind = 'scm' AND target = ? ORDER BY id LIMIT 1", array( $user['id'], $tsg ) )->fetch();
        if( !$k && self::str( $in['kid'] ?? '' ) === '' )
            throw new ViewerException( 'you have no API key of the SCM tenant TSG ' . $tsg . ' - add one under Account, My API keys', 400 );
        return array( 'area' => $area, 'location' => $location, 'base' => $base, 'tsg' => $tsg, 'kid' => $k ? $k['kid'] : null );
    }

    /**
     * an SCM import again from its export: only the conversion (type=scm-export-xml) on the JSON the run has already
     * downloaded - no network, no key. A failed import (the conversion failed), or a done one (a newer pan-os-php
     * converts more, e.g. the IKE / IPsec objects). The run is queued again (its run.log stays as run-<n>.log); when it
     * is done the configuration becomes a new version, as after an import (a done one: the Prisma Access states and
     * egress IPs of the run are not taken over a second time).
     */
    public function jobConvert( array $user, $pid, $jid ): array
    {
        $p = $this->projectGet( $user, $pid, 'write' );
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not allowed with an API token', 403 );
        $j = $this->jobRow( $p, $jid );
        $args = (array)json_decode( $j['args'], TRUE );
        $tsg = null;
        foreach( $args as $a )
            if( is_string( $a ) && preg_match( '/^x-import-target=scm:([0-9]{1,20})$/', $a, $m ) )
                $tsg = $m[1];
        if( $j['type'] !== 'import' || $tsg === null )
            throw new ViewerException( 'only an SCM import can be converted again', 400 );
        if( !in_array( $j['state'], array( 'failed', 'done' ), TRUE ) )
            throw new ViewerException( 'only a finished import can be converted again (state: ' . $j['state'] . ')', 409 );
        $busy = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = 'import' AND state IN ('queued', 'running') ORDER BY id LIMIT 1", array( $p['id'] ) )->fetch();
        if( $busy )
            throw new ViewerException( 'an import of this project is already queued / running (run ' . substr( $busy['jid'], 0, 8 ) . ')', 409 );
        $dir = $this->jobDir( $p, $j['jid'] );
        $export = $dir . '/scm-export/' . $tsg;
        if( !is_dir( $export ) || is_link( $export ) || count( glob( $export . '/*/manifest.json' ) ?: array() ) === 0 )
            throw new ViewerException( 'the run has no complete SCM export to convert (the download did not finish) - import again', 409 );
        // the log of the attempt before
        for( $n = 1; is_file( $dir . '/run-' . $n . '.log' ) && $n < 100; $n++ );
        if( is_file( $dir . '/run.log' ) )
            @rename( $dir . '/run.log', $dir . '/run-' . $n . '.log' );
        @unlink( $dir . '/out.xml' );
        $again = $j['state'] === 'done' || in_array( 'x-import-again=yes', $args, TRUE );
        $args = array_values( array_filter( $args, function( $a ) { return $a !== 'x-import-resume=convert' && $a !== 'x-import-again=yes'; } ) );
        $args[] = 'x-import-resume=convert';
        // a done import converted again: its version, Prisma Access states and egress IPs exist already
        if( $again )
            $args[] = 'x-import-again=yes';
        if( $this->q( "UPDATE jobs SET state = 'queued', args = ?, error = NULL, reason = NULL, started = NULL, finished = NULL WHERE id = ? AND state = ?",
            array( json_encode( $args ), $j['id'], $j['state'] ) )->rowCount() === 0 )
            throw new ViewerException( 'the run changed - try again', 409 );
        return $this->jobGet( $user, $pid, $j['jid'] );
    }

    private function jobRow( array $project, $jid ): array
    {
        $j = is_string( $jid ) && preg_match( '/^[0-9a-f]{32}$/', $jid )
            ? $this->q( 'SELECT j.*, u.name AS user, c.cid FROM jobs j LEFT JOIN users u ON u.id = j.user_id LEFT JOIN configs c ON c.id = j.config_id
                WHERE j.jid = ? AND j.project_id = ?', array( $jid, $project['id'] ) )->fetch() : FALSE;
        if( !$j )
            throw new ViewerException( 'not found', 404 );
        return $j;
    }

    private static function jobPublic( array $j ): array
    {
        return array( 'jid' => $j['jid'], 'type' => $j['type'], 'cid' => $j['cid'], 'args' => json_decode( $j['args'], TRUE ), 'state' => $j['state'], 'user' => $j['user'],
            'created' => (int)$j['created'], 'started' => $j['started'] !== null ? (int)$j['started'] : null,
            'finished' => $j['finished'] !== null ? (int)$j['finished'] : null, 'error' => $j['error'], 'reason' => $j['reason'] ?? null,
            // the image the run asked for by name (null: the image of the viewer) and the id it ran with (null: not known)
            'image' => $j['image'] ?? null, 'image_id' => $j['image_id'] ?? null );
    }

    /** result files of a job: names relative to the folder of the job */
    private function jobFiles( array $project, string $jid ): array
    {
        $dir = $this->jobDir( $project, $jid );
        $files = array();
        if( is_dir( $dir ) )
        {
            $it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
            foreach( $it as $f )
                // never a hidden file (the key store of an import: .panconfkeystore)
                if( $f->isFile() && !$f->isLink() && !preg_match( '#(^|/)\.#', substr( $f->getPathname(), strlen( $dir ) + 1 ) ) )
                    $files[] = array( 'name' => substr( $f->getPathname(), strlen( $dir ) + 1 ), 'size' => $f->getSize() );
            usort( $files, function( $a, $b ) { return strcmp( $a['name'], $b['name'] ); } );
        }
        return $files;
    }

    public function jobList( array $user, $pid ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'the list of runs' );
        $rows = $this->q( 'SELECT j.*, u.name AS user, c.cid FROM jobs j LEFT JOIN users u ON u.id = j.user_id LEFT JOIN configs c ON c.id = j.config_id
            WHERE j.project_id = ? ORDER BY j.id DESC LIMIT 200', array( $p['id'] ) )->fetchAll();
        // has_stats: the run has figures to compare (stats compare) - a stats run, or a playbook run with a stats step;
        // has_result: it has a result configuration (a diff between the results of two runs)
        return array_map( function( $j ) use ( $p ) { return self::jobPublic( $j ) + $this->jobHas( $p, $j ); }, $rows );
    }

    /** what a finished run has for the compares: a stats result, a result configuration */
    private function jobHas( array $p, array $j ): array
    {
        if( $j['state'] !== 'done' )
            return array( 'has_stats' => FALSE, 'has_result' => FALSE );
        $dir = $this->jobDir( $p, $j['jid'] );
        $result = $this->jobResultName( $j );
        // saved: the version of this project that was made from the result of the run (null: none / deleted again)
        $v = $this->jobVersion( $p, $j );
        return array( 'has_stats' => is_file( $dir . '/' . self::STATS_RESULT_FILE ), 'has_result' => $result !== null && is_file( $dir . '/' . $result ),
            'saved' => $v !== null ? $v['cid'] : null );
    }

    /**
     * the version of the project that "Result as new version" made from this run (the newest one that still exists).
     * Versions made before the column from_run existed are found by their note ("<type> run <first 8 of the run id>…").
     */
    private function jobVersion( array $p, array $j ): ?array
    {
        $v = $this->q( "SELECT cid, name FROM configs WHERE project_id = ? AND ( from_run = ? OR ( from_run IS NULL AND ( note = ? OR note LIKE ? ) ) ) ORDER BY id DESC LIMIT 1",
            array( $p['id'], $j['jid'], $j['type'] . ' run ' . substr( $j['jid'], 0, 8 ), $j['type'] . ' run ' . substr( $j['jid'], 0, 8 ) . ',%' ) )->fetch();
        return $v ? array( 'cid' => $v['cid'], 'name' => $v['name'] ) : null;
    }

    /** the name of the result configuration of a run type (playbook runs write out.xml; a run type of a plug-in names its own); null: none */
    private function jobResultName( array $j ): ?string
    {
        return in_array( $j['type'], array( 'playbook', 'ldap-users', 'object-merger', 'rule-merger' ), TRUE ) ? 'out.xml' : ( $this->pluginRuns()[$j['type']]['result'] ?? null );
    }

    /** a finished run of the project with a result configuration: its file as a run sees it ( %PROJECT%/jobs/<run>/<file> ) */
    private function jobResultArg( array $p, $jid, string $what ): array
    {
        $j = $this->jobRow( $p, $jid );
        $result = $this->jobResultName( $j );
        $file = $this->jobDir( $p, $j['jid'] ) . '/' . ( $result ?? 'out.xml' );
        if( $j['state'] !== 'done' || $result === null || !is_file( $file ) || is_link( $file ) || !self::isPanosConfig( $file ) )
            throw new ViewerException( 'diff: ' . $what . ' - a finished run of this project with a result configuration', 409 );
        return array( 'job' => $j, 'arg' => '%PROJECT%/jobs/' . $j['jid'] . '/' . $result );
    }

    public function jobGet( array $user, $pid, $jid ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'a run' );
        $j = $this->jobRow( $p, $jid );
        $done = in_array( $j['state'], array( 'done', 'failed' ), TRUE );
        return self::jobPublic( $j ) + $this->jobHas( $p, $j ) + array( 'files' => $done ? $this->jobFiles( $p, $j['jid'] ) : array(),
            // sensitive results: downloadable once by write members (not with a token)
            'sensitive' => $done && $p['role'] !== 'read' && !isset( $user['token'] ) ? $this->sensitiveFiles( $p, $j ) : array() );
    }

    /** a result file of a finished run by its name in the list of the run: 'run' (row of the run), 'name', 'size', 'path' */
    private function jobFileEntry( array $user, $pid, $jid, string $name ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'a run' );
        $j = $this->jobRow( $p, $jid );
        if( !in_array( $j['state'], array( 'done', 'failed' ), TRUE ) )
            throw new ViewerException( 'the run is not finished', 409 );
        // the name comes from the list of the folder, never from the request
        foreach( $this->jobFiles( $p, $j['jid'] ) as $f )
            if( $f['name'] === $name )
                return $f + array( 'run' => $j, 'path' => $this->jobDir( $p, $j['jid'] ) . '/' . $f['name'] );
        throw new ViewerException( 'not found', 404 );
    }

    /** a result (XML, HTML, JSON, CSV) is sent as it is - a replacement would break it (the XML tree, a download); a log / text: server paths hidden */
    private static function jobFileAsItIs( string $name ): bool
    {
        return (bool)preg_match( '/\.(xml|html?|json|csv)$/i', $name );
    }

    /** @return array 'name', 'content' of one result file; server paths are replaced in the content */
    public function jobFile( array $user, $pid, $jid, string $name ): array
    {
        $f = $this->jobFileEntry( $user, $pid, $jid, $name );
        // the content is held in memory (shown in the page, MCP): not a file of any size. The download: jobFileDownload()
        if( $f['size'] > self::JOB_FILE_MAX )
            throw new ViewerException( 'file too large', 413 );
        $content = (string)file_get_contents( $f['path'] );
        return array( 'name' => basename( $f['name'] ), 'content' => self::jobFileAsItIs( $f['name'] ) ? $content : $this->hidePaths( $content ) );
    }

    /**
     * The download of one result file, of any size: a result (XML, HTML, JSON, CSV) is sent from the disk ('path'), never
     * read into memory - an export of some hundred MB (exportToExcel of a large Panorama) can be downloaded. A log / text
     * has its server paths replaced and is held in memory for that ('content', up to JOB_FILE_MAX).
     * @return array 'name' and 'path' or 'content'
     */
    public function jobFileDownload( array $user, $pid, $jid, string $name ): array
    {
        $f = $this->jobFileEntry( $user, $pid, $jid, $name );
        if( self::jobFileAsItIs( $f['name'] ) )
            return array( 'name' => basename( $f['name'] ), 'path' => $f['path'] );
        if( $f['size'] > self::JOB_FILE_MAX )
            throw new ViewerException( 'file too large', 413 );
        return array( 'name' => basename( $f['name'] ), 'content' => $this->hidePaths( (string)file_get_contents( $f['path'] ) ) );
    }

    /**
     * One result file as a zip (<name>.zip with the file in it): the download of a large result in a fraction of its
     * size - an HTML / XML / JSON export shrinks to about a tenth. Written to the folder of the run zips and removed by
     * the caller once it is opened, as jobZip().
     * @return array 'path' of the zip, 'name' of the download
     */
    public function jobFileZip( array $user, $pid, $jid, string $name ): array
    {
        $f = $this->jobFileEntry( $user, $pid, $jid, $name );
        $asItIs = self::jobFileAsItIs( $f['name'] );
        if( !$asItIs && $f['size'] > self::JOB_FILE_MAX )
            throw new ViewerException( 'file too large', 413 );
        $path = $this->runZipPath( $f['size'] );
        // some hundred MB are compressed
        set_time_limit( 900 );
        $zip = new ZipArchive();
        $ok = $zip->open( $path, ZipArchive::CREATE | ZipArchive::EXCL ) === TRUE;
        if( $ok )
            $ok = $asItIs ? $zip->addFile( $f['path'], basename( $f['name'] ) ) : $zip->addFromString( basename( $f['name'] ), $this->hidePaths( (string)file_get_contents( $f['path'] ) ) );
        if( !$ok || !$zip->close() )
        {
            if( is_file( $path ) )
                unlink( $path );
            throw new ViewerException( 'the zip can not be written', 500 );
        }
        return array( 'path' => $path, 'name' => preg_replace( '/[^A-Za-z0-9._-]/', '_', basename( $f['name'] ) ) . '.zip' );
    }

    /** the path of a new zip in the folder of the run zips (central/run-zip); zips of before are removed, the free disk space is checked */
    private function runZipPath( int $bytes ): string
    {
        self::needZip();
        $tmp = $this->dataDir . '/central/run-zip';
        if( !is_dir( $tmp ) && !mkdir( $tmp, 0700, TRUE ) )
            throw new ViewerException( 'the folder of the zip can not be made', 500 );
        // zips of before (cut off while they were made): not kept
        foreach( (array)glob( $tmp . '/*' ) as $old )
            if( is_file( $old ) && time() - (int)filemtime( $old ) > 3600 )
                @unlink( $old );
        $free = disk_free_space( $tmp );
        if( $free !== FALSE && $bytes > $free )
            throw new ViewerException( 'not enough free disk space for the zip', 507 );
        return $tmp . '/' . bin2hex( random_bytes( 8 ) ) . '.zip';
    }

    /**
     * every result file of a finished run as one zip, with the folders of the run - for an SCM import its whole export
     * (scm-export/<TSG>/<time>/…, usable again with in=scm-export://<folder>), run.log and out.xml. Also for a run of
     * before: the files stay with the run until it is deleted. The same files as in the list (jobFiles(): nothing
     * hidden, no key store, no sensitive result), logs / texts without the paths of the server.
     * @return array{path:string,name:string,files:int}
     */
    public function jobZip( array $user, $pid, $jid ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'a run' );
        $j = $this->jobRow( $p, $jid );
        if( !in_array( $j['state'], array( 'done', 'failed' ), TRUE ) )
            throw new ViewerException( 'the run is not finished', 409 );
        $files = $this->jobFiles( $p, $j['jid'] );
        if( count( $files ) === 0 )
            throw new ViewerException( 'the run has no result files', 404 );
        $path = $this->runZipPath( (int)array_sum( array_column( $files, 'size' ) ) );
        // a large export: thousands of files
        set_time_limit( 600 );
        $dir = $this->jobDir( $p, $j['jid'] );
        $zip = new ZipArchive();
        $ok = $zip->open( $path, ZipArchive::CREATE | ZipArchive::EXCL ) === TRUE;
        $left = array();
        foreach( $ok ? $files : array() as $f )
        {
            // as jobFile(): a result as it is, a log / text without the paths of the server
            if( preg_match( '/\.(xml|html?|json|csv)$/i', $f['name'] ) )
                $ok = $zip->addFile( $dir . '/' . $f['name'], $f['name'] );
            elseif( $f['size'] > self::JOB_FILE_MAX )
                $left[] = $f['name'];
            else
                $ok = $zip->addFromString( $f['name'], $this->hidePaths( (string)file_get_contents( $dir . '/' . $f['name'] ) ) );
            if( !$ok )
                break;
        }
        if( $ok && count( $left ) > 0 )
            $ok = $zip->addFromString( 'NOT-IN-THIS-ZIP.txt', "too large (more than " . ( self::JOB_FILE_MAX / 1048576 ) . " MB):\n" . implode( "\n", $left ) . "\n" );
        if( !$ok || !$zip->close() )
        {
            if( is_file( $path ) )
                unlink( $path );
            throw new ViewerException( 'the zip can not be written', 500 );
        }
        // SCM: named by the tenant and the time of the export
        $name = 'run-' . $j['type'] . '-' . substr( $j['jid'], 0, 8 );
        foreach( $files as $f )
            if( preg_match( '#^scm-export/([0-9]{1,20})/([0-9]{8}-[0-9]{6})/#', $f['name'], $m ) )
                $name = 'scm-export-' . $m[1] . '-' . $m[2];
        return array( 'path' => $path, 'name' => preg_replace( '/[^A-Za-z0-9._-]/', '_', $name ) . '.zip', 'files' => count( $files ) - count( $left ) );
    }

    /** the result file of a stats run with its figures (type=stats … json-to-folder debugapi) */
    const STATS_RESULT_FILE = 'json/debugAPI_string.json';

    /** does a step of the playbook have SCM variants ("scm", "platform": PLAYBOOK__::platformCommands) ? */
    private static function playbookHasPlatformKeys( array $j ): bool
    {
        foreach( (array)( $j['command'] ?? array() ) as $step )
            if( is_array( $step ) && ( array_key_exists( 'scm', $step ) || array_key_exists( 'platform', $step ) ) )
                return TRUE;
        return FALSE;
    }

    /**
     * the result of a finished diff run: 'result' PASS / FAIL (the line "- FinalResult: …" type=diff writes at the end of
     * run.log - what type=playbook-validation checks; null: not finished / no such line) and 'hash' (fingerprint of all
     * differences, DiffLog: the same differences in another diff run have the same hash). Read once, then kept with the
     * run (meta).
     */
    private function diffResult( array $p, array $j ): array
    {
        $none = array( 'result' => null, 'hash' => null );
        if( $j['type'] !== 'diff' || $j['state'] !== 'done' )
            return $none;
        $meta = json_decode( (string)( $j['meta'] ?? '' ), TRUE );
        $meta = is_array( $meta ) ? $meta : array();
        if( in_array( $meta['result'] ?? null, array( 'PASS', 'FAIL' ), TRUE ) && isset( $meta['hash'] ) )
            return array( 'result' => $meta['result'], 'hash' => $meta['hash'] );
        $log = $this->jobDir( $p, $j['jid'] ) . '/run.log';
        if( !is_file( $log ) || is_link( $log ) )
            return $none;
        $d = DiffLog::read( $log, 0, 0 );
        if( $d['final'] === null )
            return $none;
        $this->jobMetaMerge( (int)$j['id'], array( 'result' => $d['final'], 'hash' => $d['hash'] ) );
        return array( 'result' => $d['final'], 'hash' => $d['hash'] );
    }

    /** bytes of the files below a folder (no link is followed) */
    private static function treeSize( string $dir ): int
    {
        $n = 0;
        if( !is_dir( $dir ) || is_link( $dir ) )
            return 0;
        foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) ) as $f )
            if( $f->isFile() && !$f->isLink() )
                $n += $f->getSize();
        return $n;
    }

    /**
     * What the project uses on the disk: versions, project files, runs - and of the runs the stage files (stage/: a copy
     * of the configuration after every step of a playbook; type=playbook stagename=) that nothing needs once a run is
     * finished (the result is out.xml). GET …/projects/<pid>/storage
     */
    public function projectStorage( array $user, $pid ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        $out = array( 'versions' => 0, 'versions_count' => 0, 'files' => 0, 'files_count' => 0, 'runs' => 0, 'runs_count' => 0, 'stage' => 0, 'stage_runs' => 0 );
        foreach( $this->q( 'SELECT size FROM configs WHERE project_id = ?', array( $p['id'] ) )->fetchAll() as $c )
        {
            $out['versions'] += (int)$c['size'];
            $out['versions_count']++;
        }
        foreach( $this->q( 'SELECT size FROM files WHERE project_id = ?', array( $p['id'] ) )->fetchAll() as $f )
        {
            $out['files'] += (int)$f['size'];
            $out['files_count']++;
        }
        foreach( $this->q( 'SELECT jid, state FROM jobs WHERE project_id = ?', array( $p['id'] ) )->fetchAll() as $j )
        {
            $dir = $this->jobDir( $p, $j['jid'] );
            $out['runs'] += self::treeSize( $dir );
            $out['runs_count']++;
            $stage = self::treeSize( $dir . '/stage' );
            if( $stage > 0 && in_array( $j['state'], array( 'done', 'failed', 'cancelled' ), TRUE ) )
            {
                $out['stage'] += $stage;
                $out['stage_runs']++;
            }
        }
        return $out;
    }

    /**
     * Removes the stage files (stage/) of the finished runs of the project - the results stay (out.xml, run.log, set
     * commands, exports, stats): "Result as new version", "Diff result" and the compares work as before. POST
     * …/projects/<pid>/storage/stage-files (permission write). @return array runs (count), bytes
     */
    public function projectStageFilesRemove( array $user, $pid ): array
    {
        $p = $this->projectGet( $user, $pid, 'write' );
        $out = array( 'runs' => 0, 'bytes' => 0 );
        foreach( $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND state IN ('done','failed','cancelled')", array( $p['id'] ) )->fetchAll() as $j )
        {
            $stage = $this->jobDir( $p, $j['jid'] ) . '/stage';
            if( !is_dir( $stage ) || is_link( $stage ) )
                continue;
            $out['bytes'] += self::treeSize( $stage );
            $out['runs']++;
            self::rmTree( $stage );
        }
        return $out;
    }

    /** adds keys to the meta of a run (what is there now is kept: two readers may each add their key) */
    private function jobMetaMerge( int $id, array $add ): void
    {
        $this->writeTx( function() use ( $id, $add ) {
            $meta = json_decode( (string)$this->q( 'SELECT meta FROM jobs WHERE id = ?', array( $id ) )->fetchColumn(), TRUE );
            $this->q( 'UPDATE jobs SET meta = ? WHERE id = ?', array( json_encode( $add + ( is_array( $meta ) ? $meta : array() ) ), $id ) );
        } );
    }

    /**
     * the pan-os-php version a finished run ran with, from its run.log (" - PAN-OS-PHP version: 2.1.62. [UNIX] …"):
     * 2.1.62, 2.1.64.alpha; null: not finished / no such line. Read once, then kept with the run (meta 'panosphp').
     */
    private function runPanosphpVersion( array $p, array $j ): ?string
    {
        if( !in_array( $j['state'], array( 'done', 'failed' ), TRUE ) )
            return null;
        $meta = json_decode( (string)( $j['meta'] ?? '' ), TRUE );
        $meta = is_array( $meta ) ? $meta : array();
        if( array_key_exists( 'panosphp', $meta ) )
            return $meta['panosphp'];
        $log = $this->jobDir( $p, $j['jid'] ) . '/run.log';
        $head = is_file( $log ) && !is_link( $log ) ? @file_get_contents( $log, FALSE, null, 0, 65536 ) : FALSE;
        $v = is_string( $head ) && preg_match( '/PAN-OS-PHP version: ([0-9][0-9A-Za-z._-]{0,40}?)\.?(\s|$)/', $head, $m ) ? $m[1] : null;
        $this->jobMetaMerge( (int)$j['id'], array( 'panosphp' => $v ) );
        return $v;
    }

    /**
     * what a diff run compared: run1 / run2 (two run results, the run ids) or other (the version file2 - its cid), from
     * its arguments
     * @return array run1, run2, other (null each when not)
     */
    private function diffInputs( array $p, array $j ): array
    {
        $out = array( 'run1' => null, 'run2' => null, 'other' => null, 'filter' => null, 'xpath' => null, 'name1' => null, 'name2' => null );
        if( $j['type'] !== 'diff' )
            return $out;
        foreach( (array)json_decode( (string)$j['args'], TRUE ) as $a )
        {
            if( !is_string( $a ) )
                continue;
            if( preg_match( '#^file([12])=%PROJECT%/jobs/([0-9a-f]{32})/[A-Za-z0-9._-]+$#', $a, $m ) )
                $out['run' . $m[1]] = $m[2];
            elseif( preg_match( '#^(name[12])=(.+)$#', $a, $m ) )
                $out[$m[1]] = $m[2];
            elseif( preg_match( '#^filter=(/.+)$#', $a, $m ) )
                $out['xpath'] = $m[1];
            elseif( preg_match( '#^filter=%FILES%/([0-9a-f]{32})\.json$#', $a, $m ) )
            {
                $f = $this->q( "SELECT fid FROM files WHERE project_id = ? AND file = ? AND kind = 'difffilter'", array( $p['id'], $m[1] . '.json' ) )->fetch();
                $out['filter'] = $f ? $f['fid'] : null;
            }
            elseif( preg_match( '#^file2=%PROJECT%/([0-9a-f]{32}\.xml)$#', $a, $m ) )
            {
                $c = $this->q( 'SELECT cid FROM configs WHERE project_id = ? AND file = ?', array( $p['id'], $m[1] ) )->fetch();
                $out['other'] = $c ? $c['cid'] : null;
            }
        }
        return $out;
    }

    /**
     * The differences of a finished diff run, read from its run.log (DiffLog): one entry per XPath with where (location:
     * shared, device-group <name>, template <name>, …), what (kind) and which object (name), the lines only file2 has
     * (+) and only file1 has (-); the FinalResult; what was compared (two versions / the results of two runs).
     * At most 5000 entries and 300 lines per entry (the rest is counted).
     */
    public function jobDiffView( array $user, $pid, $jid ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'a run' );
        $j = $this->jobRow( $p, $jid );
        if( $j['type'] !== 'diff' )
            throw new ViewerException( 'diff view: only of a diff run', 404 );
        if( !in_array( $j['state'], array( 'done', 'failed' ), TRUE ) )
            throw new ViewerException( 'the run is not finished', 409 );
        $dir = $this->jobDir( $p, $j['jid'] );
        $log = $dir . '/run.log';
        $d = is_file( $log ) && !is_link( $log ) ? DiffLog::read( $log ) : array( 'final' => null, 'entries' => array(), 'count' => 0, 'truncated' => FALSE );
        // what the two sides are: a version, or the result of a run (its version and image)
        $side = function( ?string $cid, ?string $run ) use ( $p ) {
            if( $run !== null )
            {
                $r = $this->q( 'SELECT j.jid, j.type, j.image, c.name FROM jobs j LEFT JOIN configs c ON c.id = j.config_id WHERE j.project_id = ? AND j.jid = ?', array( $p['id'], $run ) )->fetch();
                return $r ? array( 'run' => $r['jid'], 'label' => 'result of the ' . $r['type'] . ' run ' . substr( $r['jid'], 0, 8 ) . ' on ' . ( $r['name'] ?? '(deleted version)' )
                    . ' with ' . ( $r['image'] !== null ? 'image ' . $r['image'] : 'the image of the viewer' ) ) : array( 'run' => $run, 'label' => 'a run that is gone' );
            }
            $c = $cid !== null ? $this->q( 'SELECT name, note FROM configs WHERE project_id = ? AND cid = ?', array( $p['id'], $cid ) )->fetch() : null;
            return array( 'run' => null, 'label' => $c ? 'version ' . $c['name'] . ( $c['note'] !== '' && $c['note'] !== null ? ' - ' . $c['note'] : '' ) : '(deleted version)' );
        };
        $in = $this->diffInputs( $p, $j );
        $f1 = $side( $j['cid'], $in['run1'] );
        $f2 = $side( $in['other'], $in['run2'] );
        // two parts of one version ({{name}}): both sides are the version, with their name
        if( $in['name1'] !== null )
        {
            $f2 = $f1;
            $f1['label'] .= ' - ' . $in['name1'];
            $f2['label'] .= ' - ' . $in['name2'];
        }
        return array( 'run' => self::jobPublic( $j ), 'file1' => $f1, 'file2' => $f2,
            // what the diff compared (to run it again, e.g. with a filter) and the diff filter file it used
            'inputs' => $in, 'filter' => $in['filter'],
            'final' => $d['final'], 'count' => $d['count'], 'truncated' => $d['truncated'], 'entries' => $d['entries'],
            'setcommands' => is_file( $dir . '/set-commands.txt' ) && !is_link( $dir . '/set-commands.txt' ) );
    }

    /**
     * for a page of a plug-in: the compare of the figures of two finished runs with a stats result (StatsCompare::compare(),
     * as "Compare stats"); null: one of them is no such run of the project
     */
    private function pageStatsCompare( array $p, $a, $b ): ?array
    {
        try
        {
            if( !is_string( $a ) || !is_string( $b ) || $a === $b )
                return null;
            return $this->statsCached( $p, $a, 'stats-compare-' . $this->jobRow( $p, $b )['jid'], array( $b ), function() use ( $p, $a, $b ) {
                return StatsCompare::compare( $this->statsRun( $p, $a )['json'], $this->statsRun( $p, $b )['json'] );
            } );
        }
        catch( ViewerException $e )
        {
            return null;
        }
    }

    /**
     * for a page of a plug-in: the visibility not 100 % of a finished run with a stats result (StatsCompare::notFull, the
     * exclusions of compare-stats-not-100), every statistics block: list of block, name, group, value; null: no such run
     */
    private function pageNotFull( array $p, $jid ): ?array
    {
        try
        {
            if( !is_string( $jid ) )
                return null;
            return $this->statsCached( $p, $jid, 'not-full', array(), function() use ( $p, $jid ) {
                $out = array();
                foreach( StatsCompare::blocks( $this->statsRun( $p, $jid )['json'] ) as $header => $block )
                    foreach( StatsCompare::notFull( $block ) as $name => $d )
                        $out[] = array( 'block' => (string)$header, 'name' => (string)$name, 'group' => $d['group'] ?? null, 'value' => $d['value'] );
                return $out;
            } );
        }
        catch( ViewerException $e )
        {
            return null;
        }
    }

    /**
     * for a page of a plug-in: the figures of a finished run with a stats result, every statistics block as one level
     * (StatsCompare::blocks / flat): header => name => value ("address objects / total" => 12); null: no such run
     */
    private function pageStats( array $p, $jid ): ?array
    {
        try
        {
            if( !is_string( $jid ) )
                return null;
            return $this->statsCached( $p, $jid, 'stats-flat', array(), function() use ( $p, $jid ) {
                $out = array();
                foreach( StatsCompare::blocks( $this->statsRun( $p, $jid )['json'] ) as $header => $block )
                    $out[(string)$header] = StatsCompare::flat( $block );
                return $out;
            } );
        }
        catch( ViewerException $e )
        {
            return null;
        }
    }

    /**
     * Changes of a finished diff run accepted (the diff view): a NEW diff filter file of the project - the filter JSON
     * of type=diff (include, exclude, added, deleted, …), made from the entries of the run (never from the request):
     *   items   list of { entry: <index of the entry of the diff view>, mode: ignore | expected, anyname: bool }
     *             ignore: exclude; expected: added / deleted (a changed value: the old value deleted, the new one added),
     *             anyname: every entry name * (the same change in every device group / profile / …) - DiffLog::filterRules()
     *   base    optional: a diff filter file of the project the new one starts from (it stays as it is)
     *   name    file name (default diff-filter.json)
     * An entry with cut lines (not every line known) or without elements: exclude of its XPath.
     */
    public function jobDiffFilter( array $user, $pid, $jid, array $in ): array
    {
        $p = $this->projectGet( $user, $pid, 'write' );
        self::needUnlimited( $p, 'a diff filter' );
        $j = $this->jobRow( $p, $jid );
        $d = $j['type'] === 'diff' ? $this->pageDiffEntries( $p, $j['jid'] ) : null;
        if( $d === null )
            throw new ViewerException( 'diff filter: a finished diff run of this project', 409 );
        $items = $in['items'] ?? null;
        if( !is_array( $items ) || count( $items ) === 0 || count( $items ) > 5000 )
            throw new ViewerException( 'items: a list of { entry, mode, anyname } (1 to 5000)', 400 );
        $filter = array();
        if( ( $in['base'] ?? null ) !== null && $in['base'] !== '' )
        {
            $filter = json_decode( (string)file_get_contents( $this->fileGet( $p, $in['base'], 'difffilter' )['path'] ), TRUE );
            if( DiffLog::filterCheck( $filter ) !== null )
                throw new ViewerException( 'base: not a valid diff filter file', 400 );
        }
        $byEntry = array();
        foreach( DiffLog::changes( $d['entries'] ) as $c )
            $byEntry[$c['entry']][] = $c;
        $added = 0;
        foreach( array_values( $items ) as $k => $it )
        {
            $i = $it['entry'] ?? null;
            $mode = $it['mode'] ?? null;
            if( !is_int( $i ) || !isset( $d['entries'][$i] ) || !in_array( $mode, array( 'ignore', 'expected' ), TRUE ) )
                throw new ViewerException( 'items[' . $k . ']: entry (an index of the diff view), mode ignore / expected', 400 );
            $any = !empty( $it['anyname'] );
            $e = $d['entries'][$i];
            $changes = $byEntry[$i] ?? array();
            $rules = array();
            if( !count( $changes ) || ( $e['lines_cut'] ?? 0 ) > 0 )
                $rules = array( 'exclude' => array( $any ? DiffLog::generalize( $e['xpath'] ) : $e['xpath'] ) );
            else
                foreach( $changes as $c )
                    $rules = DiffLog::filterMerge( $rules, DiffLog::filterRules( $c, $mode, $any ) );
            $before = json_encode( $filter );
            $filter = DiffLog::filterMerge( $filter, $rules );
            $added += $before !== json_encode( $filter ) ? 1 : 0;
        }
        if( ( $why = DiffLog::filterCheck( $filter ) ) !== null )
            throw new ViewerException( 'diff filter: ' . $why, 400 );
        $name = $in['name'] ?? '';
        $name = self::checkLabel( $name === '' || $name === null ? 'diff-filter.json' : $name, 'name', 120 );
        if( !preg_match( '/\.json$/i', $name ) )
            $name .= '.json';
        $f = $this->fileCreate( $p, $user, 'difffilter', $name, json_encode( $filter, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        return $f + array( 'filter' => $filter, 'changed' => $added );
    }

    /**
     * for a page of a plug-in: the differences of a finished diff run as the diff view has them (DiffLog::read of its
     * run.log): final (PASS / FAIL), count, truncated, entries (xpath, lines '+…' / '-…', lines_cut). Kept in the hidden
     * folder of the run (.cache/diff-entries.json) - the output of a finished run does not change. null: no finished
     * diff run of the project
     */
    private function pageDiffEntries( array $p, $jid ): ?array
    {
        try
        {
            if( !is_string( $jid ) )
                return null;
            $j = $this->jobRow( $p, $jid );
            if( $j['type'] !== 'diff' || $j['state'] !== 'done' )
                return null;
            $dir = $this->jobDir( $p, $j['jid'] );
            $file = $dir . '/.cache/diff-entries.json';
            if( is_file( $file ) && !is_link( $file ) )
            {
                $v = json_decode( (string)file_get_contents( $file ), TRUE );
                if( is_array( $v ) )
                    return $v;
            }
            $log = $dir . '/run.log';
            if( !is_file( $log ) || is_link( $log ) )
                return null;
            $d = DiffLog::read( $log );
            $v = array( 'final' => $d['final'], 'count' => $d['count'], 'truncated' => $d['truncated'],
                'entries' => array_map( function( $e ) { return array( 'xpath' => $e['xpath'], 'lines' => $e['lines'], 'lines_cut' => $e['lines_cut'] ); }, $d['entries'] ) );
            if( is_dir( $dir . '/.cache' ) || @mkdir( $dir . '/.cache', 0700 ) )
            {
                @file_put_contents( $file . '.tmp', json_encode( $v ) );
                @rename( $file . '.tmp', $file );
            }
            return $v;
        }
        catch( ViewerException $e )
        {
            return null;
        }
    }

    /**
     * a result computed from the stats result of finished runs, kept in the hidden folder of the run (.cache/<name>.json):
     * the stats result of a finished run does not change, so a page reads it once instead of on every view. Taken only
     * while the run and the other runs it was made with are finished runs with a stats result (else computed again -
     * and fails as before). The cache goes with the folder of the run.
     */
    private function statsCached( array $p, string $jid, string $name, array $others, callable $make )
    {
        $j = $this->jobRow( $p, $jid );
        $ok = function( array $x ) use ( $p ) {
            $f = $this->jobDir( $p, $x['jid'] ) . '/' . self::STATS_RESULT_FILE;
            return $x['state'] === 'done' && is_file( $f ) && !is_link( $f );
        };
        $dir = $this->jobDir( $p, $j['jid'] ) . '/.cache';
        $file = $dir . '/' . $name . '.json';
        $valid = $ok( $j );
        foreach( $others as $o )
            $valid = $valid && $ok( $this->jobRow( $p, $o ) );
        if( $valid && is_file( $file ) && !is_link( $file ) )
        {
            $v = json_decode( (string)file_get_contents( $file ), TRUE );
            if( is_array( $v ) )
                return $v;
        }
        $v = $make();
        if( $valid && ( is_dir( $dir ) || @mkdir( $dir, 0700 ) ) )
        {
            @file_put_contents( $file . '.tmp', json_encode( $v ) );
            @rename( $file . '.tmp', $file );
        }
        return $v;
    }

    /** a finished stats run of the project with what tells it apart from another one: version, note of the version, image */
    private function statsRun( array $p, $jid ): array
    {
        $j = $this->jobRow( $p, $jid );
        // a stats run, or a run that made the stats on the way (a playbook with a stats step: the figures of its result)
        if( $j['state'] !== 'done' )
            throw new ViewerException( 'stats compare: a finished run with a stats result', 409 );
        $c = $j['config_id'] !== null ? $this->q( 'SELECT name, note FROM configs WHERE id = ?', array( $j['config_id'] ) )->fetch() : FALSE;
        $file = $this->jobDir( $p, $j['jid'] ) . '/' . self::STATS_RESULT_FILE;
        if( !is_file( $file ) || is_link( $file ) || filesize( $file ) > self::JOB_FILE_MAX )
            throw new ViewerException( 'stats compare: the run has no stats result (' . self::STATS_RESULT_FILE . ')', 409 );
        $json = json_decode( (string)file_get_contents( $file ), TRUE );
        if( !is_array( $json ) )
            throw new ViewerException( 'stats compare: the stats result of the run can not be read', 409 );
        return array( 'run' => self::jobPublic( $j ) + array( 'version' => $c ? $c['name'] : null, 'note' => $c ? $c['note'] : null ), 'json' => $json );
    }

    /**
     * Compare of the figures of two stats runs of a project (e.g. the result of the same playbook with two pan-os-php
     * images): StatsCompare - the code of type=playbook-validation compare-stats-…, plus what exists in one of them only.
     * @return array a, b (the runs), and the result of StatsCompare::compare()
     */
    public function jobStatsCompare( array $user, $pid, $jid, $other ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'a run' );
        $a = $this->statsRun( $p, $jid );
        $b = $this->statsRun( $p, $other );
        if( $a['run']['jid'] === $b['run']['jid'] )
            throw new ViewerException( 'stats compare: choose two different runs', 400 );
        $r = StatsCompare::compare( $a['json'], $b['json'] );
        // lists of names stay objects in JSON also when they are empty
        foreach( $r['blocks'] as $header => $d )
            foreach( $d as $k => $v )
                $r['blocks'][$header][$k] = (object)$v;
        $r['blocks'] = (object)$r['blocks'];
        // visibility not 100 % in A or B, with the value of both (compare-stats-not-100 of type=playbook-validation)
        return array( 'a' => $a['run'], 'b' => $b['run'], 'not_full' => StatsCompare::notFullBoth( $a['json'], $b['json'] ),
            'not_full_excluded' => StatsCompare::NOT_FULL_EXCLUDE ) + $r;
    }
    /**
     * a run type of a plug-in with 'tenant' (role, write): the role of the project and its tenant, the own SCM key of
     * the person for that tenant and the network rules - as an import, when the run is queued; the job runner checks
     * all of it again when the run starts (pluginTenantSteps). A run that writes: only into a role marked 'write', only
     * started by a person (never an API token), one at a time per project.
     * @return string[] x-tenant-… arguments of the run (references only, no secret)
     */
    private function pluginTenantCheck( array $user, array $p, array $plugin ): array
    {
        $t = $plugin['tenant'];
        $r = self::rolesOf( $p )[$t['role']] ?? null;
        if( $r === null || $r['kind'] !== 'scm' )
            throw new ViewerException( 'this run needs a project with the role "' . $t['role'] . '" (an SCM tenant) - the project type of the plug-in', 409 );
        if( $r['target'] === null || !preg_match( '/^[0-9]{1,20}$/', (string)$r['target'] ) )
            throw new ViewerException( 'the role ' . $r['title'] . ' is not bound to a tenant yet - import the tenant with this role first', 409 );
        if( $t['write'] )
        {
            if( empty( $r['write'] ) || !self::writeAllowed( $p, 'scm', (string)$r['target'] ) )
                throw new ViewerException( 'this project does not write into ' . $r['title'] . ' (the role is read only)', 403 );
            if( isset( $user['token'] ) )
                throw new ViewerException( 'a run that writes into a tenant is started by a person in the viewer, not by an API token', 403 );
            if( ( $p['role'] ?? 'read' ) === 'read' )
                throw new ViewerException( 'a run that writes into a tenant needs write permission in the project', 403 );
            $busy = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND state IN ('waiting','queued','running') AND args LIKE '%\"x-tenant-write=yes\"%' ORDER BY id LIMIT 1", array( $p['id'] ) )->fetch();
            if( $busy )
                throw new ViewerException( 'a run that writes into a tenant is already queued / running in this project (run ' . substr( $busy['jid'], 0, 8 ) . ')', 409 );
        }
        $k = $this->q( "SELECT * FROM user_keys WHERE user_id = ? AND kind = 'scm' AND target = ?", array( $user['id'], (string)$r['target'] ) )->fetch();
        if( $k === FALSE )
            throw new ViewerException( 'you have no SCM key of ' . $r['title'] . ' (TSG ' . $r['target'] . ') - the run uses your own key: Account, My API keys', 409 );
        if( isset( $user['token'] ) )
            $this->tokenKeyCheck( $user, $k, 'read' );
        // the order of the reasons as for an import: installation, project, target
        if( !$this->networkGet()['enabled'] )
            throw new ViewerException( (string)$this->networkRefusal( 'scm', (string)$r['target'], $user ), 403 );
        if( empty( $p['network'] ) )
            throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
        if( ( $why = $this->networkRefusal( 'scm', (string)$r['target'], $user ) ) !== null )
            throw new ViewerException( $why, 403 );
        return array( 'x-tenant-key=' . $k['kid'], 'x-tenant-target=scm:' . $r['target'], 'x-tenant-role=' . $t['role'], 'x-tenant-write=' . ( $t['write'] ? 'yes' : 'no' ) );
    }
}
