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
 * writing to a firewall / Panorama with an API key of the user (todo/mcp-server.md, step 4a). PAN-OS only (XML API);
 * SCM follows.
 *
 * Runs (job runner, each a run of the project):
 * - device-write, mode dry-run (key permission read): the candidate of the device is downloaded and the changes of the
 *   version (its change list as a playbook) run on that copy - result: out.xml and set-commands.txt (also for a customer
 *   who enters them himself). Nothing is written.
 * - device-write, mode apply (permission write): the same playbook live on the candidate (pan-os-php API mode) - only
 *   after a dry run of the same version with the same key, by the same user, not older than DEVICE_DRYRUN_MAX.
 * - device-commit (permission commit): commit of the candidate. device-push (permission push, Panorama): push to the
 *   firewalls of device groups (type=config-commit push=).
 * Approval: a commit / push of an API token waits for the user (the owner of the key) in the viewer - unless the user
 * unlocked "push-unapproved" and the token has it. A commit first downloads running and candidate and makes their
 * diff (set commands), then waits (state 'approval'); a push waits at once (with the diff of the last commit run of the
 * key). Approved: the run is queued again and does the commit / push; refused or older than DEVICE_APPROVAL_MAX: cancelled.
 */
trait ViewerAppDevice
{
    /** the run types that write to a device */
    const DEVICE_TYPES = array( 'device-write', 'device-commit', 'device-push' );
    /** an apply needs a dry run of at most this age (seconds) */
    const DEVICE_DRYRUN_MAX = 1800;
    /** a run waits at most this long for its approval */
    const DEVICE_APPROVAL_MAX = 86400;

    /** the permission of the key a run needs (device-write: by mode) */
    private static function devicePerm( string $type, string $mode ): string
    {
        if( $type === 'device-write' )
            return $mode === 'apply' ? 'write' : 'read';
        return $type === 'device-commit' ? 'commit' : 'push';
    }

    /** the x-device-… arguments of a run */
    private static function deviceX( array $args ): array
    {
        $x = array();
        foreach( $args as $a )
            if( is_string( $a ) && preg_match( '/^x-device-([a-z]+)=(.*)$/', $a, $m ) )
                $x[$m[1]] = $m[2];
        return $x;
    }

    /** a token: may it skip the approval (push-unapproved of the token and unlocked now)? */
    private function deviceUnapproved( array $user, array $k ): bool
    {
        if( !isset( $user['token'] ) )
            return TRUE;
        try
        {
            $this->tokenKeyCheck( $user, $k, 'push-unapproved' );
            return TRUE;
        }
        catch( ViewerException $e )
        {
            return FALSE;
        }
    }

    /**
     * jobCreate of a device run: the checks and the arguments
     * @return array( args, playbook JSON|null (device-write: file of the run), state|null (null: queued as usual) )
     */
    private function deviceJobArgs( array $user, array $p, array $c, string $type, array $in ): array
    {
        $this->projectGet( $user, $p['pid'], 'write' );
        $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
        if( !$k || !in_array( $k['kind'], array( 'panos', 'scm' ), TRUE ) )
            throw new ViewerException( 'kid: one of your API keys of a firewall / Panorama (Account, My API keys)', 400 );
        if( $k['kind'] !== 'panos' )
            throw new ViewerException( 'writing to an SCM tenant is not there yet - a firewall / Panorama only (XML API)', 400 );
        $mode = $type === 'device-write' ? self::str( $in['mode'] ?? 'dry-run' ) : '';
        if( $type === 'device-write' && !in_array( $mode, array( 'dry-run', 'apply' ), TRUE ) )
            throw new ViewerException( 'mode: dry-run (default) or apply', 400 );
        $this->tokenKeyCheck( $user, $k, self::devicePerm( $type, $mode ) );
        if( !$this->networkGet()['enabled'] )
            throw new ViewerException( (string)$this->networkRefusal( 'panos', $k['target'], $user ), 403 );
        if( empty( $p['network'] ) )
            throw new ViewerException( 'network is off for this project (the owner turns it on)', 403 );
        if( ( $why = $this->networkRefusal( 'panos', $k['target'], $user ) ) !== null )
            throw new ViewerException( $why, 403 );
        // one device run of a key at a time
        $busy = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type IN ('device-write','device-commit','device-push') AND state IN ('queued','running','approval') AND args LIKE ? LIMIT 1",
            array( $p['id'], '%"x-device-key=' . $k['kid'] . '"%' ) )->fetch();
        if( $busy )
            throw new ViewerException( 'a run on this device is queued / running / waiting for approval already (run ' . substr( $busy['jid'], 0, 8 ) . ')', 409 );
        $args = array( 'x-device-key=' . $k['kid'], 'x-device-target=panos:' . $k['target'] );
        if( isset( $user['token'] ) )
            $args[] = 'x-device-token=' . $user['token']['tid'];
        $pb = null;
        $state = null;
        if( $type === 'device-write' )
        {
            $args[] = 'x-device-mode=' . $mode;
            $steps = self::playbookSteps( (array)json_decode( (string)( $this->q( 'SELECT changes FROM configs WHERE id = ?', array( $c['id'] ) )->fetch()['changes'] ?? '' ), TRUE ) );
            if( count( $steps ) === 0 )
                throw new ViewerException( 'this version was not saved from changes of the viewer - nothing to write (save_version first)', 400 );
            $pb = array( 'header-comment' => 'config viewer: changes of version ' . $c['name'] . ' to ' . $k['target'] . ' (' . $mode . ')', 'command' => $steps );
            $this->playbookCheck( $pb );
            if( $mode === 'apply' )
            {
                // the dry run: this version, this key, this user, done, young enough
                $dry = $this->q( "SELECT * FROM jobs WHERE jid = ? AND project_id = ? AND type = 'device-write' AND state = 'done'", array( self::str( $in['dry_run'] ?? '' ), $p['id'] ) )->fetch();
                $dx = $dry ? self::deviceX( (array)json_decode( $dry['args'], TRUE ) ) : array();
                if( !$dry || ( $dx['mode'] ?? '' ) !== 'dry-run' || ( $dx['key'] ?? '' ) !== $k['kid'] || (int)$dry['config_id'] !== (int)$c['id'] || (int)$dry['user_id'] !== (int)$user['id']
                    || (int)$dry['finished'] < time() - self::DEVICE_DRYRUN_MAX )
                    throw new ViewerException( 'dry_run: a finished dry run (mode dry-run) of this version with this key, by you, of the last ' . ( self::DEVICE_DRYRUN_MAX / 60 ) . ' minutes', 409 );
                $args[] = 'x-device-dryrun=' . $dry['jid'];
            }
        }
        if( $type === 'device-push' )
        {
            $dgs = $in['devicegroups'] ?? null;
            if( $dgs === 'all' )
                $dgs = array( 'all' );
            if( !is_array( $dgs ) || count( $dgs ) === 0 || count( $dgs ) > 200 )
                throw new ViewerException( 'devicegroups: "all" or a list of device group names', 400 );
            foreach( $dgs as $dg )
                if( !is_string( $dg ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$/', $dg ) || ( $dg === 'all' && count( $dgs ) > 1 ) )
                    throw new ViewerException( 'devicegroups: "all" or a list of device group names (letters, digits, space . _ -)', 400 );
            $args[] = 'x-device-dgs=' . implode( ',', $dgs );
        }
        if( $type !== 'device-write' && !$this->deviceUnapproved( $user, $k ) )
        {
            $args[] = 'x-device-approval=required';
            if( $type === 'device-push' )
            {
                // waits at once; the approval shows the diff of the last commit run of this key in the project
                $last = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = 'device-commit' AND state = 'done' AND args LIKE ? ORDER BY id DESC LIMIT 1",
                    array( $p['id'], '%"x-device-key=' . $k['kid'] . '"%' ) )->fetch();
                if( $last )
                    $args[] = 'x-device-commitrun=' . $last['jid'];
                $state = 'approval';
            }
        }
        return array( $args, $pb === null ? null : json_encode( $pb, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), $state );
    }

    /** the runner (importSteps): the token again, the steps of a device run ($step of importSteps) */
    private function deviceSteps( array $j, array $args, array $k, callable $step ): array
    {
        $x = self::deviceX( $args );
        if( $k['kind'] !== 'panos' )
            throw new ViewerException( 'writing to an SCM tenant is not there yet' );
        $approved = isset( $x['approved'] );
        // started with a token: the token and the permissions now (taken back in between: nothing is done)
        if( isset( $x['token'] ) )
        {
            $t = $this->q( 'SELECT * FROM tokens WHERE tid = ? AND user_id = ?', array( $x['token'], (int)$j['user_id'] ) )->fetch();
            if( !$t || (int)$t['expires'] < time() )
                throw new ViewerException( 'the API token that started the run does not exist any more or has expired' );
            $tu = array( 'id' => (int)$j['user_id'], 'token' => array( 'tid' => $t['tid'], 'key_perms' => self::permList( $t['key_perms'] ),
                'key_kids' => $t['key_kids'] !== null ? array_values( (array)json_decode( $t['key_kids'], TRUE ) ) : null ) );
            $this->tokenKeyCheck( $tu, $k, self::devicePerm( $j['type'], $x['mode'] ?? '' ) );
            // without an approval: push-unapproved still unlocked
            if( $j['type'] !== 'device-write' && ( $x['approval'] ?? '' ) !== 'required' )
                $this->tokenKeyCheck( $tu, $k, 'push-unapproved' );
        }
        $api = 'api://' . $k['target'];
        if( $j['type'] === 'device-write' )
        {
            if( ( $x['mode'] ?? '' ) === 'apply' )
                // live on the candidate (pan-os-php API mode: every action is an API call); the candidate afterwards for the record
                return array( $step( 'playbook', array( 'in=' . $api, 'json=%JOB%/playbook.json' ), TRUE ),
                    $step( 'upload', array( 'in=' . $api, 'out=%JOB%/candidate-after.xml' ), TRUE ) );
            return array( $step( 'upload', array( 'in=' . $api, 'out=%JOB%/candidate.xml' ), TRUE ),
                $step( 'playbook', array( 'in=%JOB%/candidate.xml', 'json=%JOB%/playbook.json', 'out=%JOB%/out.xml', 'stagename=stage/step-', 'outputformatset=set-commands.txt' ), FALSE ) );
        }
        $needs = ( $x['approval'] ?? '' ) === 'required' && !$approved;
        if( $j['type'] === 'device-commit' && $needs )
            // what the commit would change: running against candidate (set commands, XPath + / - in run.log)
            return array( $step( 'upload', array( 'in=' . $api . '/running-config', 'out=%JOB%/running.xml' ), TRUE ),
                $step( 'upload', array( 'in=' . $api, 'out=%JOB%/candidate.xml' ), TRUE ),
                $step( 'diff', array( 'file1=%JOB%/running.xml', 'file2=%JOB%/candidate.xml', 'outputformatset=set-commands.txt', 'display-xpath-and-xmlnode' ), FALSE ) );
        if( $needs )
            throw new ViewerException( 'the push waits for its approval' );
        if( $j['type'] === 'device-commit' )
            return array( $step( 'config-commit', array( 'in=' . $api ), TRUE ) );
        return array( $step( 'config-commit', array( 'in=' . $api, 'push=' . ( $x['dgs'] ?? '' ) ), TRUE ) );
    }

    /** the end of a device run (importFinish): a commit that needs an approval waits for it now */
    private function deviceFinish( array $j, string $dir ): void
    {
        $x = self::deviceX( (array)json_decode( $j['args'], TRUE ) );
        if( $j['type'] === 'device-commit' && $j['state'] === 'done' && ( $x['approval'] ?? '' ) === 'required' && !isset( $x['approved'] ) )
        {
            // the diff stays: the next phase writes its own run.log
            if( is_file( $dir . '/run.log' ) )
                @copy( $dir . '/run.log', $dir . '/approval-diff.log' );
            $this->q( "UPDATE jobs SET state = 'approval' WHERE id = ?", array( $j['id'] ) );
        }
    }

    /**
     * GET approvals - the runs waiting for my approval (all my projects): project, run, device, what (commit / push),
     * device groups, when, the diff (set commands, XPath lines)
     */
    public function deviceApprovals( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $out = array();
        foreach( $this->q( "SELECT j.*, p.pid, p.name AS project FROM jobs j JOIN projects p ON p.id = j.project_id WHERE j.user_id = ? AND j.state = 'approval' ORDER BY j.id",
            array( $user['id'] ) )->fetchAll() as $j )
        {
            $x = self::deviceX( (array)json_decode( $j['args'], TRUE ) );
            $since = (int)( $j['finished'] ?: $j['created'] );
            if( $since < time() - self::DEVICE_APPROVAL_MAX )
            {
                $this->q( "UPDATE jobs SET state = 'cancelled', error = 'the approval expired', finished = ? WHERE id = ? AND state = 'approval'", array( time(), $j['id'] ) );
                continue;
            }
            $diffJid = $j['type'] === 'device-commit' ? $j['jid'] : ( $x['commitrun'] ?? null );
            $dd = $diffJid !== null ? $this->dataDir . '/projects/' . $j['pid'] . '/jobs/' . $diffJid : null;
            $read = function( string $f ) use ( $dd ) { return $dd !== null && is_file( $dd . '/' . $f ) && !is_link( $dd . '/' . $f ) ? mb_substr( (string)file_get_contents( $dd . '/' . $f ), 0, 200000 ) : null; };
            $out[] = array( 'pid' => $j['pid'], 'project' => $j['project'], 'jid' => $j['jid'], 'type' => $j['type'], 'target' => preg_replace( '/^panos:/', '', $x['target'] ?? '' ),
                'devicegroups' => isset( $x['dgs'] ) ? explode( ',', $x['dgs'] ) : null, 'by_token' => isset( $x['token'] ), 'since' => $since,
                'expires' => $since + self::DEVICE_APPROVAL_MAX, 'diff_run' => $diffJid, 'set_commands' => $read( 'set-commands.txt' ),
                'diff' => $read( 'approval-diff.log' ) ?? $read( 'run.log' ) );
        }
        return array( 'approvals' => $out );
    }

    /**
     * POST projects/<pid>/runs/<jid>/approval {decision: approve | refuse} - the user who started the run (owner of the
     * key) in the viewer, never a token. Approved: the run is queued again and commits / pushes.
     */
    public function deviceApprove( array $user, $pid, $jid, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not allowed with an API token: the approval is given in the viewer', 403 );
        $p = $this->projectGet( $user, $pid, 'read' );
        $j = $this->jobRow( $p, $jid );
        if( $j['state'] !== 'approval' || (int)$j['user_id'] !== (int)$user['id'] )
            throw new ViewerException( 'not found: no run of yours waits for an approval here', 404 );
        $decision = $in['decision'] ?? null;
        if( !in_array( $decision, array( 'approve', 'refuse' ), TRUE ) )
            throw new ViewerException( 'decision: approve or refuse', 400 );
        if( (int)( $j['finished'] ?: $j['created'] ) < time() - self::DEVICE_APPROVAL_MAX )
            $decision = 'expired';
        if( $decision !== 'approve' )
        {
            $this->q( "UPDATE jobs SET state = 'cancelled', error = ?, finished = ? WHERE id = ? AND state = 'approval'",
                array( $decision === 'expired' ? 'the approval expired' : 'refused by ' . $user['name'], time(), $j['id'] ) );
            if( $decision === 'expired' )
                throw new ViewerException( 'the approval expired - start the run again', 409 );
            return $this->jobGet( $user, $pid, $jid );
        }
        $args = (array)json_decode( $j['args'], TRUE );
        $args[] = 'x-device-approved=' . time() . ':' . $user['name'];
        $this->q( "UPDATE jobs SET state = 'queued', args = ?, started = NULL, finished = NULL, error = NULL WHERE id = ? AND state = 'approval'", array( json_encode( $args ), $j['id'] ) );
        return $this->jobGet( $user, $pid, $jid );
    }
}
