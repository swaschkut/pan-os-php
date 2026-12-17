<?php
/**
 * ISC License
 *
 * Copyright (c) 2019, Palo Alto Networks Inc.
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

require_once dirname(__FILE__) . '/../../lib/misc-classes/SshCliSession.php';

/**
 * CLI commands through SSH (type=ssh-connector, garp-send). Each answer is read up to the prompt of the device
 * (SshCliSession): a command takes as long as the device needs - no fixed pause of a second, no waiting for the
 * timeout after every command. In configure mode the commands are sent in blocks of $setcommandMaxLine lines.
 * $output_string: the whole output (echo, answers, prompts) as before.
 */
class RUNSSH
{
    /** the login worked (ssh-connector saves the password then) */
    public $loggedIn = FALSE;

    function __construct( $ip, $user, $password, $commands, &$output_string, $timeout = 10, $port = 22, $setcommandMaxLine = 20  )
    {
        PH::print_stdout();

        try
        {
            $ssh = SshCliSession::newSsh( $ip, (int)$port, (int)$timeout );
        }
        catch( RuntimeException $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }

        PH::enableExceptionSupport();
        PH::print_stdout( " - connect to " . $ip . "...");
        try
        {
            // the host key against the key store before the password is sent (SshKeyStore)
            try
            {
                $verified = SshKeyStore::verifyHostKey( $ssh, (string)$ip, (int)$port );
            }
            catch( RuntimeException $e )
            {
                PH::disableExceptionSupport();
                derr( $e->getMessage(), null, FALSE );
            }
            if( !$ssh->login($user, $password) )
            {
                PH::print_stdout( "Login Failed");
                exit('END');
            }
            $this->loggedIn = TRUE;
            SshKeyStore::rememberHostKey( (string)$ip, (int)$port, $verified );
        } catch(Exception $e)
        {
            PH::disableExceptionSupport();
            PH::print_stdout( " ***** an error occured : " . $e->getMessage() );
            return;
        }
        PH::disableExceptionSupport();

        $session = new SshCliSession( $ssh, (int)$timeout );
        $session->detectPrompt();
        if( $session->promptBase === null )
            PH::print_stdout( " ! no prompt found after the login - every command waits for the timeout (" . $timeout . "s)" );

        $setcommandMaxLine = max( 1, (int)$setcommandMaxLine );
        $configure = FALSE;
        $block = array();
        $commands = array_values( $commands );
        $last = count( $commands ) - 1;
        foreach( $commands as $k => $command )
        {
            if( !$configure )
            {
                $this->send( $session, array( $command ), $output_string );
                // after "configure": the set commands in blocks
                if( strpos( $command, "configure" ) !== FALSE )
                    $configure = TRUE;
                continue;
            }

            $block[] = $command;
            if( count( $block ) >= $setcommandMaxLine || $k == $last )
            {
                $this->send( $session, $block, $output_string );
                $block = array();
            }
        }
        if( count( $block ) > 0 )
            $this->send( $session, $block, $output_string );

        if( isset(PH::$args['debugapi']) )
        {
            PH::print_stdout( "LOG:" );
            PH::print_stdout( $ssh->getLog() );
        }

        $session->close();
        PH::print_stdout();
    }

    /** lines sent, their output read up to the prompt; checked for errors */
    private function send( SshCliSession $session, array $lines, &$output_string )
    {
        PH::print_stdout("-------------");
        foreach( $lines as $l )
            PH::print_stdout( strtoupper( $l ) . ":" );
        $start = microtime( TRUE );
        $tmp_string = $session->sendLines( $lines );
        PH::print_stdout( $tmp_string );
        if( $session->timedOut )
            PH::print_stdout( " ! no prompt within " . "the timeout - output may be incomplete" );
        PH::print_stdout( " (" . round( microtime( TRUE ) - $start, 1 ) . "s)" );

        foreach( array( 'Invalid syntax.' ) as $issue )
            if( strpos($tmp_string, $issue) !== FALSE )
            {
                $string = "this command was not correctly send: '" . implode( "' / '", $lines ) . "'";
                PH::print_stdout( $string );
                derr( $string, null, false );
            }
        foreach( array( "Object doesn't exist" ) as $issue )
            if( strpos($tmp_string, $issue) !== FALSE )
            {
                $string = "this command was not correctly send: '" . implode( "' / '", $lines ) . "'";
                PH::print_stdout( $string );
                mwarning( $string, null, false );
            }

        $output_string .= $tmp_string;
    }
}
