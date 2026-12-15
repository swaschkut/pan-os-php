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
 * type=scm-tenants (utils/README_scm-tenants.md): the tenant hierarchy below a TSG of Strata Cloud Manager - each
 * tenant service group with its TSG id, name and parent (tenancy API list_children). Only read.
 */
class SCM_TENANTS__ extends UTIL
{
    public function utilStart()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'the TSG at the top: in=scm-api://<TSG> (service account of the key store: of this TSG or of a parent tenant)', 'argDesc' => 'scm-api://[TSG]');
        $this->supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'not used', 'argDesc' => '');
        $this->supportedArguments['json-out'] = array('niceName' => 'json-out', 'shortHelp' => 'the tenants as JSON (id, name, parent_id, level)', 'argDesc' => '[filename]');
        $this->supportedArguments['csv-out'] = array('niceName' => 'csv-out', 'shortHelp' => 'the tenants as CSV (id,name,parent_id,level)', 'argDesc' => '[filename]');
        $this->supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['shadow-json'] = array('niceName' => 'shadow-json', 'shortHelp' => 'output as JSON');
        $this->supportedArguments['shadow-nojson'] = array('niceName' => 'shadow-nojson', 'shortHelp' => 'output as text');

        $this->usageMsg = PH::boldText("USAGE: ") . "pan-os-php type=scm-tenants in=scm-api://<TSG> [json-out=tenants.json] [csv-out=tenants.csv]\n";

        $this->prepareSupportedArgumentsArray();
        PH::processCliArgs();
        $this->help( PH::$args );
        $this->arg_validation();

        $in = isset( PH::$args['in'] ) ? (string)PH::$args['in'] : '';
        if( !preg_match( '#^scm-api://(\d+)$#', $in, $m ) )
            $this->display_error_usage_exit( 'in=scm-api://<TSG> (the TSG id: digits)' );
        $tsg = $m[1];

        PanAPIConnector::loadConnectorsFromUserHome();
        $con = new PanSCMAPIConnector( $tsg );
        if( isset( PH::$args['debugapi'] ) )
            $con->showApiCalls = TRUE;
        $con->findOrCreateConnectorFromHost( $tsg );

        $tenants = $con->listTenants( $tsg );

        PH::print_stdout();
        PH::print_stdout( " tenant hierarchy of TSG " . $tsg . ( $con->accountOfTsg !== null ? " (service account of TSG " . $con->accountOfTsg . ")" : "" ) . ": " . count( $tenants ) . " tenant(s)" );
        PH::print_stdout();
        PH::print_stdout( sprintf( " %-14s %-14s %s", 'TSG id', 'parent', 'name' ) );
        foreach( $tenants as $t )
        {
            PH::print_stdout( sprintf( " %-14s %-14s %s", $t['id'], $t['parent_id'], str_repeat( '  ', $t['level'] ) . $t['name'] ) );
            PH::print_stdout( $t, false, 'tenants' );
        }
        PH::print_stdout();

        if( isset( PH::$args['json-out'] ) )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( array( 'tsg_id' => $tsg, 'tenants' => $tenants ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
            PH::print_stdout( " - written to " . PH::$args['json-out'] );
        }
        if( isset( PH::$args['csv-out'] ) )
        {
            $fh = fopen( (string)PH::$args['csv-out'], 'w' );
            fputcsv( $fh, array( 'id', 'name', 'parent_id', 'level' ), ',', '"', '' );
            foreach( $tenants as $t )
                fputcsv( $fh, array( $t['id'], $t['name'], $t['parent_id'], $t['level'] ), ',', '"', '' );
            fclose( $fh );
            PH::print_stdout( " - written to " . PH::$args['csv-out'] );
        }
    }
}
