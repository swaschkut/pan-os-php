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

class CONFIG_COMMIT__ extends UTIL
{
    public $utilType = null;

    public function utilStart()
    {
        $this->supportedArguments = Array();
        $this->supportedArguments['in'] = Array('niceName' => 'in', 'shortHelp' => 'input file or api. ie: in=config.xml  or in=api://192.168.1.1 or in=api://0018CAEC3@panorama.company.com', 'argDesc' => '[filename]|[api://IP]|[api://serial@IP]');
        $this->supportedArguments['debugapi'] = Array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['push'] = Array('niceName' => 'push', 'shortHelp' => 'Panorama only: push to the firewalls of these device groups (commit-all) instead of a commit - push=all or push=DG1,DG2', 'argDesc' => 'all|[DG1,DG2,...]');
#$supportedArguments['help'] = Array('niceName' => 'help', 'shortHelp' => 'this message');

        $this->usageMsg = PH::boldText("USAGE: ")."php ".basename(__FILE__)." in=api://192.168.1.1\n" .
            "php ".basename(__FILE__)." help          : more help messages\n";

        $this->prepareSupportedArgumentsArray();

        $this->utilInit();

        $this->main();


        
    }

    public function main( )
    {

        $pan = $this->pan;
        $inputConnector = $pan->connector;



        if( $this->configInput['type'] !== 'api' )
            derr('only API connection supported');

########################################################################################################################
        $inputConnector->refreshSystemInfos();

        // push (Panorama): the committed configuration to the firewalls of device groups - no commit
        if( isset( PH::$args['push'] ) )
        {
            if( $inputConnector->info_deviceType !== 'panorama' )
                derr( 'push=: only for a Panorama' );
            $want = trim( (string)PH::$args['push'] );
            $all = array();
            if( $pan instanceof PanoramaConf )
                foreach( $pan->getDeviceGroups() as $dg )
                    $all[] = $dg->name();
            $dgs = $want === 'all' ? $all : array_values( array_filter( array_map( 'trim', explode( ',', $want ) ), 'strlen' ) );
            if( count( $dgs ) === 0 )
                derr( 'push=: no device group' );
            foreach( $dgs as $dg )
            {
                if( !in_array( $dg, $all, TRUE ) )
                    derr( 'push=: device group "' . $dg . '" not found' );
                PH::print_stdout( " - push to device group " . $dg );
                $inputConnector->commitAllDeviceGroup( $dg );
            }
            return;
        }

        $inputConnector->commitAll();
        //$inputConnector->commitPartial( "user", "admin");

    }
}