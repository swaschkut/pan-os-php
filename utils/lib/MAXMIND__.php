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

class MAXMIND__
{
    public $countryNumbers = null;

    function __construct()
    {

//Maxmind
//database
//https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=YOUR_LICENSE_KEY&suffix=tar.gz

//CSV
//https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=YOUR_LICENSE_KEY&suffix=zip

        // maxmind-zip=<GeoLite2-Country-CSV zip>: a file downloaded before (no internet here) - no licence key needed
        $localZip = isset(PH::$args['maxmind-zip']) && is_string(PH::$args['maxmind-zip']) && PH::$args['maxmind-zip'] !== '' ? PH::$args['maxmind-zip'] : null;
        $licensekey = null;
        if( $localZip !== null )
        {
            if( !is_file($localZip) )
                derr( "maxmind-zip: file '" . $localZip . "' not found", null, FALSE );
        }
        elseif( !isset(PH::$args['maxmind-licensekey']) )
        {
            //check if available via .panconfigkeystore
            $connector = PanAPIConnector::findOrCreateConnectorFromHost( 'maxmind-licensekey' );
            $licensekey = $connector->apikey;
            #derr( "argument 'maxmind-licensekey' missing." );
        }
        else
        {
            $licensekey = PH::$args['maxmind-licensekey'];

            //store key in .panconfkeystore
            $connector = PanAPIConnector::findOrCreateConnectorFromHost( 'maxmind-licensekey', $licensekey );
            //add it to panconfkeystore
        }

        // lib/resources/geoip, or PANOSPHP_GEOIP_DIR
        $filepath = PH::geoipPath();
        PH::needWritableInstallation( $filepath . "/data" );
        if( !is_dir($filepath . "/data") )
            mkdir($filepath . "/data", 0777, TRUE);

        $folderExpression = $filepath."/"."GeoLite2-Country-CSV";

        $url = "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=".$licensekey."&suffix=zip";
        $file_name = $folderExpression.".zip";
        $folder = $folderExpression;

        $arrContextOptions=array(
            "ssl"=>array(
                "verify_peer"=>false,
                "verify_peer_name"=>false,
            ),
        );


//DOWNLOAD ZIP
//cert check fail if SSL interception is done
        if( $localZip !== null )
        {
            if( !copy( $localZip, $file_name ) )
                derr( "maxmind-zip: '" . $localZip . "' can not be copied to '" . $file_name . "'", null, FALSE );
            echo "File: ".$file_name." taken from ".$localZip."\n";
        }
        elseif( file_put_contents( $file_name,file_get_contents($url, false, stream_context_create($arrContextOptions))) )
            echo "File: ".$file_name." downloaded successfully\n";
        else
            echo "File: ".$file_name." downloading failed.\n";


//zip always contains a folder
        // with PHP itself: the program unzip is not in the docker image
        $zip = new ZipArchive();
        if( $zip->open( $file_name ) !== TRUE || !$zip->extractTo( $filepath ) )
            derr( "'" . $file_name . "' can not be unpacked - a wrong licence key gives a file that is no zip", null, FALSE );
        $zip->close();


//delete downloaded file
// Use unlink() function to delete a file
        if (!unlink($file_name)) {
            print ("$file_name cannot be deleted due to an error\n");
        }
        else {
            print ("$file_name has been deleted\n");
        }


##################################################################################################################################
##################################################################################################################################
##################################################################################################################################
##################################################################################################################################
##################################################################################################################################




        $dirs = array_filter(glob( $filepath.'/*'), 'is_dir');
        foreach( $dirs as $foldername )
        {
            if( strpos( $foldername, $folderExpression ) !== false )
                $folder = $foldername;
        }

        

// Set path to CSV file
        $csvFile = $folder.'/GeoLite2-Country-Locations-en.csv';
        $this->countryNumbers = $this->getdataRegion($csvFile);
#print_r( $this->countryNumbers );


        $ipTypearray = array( 'ipv4', 'ipv6' );

        foreach( $ipTypearray as $type )
        {
            if( $type == 'ipv4' )
                $name = 'IPv4';
            elseif( $type == 'ipv6' )
                $name = 'IPv6';

            // Set path to CSV file
            $csvFile = $folder.'/GeoLite2-Country-Blocks-'.$name.'.csv';

            print "FILE: ".$csvFile."\n";
            $csv = $this->getdataSven($csvFile);
            #print_r($csv);

            $filename = "RegionCC".$type.".json";
            print "create file: ".$filename."\n";

            $JSONstring = json_encode( $csv, JSON_PRETTY_PRINT );
            #$JSONstring = json_encode( $csv, JSON_PRETTY_PRINT|JSON_FORCE_OBJECT );

            #print $JSONstring;

            file_put_contents( $filepath."/data/".$filename, $JSONstring);
        }


//delete previously extracted folder
// Use unlink() function to delete a file
        system('rm -fr '.escapeshellarg( $folder ));
        print ("$folder has been deleted\n");
    }

    /*
    function delete_folder($folder) {
        $glob = glob($folder);
        foreach ($glob as $g) {
            if (!is_dir($g)) {
                unlink($g);
            } else {
                $this->delete_folder("$g/*");
                rmdir($g);
            }
        }
    }
    */

    function getdataRegion($csvFile){
        $file_handle = fopen($csvFile, 'r');
        $first = true;
        $line_of_text = array();
        while (!feof($file_handle) )
        {
            $array = fgetcsv($file_handle, 1024, ',', '"', '\\');
            if( !$first && !empty($array) )
            {
                if( !empty( $array[4] ) )
                    $line_of_text[ $array[0] ] = $array[4];
                else
                    $line_of_text[ $array[0] ] = $array[2];
            }

            $first = false;
        }
        fclose($file_handle);
        return $line_of_text;
    }



    function getdataSven($csvFile)
    {
        $file_handle = fopen($csvFile, 'r');
        $first = true;
        $countryArray = array();

        while (!feof($file_handle) )
        {
            $array = fgetcsv($file_handle, 1024, ',', '"', '\\');
            //fgetcsv($stream, ?int $length = null, string $separator = ',', string $enclosure = '"', string $escape = '\\') {}
            if( !$first && !empty($array) )
            {
                $value = $array[0];

                $valueArray = cidr::stringToStartEnd($value);
                $ipStart = cidr::inet_itop($valueArray['start']);
                $ipEnd = cidr::inet_itop($valueArray['end']);

                $value = $ipStart."-".$ipEnd;

                #print "check: ".$array[1]." value: ".$value."\n";
                #print_r($array);

                if( !empty($array[1]) )
                    $countryArray[ $this->countryNumbers[ $array[1] ] ][] =  $value;
                elseif( !empty($array[2]) )
                    $countryArray[ $this->countryNumbers[ $array[2] ] ][] =  $value;
            }

            $first = false;
        }
        fclose($file_handle);
        return $countryArray;
    }

    function endOfScript()
    {
    }
}