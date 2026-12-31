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

class PLAYBOOK__
{

    public $isAPI = false;
    public $isSCM = false;
    public $debugAPI = false;
    public $debugMemory = false;
    public $outputformatset = false;
    public $outputformatscmjsonFile = null;
    public $subprocessMode = false;

    /**
     * inmemory: the configuration is loaded once and every step works on it in this process (UTIL::$sharedConfig, as
     * the config viewer does) - no stage file is read and written per step, the configuration is saved once at the
     * end. Set commands (outputformatset): not one comparison per step, but one per run of steps that write into the
     * same file - a copy of the configuration when the run of steps starts, compared with it when it ends.
     */
    public $inMemory = false;
    /**
     * Pages of a playbook run (report=<name>:<file>, with inmemory): name => function( array $data ): string - the HTML
     * that is written to <file> (in the project folder) when the last step is done. A plug-in registers one in a file
     * loaded with loadplugin= / PANOSPHP_LOADPLUGIN (as the actions of a type). Instead of the function:
     * array( 'page' => function, 'stats' => 'full' | 'all' | 'none' ) - which statistics the page needs ('full', the
     * default: the whole configuration; 'all': also every location - on a large Panorama that takes minutes). $data:
     *   'input', 'output', 'projectfolder', 'file' (the report file), 'options' (report-options=, decoded JSON)
     *   'playbook' (the JSON of the playbook), 'commands' (its steps as they ran on this platform)
     *   'setcommands' (outputformatset file => its lines, in the order the files were first written)
     *   'statsBefore' / 'statsAfter' (the statistic blocks of display_bp_statistics() before the first step in memory
     *                 and after the last: [0] the whole configuration; with 'stats' => 'all' then, on a Panorama,
     *                 shared and every device group, on a firewall every vsys, on SCM every folder and snippet)
     *   'setfile' (the outputformatset file of the playbook itself - the steps without one of their own - or null)
     *   'pan' (the configuration after the last step), 'xmlDoc' (its DOMDocument), 'configType', 'diagram' (folder of the diagram of pan-os-php)
     */
    public static $reportPages = array();
    /** playbooks of plug-ins for json=plugin:<name>: name => the playbook (the array of its JSON), registered as a page is */
    public static $playbooks = array();
    /** report=: [name, file] or null; the statistics before the first step; outputformatset files in the order they were written */
    private $report = null;
    private $reportOptions = array();
    private $reportStatsBefore = null;
    private $reportStats = 'full';
    private $setCommandFiles = array();

    /** inmemory: file of the configuration in memory (the in= the steps get), the copy the set commands are compared with, their file */
    private $memIn = null;
    private $memBefore = null;
    private $memSetFile = FALSE;
    private $memConfigType = null;
    /** inmemory: the step before wrote XML the objects in memory do not know (type=device: create actions) - the objects are built again from the XML before the next step */
    private $memRebuild = FALSE;
    /** inmemory: types whose actions write XML without the objects of pan-os-php (the next step must see what they created) */
    const MEMORY_REBUILD_TYPES = array( 'device' );
    // continue-on-error (argument or top-level key of the playbook): a failing step is reported, the run goes on with the
    // stage file of the step before; the failed steps are listed at the end and in playbook-failed-steps.json
    public $continueOnError = false;
    public $memoryThreshold = 0;
    public $removeStageFiles = false;

    public $mainLocation = null;

    public $projectFolder = null;
    public $usageMsg = null;
    public $PHP_FILE = "pan-os-php.php type=playbook";

    public $supportedArguments;
    public $outputformatsetFile;

    function __construct( $argv, $argc )
    {

        $this->supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'input file or api. ie: in=config.xml  or in=api://192.168.1.1 or in=api://0018CAEC3@panorama.company.com', 'argDesc' => '[filename]|[api://IP]|[api://serial@IP]');
        $this->supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'output file to save config after changes. Only required when input is a file. ie: out=save-config.xml', 'argDesc' => '[filename]');
        $this->supportedArguments['location'] = array('niceName' => 'Location', 'shortHelp' => 'specify if you want to limit your query to a VSYS/DG. By default location=shared for Panorama, =vsys1 for PANOS. ie: location=any or location=vsys2,vsys1', 'argDesc' => 'sub1[,sub2]');
        $this->supportedArguments['type'] = array('niceName' => 'pan-os-php type=');
        $this->supportedArguments['json'] = array('niceName' => 'json=PLAYBOOK.json');
        $this->supportedArguments['projectfolder'] = array('niceName' => 'projectfolder=PROJECTFOLDER');
        $this->supportedArguments['stagename'] = array('niceName' => 'stagename');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['debugmemory'] = array('niceName' => 'DebugMemory', 'shortHelp' => 'prints memory usage information after each playbook step');
        $this->supportedArguments['subprocess'] = array('niceName' => 'subprocess', 'shortHelp' => 'run each playbook step as a separate PHP process (slower but uses less memory)');
        $this->supportedArguments['inmemory'] = array('niceName' => 'inmemory', 'shortHelp' => 'load the configuration once and run every step on it in this process: no stage file per step, the configuration is saved once at the end (much faster on a large configuration; needs the memory of one loaded configuration, with outputformatset of two). Set commands are calculated once per run of steps that write into the same outputformatset file. Steps that work on the file itself (xml-issue, html-merger, tsf, diff, …) or name their own in= / out= run as without it. Not with subprocess / continue-on-error, not for in=api://');
        $this->supportedArguments['report'] = array('niceName' => 'report', 'shortHelp' => 'with inmemory: a page of a plug-in for the whole run, written when the last step is done - report=<name>:<file> (the name a plug-in registered in PLAYBOOK__::$reportPages; the file in the project folder). The page gets the set commands of the run, the statistics before and after it and the configuration', 'argDesc' => 'name:file');
        $this->supportedArguments['report-options'] = array('niceName' => 'report-options', 'shortHelp' => 'options for the page of report=: a JSON object, or a file with one', 'argDesc' => 'json|file');
        $this->supportedArguments['loadplugin'] = array('niceName' => 'loadplugin', 'shortHelp' => 'a PHP file of a plug-in (also PANOSPHP_LOADPLUGIN): loaded before the steps, e.g. the page of report=', 'argDesc' => 'file');
        $this->supportedArguments['continue-on-error'] = array('niceName' => 'continue-on-error', 'shortHelp' => 'a failing step does not end the playbook: it is reported, the next step goes on with the configuration of the step before; the failed steps are listed at the end and in playbook-failed-steps.json (also the top-level key "continue-on-error": true of the playbook). Every step runs as its own process');
        $this->supportedArguments['memorythreshold'] = array('niceName' => 'memorythreshold', 'shortHelp' => 'memory threshold in MB before switching to subprocess mode (e.g., memorythreshold=512)', 'argDesc' => 'memorythreshold=MB');
        $this->supportedArguments['outputformatset'] = array('niceName' => 'outputformatset', 'shortHelp' => 'get all PAN-OS set commands about the task the UTIL script is doing. outputformatset=FILENAME -> store set commands in file', 'argDesc' => 'outputformatset');
        $this->supportedArguments['outputformatscmjson'] = array('niceName' => 'outputformatscmjson', 'shortHelp' => 'SCM only (in= is an SCM XML from in=scm-api://): store one SCM API request per changed object in FILENAME, see type=scm-changes / type=scm-apply', 'argDesc' => 'FILENAME');
        $this->supportedArguments['removestagefiles'] = array('niceName' => 'removestagefiles', 'shortHelp' => 'remove each stage file (stagename<N>.xml) the playbook passed to a step as in=, once that step has written its own; the input and the last stage file are kept (the last is copied to out=); a later step that names an earlier stage file itself will not find it');


        $in_exclude = array(
            "maxmind-update",
            "util_get-action-filter",
            "protocoll-number-download",
            "diff"
        );

        $out_exclude = array(
            'stats',
            'download-predefined',
            'config-size',
            "xml-op-json",
            "bpa-generator",
            "maxmind-update",
            "util_get-action-filter",
            "protocoll-number-download",
            "html-merger",
            "tsf",
            "diff"
        );
        $input = null;
        $output = null;

        $jsonFile = null;
###############################################################################
//PLAYBOOK
###############################################################################
//example of an JSON file syntax
        $visibility_pathString = dirname(__FILE__)."/../api/v1/playbook";
        $predefinedJSONfile = $visibility_pathString."/visibility.json";
        $JSONarray = file_get_contents( $predefinedJSONfile );

        $tmp_ph = new PH($argv, $argc);

###############################################################################
//playbook arguments
###############################################################################
        PH::processCliArgs();

        foreach( PH::$args as $index => &$arg )
        {
            if( !isset($this->supportedArguments[$index]) )
            {
                //var_dump($supportedArguments);
                $this->display_error_usage_exit("unsupported argument provided: '$index'");
            }
        }

        $PHP_FILE = __FILE__;

        if( isset(PH::$args['help']) )
        {
            $help_string = PH::boldText("USAGE: ") . "php " . $PHP_FILE . ' in=inputfile.xml out=outputfile.xml [json=JSONfile] [json=$$playbook$$/JSONfile]\n';

            PH::print_stdout( $help_string );

            exit();
        }


        if( isset(PH::$args['in']) )
            $input = PH::$args['in'];

//define out to save the final file into this file
        if( isset(PH::$args['out']) )
        {
            $finaloutput = PH::$args['out'];
            $output = PH::$args['out'];
        }
        else
            $finaloutput = null;

        if( isset(PH::$args['stagename']) )
            $stage_name = PH::$args['stagename'];
        else
            $stage_name = "";

        //check if $input argument has "api://"
        if( isset(PH::$args['in'] ) && strpos( PH::$args['in'], "api://" ) !== FALSE )
            $this->isAPI = TRUE;

        if( isset(PH::$args['debugapi']) )
            $this->debugAPI = TRUE;

        if( isset(PH::$args['debugmemory']) )
            $this->debugMemory = TRUE;

        if( isset(PH::$args['subprocess']) )
            $this->subprocessMode = TRUE;

        if( isset(PH::$args['continue-on-error']) )
            $this->continueOnError = TRUE;

        if( isset(PH::$args['removestagefiles']) )
            $this->removeStageFiles = TRUE;

        if( isset(PH::$args['memorythreshold']) )
            $this->memoryThreshold = intval(PH::$args['memorythreshold']) * 1024 * 1024; // Convert MB to bytes

        if( isset(PH::$args['inmemory']) )
            $this->inMemory = TRUE;

        if( isset(PH::$args['projectfolder']) )
        {
            $this->projectFolder = PH::$args['projectfolder'];
            if (!file_exists($this->projectFolder)) {
                mkdir($this->projectFolder, 0777, true);
            }
        }

        if( isset(PH::$args['outputformatset']) )
        {
            $this->outputformatset = TRUE;

            if( !is_bool(PH::$args['outputformatset']) )
            {
                $this->outputformatsetFile = PH::$args['outputformatset'];

                if( $this->projectFolder !== null )
                {
                    if( strpos($this->outputformatsetFile, $this->projectFolder) === FALSE )
                        $this->outputformatsetFile = $this->projectFolder."/".$this->outputformatsetFile;
                }


                if( $this->outputformatsetFile !== null )
                    file_put_contents($this->outputformatsetFile, "" );
            }
        }



        if( isset(PH::$args['outputformatscmjson']) )
        {
            if( is_bool(PH::$args['outputformatscmjson']) )
                derr("'outputformatscmjson' needs a file name: outputformatscmjson=FILENAME", null, FALSE);
            if( !isset(PH::$args['out']) )
                derr("'outputformatscmjson' needs 'out=': the SCM API requests are calculated from in= and out=", null, FALSE);

            $this->outputformatscmjsonFile = PH::$args['outputformatscmjson'];
            if( $this->projectFolder !== null && strpos($this->outputformatscmjsonFile, $this->projectFolder) === FALSE )
                $this->outputformatscmjsonFile = $this->projectFolder."/".$this->outputformatscmjsonFile;
        }

        if( isset(PH::$args['json']) )
        {
            $jsonFile = PH::$args['json'];

            if( strpos( $jsonFile, '$$playbook$$/') !== FALSE )
            {
                $jsonFile = str_replace( '$$playbook$$', $visibility_pathString, $jsonFile );
            }

            PH::print_stdout("using JSON input file: ".$jsonFile);
            if( strpos( $jsonFile, 'plugin:' ) === 0 )
            {
                // json=plugin:<name>: a playbook a plug-in registered (PLAYBOOK__::$playbooks)
                self::loadPluginFiles();
                $name = substr( $jsonFile, 7 );
                if( !isset( self::$playbooks[$name] ) || !is_array( self::$playbooks[$name] ) )
                    derr( "json=plugin:".$name.": no plug-in registered this playbook (loadplugin= / PANOSPHP_LOADPLUGIN); known: ".( count( self::$playbooks ) ? implode( ", ", array_keys( self::$playbooks ) ) : "none" ), null, FALSE );
                $filedata = json_encode( self::$playbooks[$name] );
            }
            else
            {
                if( !is_file($jsonFile) )
                    derr( "json=" . $jsonFile . ": the file does not exist", null, FALSE );
                $filedata = file_get_contents($jsonFile);
            }
            $details = json_decode( $filedata, true );

            if( $details === null )
                derr( "invalid JSON file provided", null, FALSE );

            if( !isset(PH::$args['in']) )
            {
                if( !isset( $details['in'] ) )
                {
                    if( isset( $details['type'] ) && in_array( $details['type'], $in_exclude ) )
                    {
                        $input = null;
                    }
                    else
                        derr( "argument 'in=inputconfig.xml' missing", null, false );
                }
                else
                    $input = $details['in'];
            }

            if( !isset(PH::$args['out']) && !$this->isAPI && isset( $details['type'] ) && in_array( $details['type'], $out_exclude ) )
            {
                if( isset( $details['out'] ) )
                    $output = $details['out'];
                else
                    $output = "/dev/null";

            }

            if( !isset(PH::$args['stagename']) && !$this->isAPI )
            {
                if( !isset( $details['stagename'] ) )
                    derr( "argument 'stagename' missing ", null, false );
                else
                {
                    if( isset(PH::$args['projectfolder']) )
                        $stage_name = PH::$args['projectfolder']."/".$details['stagename'];
                    elseif( isset( $details['projectfolder'] ) )
                        $stage_name = $details['projectfolder']."/".$details['stagename'];
                    else
                        $stage_name = $details['stagename'];
                }

            }

            if( !isset(PH::$args['projectfolder']) && isset( $details['projectfolder'] ) )
            {
                $this->projectFolder = $details['projectfolder'];
                if (!file_exists($this->projectFolder)) {
                    mkdir($this->projectFolder, 0777, true);
                }
            }


            $command_array = $details['command'];
        }
        else
        {
            PH::print_stdout("using predefined JSON input file: ".$predefinedJSONfile);
            $details = json_decode($JSONarray, true);

            if( $details === null )
                derr( "invalid JSON file provided", null, FALSE );

            if( !isset(PH::$args['in']) )
                $input = $details['in'];

            if( !isset(PH::$args['out']) )
            {
                if( isset($details['out']) )
                    $output = $details['out'];
                else
                    $output= "/dev/null";
            }

            if( !isset(PH::$args['stagename']) )
            {
                if( isset( $details['projectfolder'] ) )
                    $stage_name = $details['projectfolder']."/".$details['stagename'];
                else
                    $stage_name = $details['stagename'];
            }

            $command_array = $details['command'];
        }

        if( isset(PH::$args['location']) )
        {
            $this->mainLocation = PH::$args['location'];
        }

        // SCM (Strata Cloud Manager / Prisma Access) input: per step "scm" overrides the step arguments
        // ({"actions": ..., "filter": ..., "securityprofiletype": ...}) or is false (step not run on SCM);
        // "platform": "scm" | "panos" runs a step only on that platform
        // continue-on-error of the playbook itself (top-level key) - only true switches it on
        if( isset( $details['continue-on-error'] ) && $details['continue-on-error'] === TRUE )
            $this->continueOnError = TRUE;
        if( $this->continueOnError )
        {
            PH::print_stdout( "continue-on-error: a failing step does not end the playbook - every step runs as its own process" );
            // a step in this process that fails ends the process (derr); as its own process it only ends itself
            $this->subprocessMode = TRUE;
        }
        $failedSteps = array();
        $stepCount = 0;

        // report=<name>:<file>: the page of a plug-in for the run (needs inmemory: it reads the configuration and its
        // statistics before and after the steps)
        if( isset(PH::$args['report']) )
        {
            $parts = explode( ':', (string)PH::$args['report'], 2 );
            if( count( $parts ) != 2 || !preg_match( '/^[a-z][a-z0-9-]{0,40}$/', $parts[0] ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/', $parts[1] ) )
                derr( "report: report=<name>:<file> - the name of a page and a plain file name (written into the project folder)", null, FALSE );
            if( !$this->inMemory )
                derr( "report: needs 'inmemory' (the page reads the configuration in memory before and after the steps)", null, FALSE );
            $this->report = $parts;
            if( isset(PH::$args['report-options']) && is_string( PH::$args['report-options'] ) && PH::$args['report-options'] !== '' )
            {
                $o = PH::$args['report-options'];
                $this->reportOptions = json_decode( is_file( $o ) ? (string)file_get_contents( $o ) : $o, TRUE );
                if( !is_array( $this->reportOptions ) )
                    derr( "report-options: a JSON object, or a file with one", null, FALSE );
            }
            self::loadPluginFiles();
            if( isset( self::$reportPages[$parts[0]] ) && is_array( self::$reportPages[$parts[0]] ) && isset( self::$reportPages[$parts[0]]['page'] ) )
            {
                $this->reportStats = in_array( self::$reportPages[$parts[0]]['stats'] ?? 'full', array( 'full', 'all', 'none' ), TRUE ) ? ( self::$reportPages[$parts[0]]['stats'] ?? 'full' ) : 'full';
                self::$reportPages[$parts[0]] = self::$reportPages[$parts[0]]['page'];
            }
            if( !isset( self::$reportPages[$parts[0]] ) || !is_callable( self::$reportPages[$parts[0]] ) )
                derr( "report: no page '".$parts[0]."' - a plug-in registers it (loadplugin= / PANOSPHP_LOADPLUGIN); known: ".( count( self::$reportPages ) ? implode( ", ", array_keys( self::$reportPages ) ) : "none" ), null, FALSE );
        }

        // inmemory: one process holds the configuration - not with a process per step, not for an API input
        if( $this->inMemory && ( $this->subprocessMode || $this->isAPI || $input === null || strpos( (string)$input, '://' ) !== FALSE ) )
        {
            PH::print_stdout( "inmemory: not used - it needs a configuration file as in= and no subprocess / continue-on-error" );
            $this->inMemory = FALSE;
        }
        if( !$this->inMemory && $this->report !== null )
            derr( "report: needs 'inmemory', which is not used for this run", null, FALSE );
        if( $this->inMemory )
        {
            PH::print_stdout( "inmemory: the configuration is loaded once, every step works on it in memory; it is saved once at the end" );
            // a step never becomes its own process on the way (it would not see the configuration in memory)
            $this->memoryThreshold = 0;
        }
        // types that work on the file itself or on no configuration: they run as without inmemory
        $memoryFileTypes = array_merge( $in_exclude, array_diff( $out_exclude, array( 'stats' ) ), array( 'xml-issue', 'playbook', 'playbook-validation' ) );

        $this->isSCM = self::inputIsSCM( $input );
        if( $this->isSCM )
            PH::print_stdout( "SCM configuration: SCM variants of the playbook steps are used" );
        $command_array = self::platformCommands( $command_array, $this->isSCM );

###############################################################################
//EXECUTION
###############################################################################
        $out = "";
        $in = "";


        if( isset($details['header-comment']) && !empty($details['header-comment']) )
        {
            self::printCOMMENTS( $details['header-comment'] );
        }

        $out_counter = 0;
        // every stage file this run writes (stagename<N>.xml) — only these are ever removed by 'removestagefiles'
        $stageFiles = array();
        // of the playbook: a step sets the value of its own run
        $hideNotApplicable = PH::$shadow_hidenotapplicablecolumns;
        foreach( $command_array as $key => $command )
        {
            if( isset( $command['pie_slice'] ) )
                unset( $command['pie_slice'] );

            if( isset( $command['comment'] ) )
            {
                $comment = $command['comment'];
                unset( $command['comment'] );
            }
            else
                $comment = "";

            //remove None PAN-OS-PHP related commands
            foreach( $command as $key1 => $value1 )
            {
                if( str_contains($key1, "html-merger-") )
                    unset( $command[$key1] );
            }
            //Todo: swaschkut 20260227
            //Todo introduce validation that only PAN-OS-PHP supported arguments are added


            $arguments = array();
            $arguments[0] = "";


            $script = $command['type'];
            unset( $command['type'] );
            $arg_string = "";


            if( isset( $command['location'] ) )
            {
                #$arguments[] = "location=".$command['location'];
                $arguments[] = $command['location'];
                unset( $command['location'] );
            }
            else
            {
                if( $this->mainLocation !== null )
                    $arguments[] = "location=".$this->mainLocation;
            }

            if( isset( $command['outputformatset'] ) )
            {
                $arguments[] = $command['outputformatset'];
                unset( $command['outputformatset'] );
            }
            elseif( $this->outputformatset )
            {
                $string = "";
                if( $this->outputformatsetFile !== null)
                    $string = "=".$this->outputformatsetFile;

                $arguments[] = "outputformatset".$string;
            }

            if( PH::$shadow_bp_jsonfile )
            {
                if( PH::$shadow_bp_jsonfilename !== null )
                    $arguments[] = "shadow-bpjsonfile=".PH::$shadow_bp_jsonfilename;

                if( isset( $command['shadow-bpjsonfile'] ) )
                    unset( $command['shadow-bpjsonfile'] );
            }
            else
            {
                if( isset( $command['shadow-bpjsonfile'] ) )
                {
                    $arguments[] = $command['shadow-bpjsonfile'];
                    unset( $command['shadow-bpjsonfile'] );
                }
            }

            foreach( $command as $arg )
                $arguments[] = $arg;

            if( $this->debugAPI )
                $arguments[] = "debugapi";


            if( $this->projectFolder !== null )
            {
                $string = "";
                if( $this->projectFolder !== null)
                    $string = "=".$this->projectFolder;

                $arguments[] = "projectfolder".$string;
            }

            if( PH::$shadow_loadreduce )
                $arguments[] = "shadow-loadreduce";

            if( $hideNotApplicable && !in_array( "shadow-hidenotapplicablecolumns", $arguments, TRUE ) )
                $arguments[] = "shadow-hidenotapplicablecolumns";

            if( PH::$shadow_multivsys )
                $arguments[] = "shadow-multivsys";



            if( $script == "html-merger" )
                $arguments[] = "json_playbook=".$jsonFile;

            // inmemory: does this step work on the configuration in memory? Not a type that works on the file, not a
            // step that names its own in= / out=
            $memStep = $this->inMemory && !in_array( $script, $memoryFileTypes ) && !isset( PH::SCM_SCRIPT_TYPES[$script] );
            foreach( $arguments as $entry )
                if( strpos( $entry, 'in=' ) === 0 || strpos( $entry, 'out=' ) === 0 )
                    $memStep = FALSE;
            if( !$memStep )
                foreach( $arguments as $entry )
                    if( strpos( $entry, 'outputformatset=' ) === 0 )
                    {
                        $f = substr( $entry, 16 );
                        if( $this->projectFolder !== null && strpos( $f, $this->projectFolder ) === FALSE )
                            $f = $this->projectFolder."/".$f;
                        $this->setCommandFiles[$f] = TRUE;
                    }
            if( $this->inMemory && !$memStep && UTIL::$sharedConfig !== null )
            {
                // this step reads a file: the configuration in memory becomes the stage file it gets
                $this->memorySetCommands();
                $out = $stage_name.$out_counter.".xml";
                $out_counter = $out_counter+10;
                $stageFiles[$out] = TRUE;
                $this->memorySave( $out );
            }

            ###############################################################################
            //IN / OUT specification
            ###############################################################################
            //what to do with playbook, stats, all script which do not need output

            if( $memStep )
            {
                // the configuration: loaded once from the input (first step) or from the stage file of the step before
                if( UTIL::$sharedConfig === null )
                {
                    $this->memIn = ( $key == 0 || $out === "" || $out === "/dev/null" ) ? $input : $out;
                    $in = $this->memIn;
                    $doc = new DOMDocument();
                    PH::print_stdout( " - inmemory: reading XML file from disk... ".$this->memIn );
                    if( !file_exists( $this->memIn ) || !$doc->load( $this->memIn, XML_PARSE_BIG_LINES ) )
                        derr( "inmemory: error while reading xml config file '".$this->memIn."'", null, FALSE );
                    UTIL::$sharedConfig = array( 'xmlDoc' => $doc, 'pan' => null );
                    unset( $doc );
                    // report=: the statistics before the first step in memory - the objects are built for them by a
                    // read that finds nothing (as the config viewer loads a version)
                    if( $this->report !== null && $this->reportStatsBefore === null )
                    {
                        $load = array( "", "in=".$this->memIn, "out=/dev/null", "location=any", "actions=display", "filter=(name eq playbook-report-load)" );
                        if( PH::$shadow_bp_jsonfile && PH::$shadow_bp_jsonfilename !== null )
                            $load[] = "shadow-bpjsonfile=".PH::$shadow_bp_jsonfilename;
                        if( PH::$shadow_loadreduce )
                            $load[] = "shadow-loadreduce";
                        PH::resetCliArgs( $load );
                        $util = PH::callPANOSPHP( 'address', PH::$argv, $argc, $PHP_FILE );
                        if( isset( $util->configType ) )
                            $this->memConfigType = $util->configType;
                        unset( $util );
                        $this->reportStatsBefore = self::memoryStatistics( $this->reportStats );
                        PH::print_stdout( " - report: statistics before the steps taken (".count( $this->reportStatsBefore )." block(s))" );
                    }
                }
                // set commands: the file of this step (its own outputformatset=, else the one of the playbook); steps
                // one after the other with the same file are one comparison
                $setFile = FALSE;
                foreach( $arguments as $akey => $entry )
                    if( $entry === 'outputformatset' || strpos( $entry, 'outputformatset=' ) === 0 )
                    {
                        $setFile = $entry === 'outputformatset' ? null : substr( $entry, 16 );
                        if( $setFile !== null && $this->projectFolder !== null && strpos( $setFile, $this->projectFolder ) === FALSE )
                            $setFile = $this->projectFolder."/".$setFile;
                        unset( $arguments[$akey] );
                    }
                if( $setFile !== $this->memSetFile )
                {
                    $this->memorySetCommands();
                    $this->memSetFile = $setFile;
                    if( $setFile !== FALSE )
                        $this->memBefore = UTIL::$sharedConfig['xmlDoc']->cloneNode( TRUE );
                }
                // the step before created objects as XML only (type=device): the objects are built again from the XML in
                // memory - no file is read, nothing is compared
                if( $this->memRebuild && UTIL::$sharedConfig['pan'] !== null )
                {
                    PH::print_stdout( " - inmemory: the step before wrote XML directly - the objects are built again from the configuration in memory" );
                    // the objects are released as after a step without inmemory (their references among each other and to
                    // the predefined objects) - the XML stays, it belongs to UTIL::$sharedConfig
                    $oldPan = UTIL::$sharedConfig['pan'];
                    UTIL::$sharedConfig['pan'] = null;
                    if( method_exists( $oldPan, 'cleanupMemory' ) )
                        $oldPan->cleanupMemory();
                    unset( $oldPan );
                    PH::clearGlobalMemory( TRUE, $this->debugMemory );
                }
                $this->memRebuild = FALSE;
                $arguments[] = "in=".$this->memIn;
                $arguments[] = "out=/dev/null";
                $arguments = array_values( $arguments );
            }
            elseif( $key == 0 )
            {
                $out_counter = 0;
                $in = $input;
                if( $output == "/dev/null" )
                {
                    $out = "/dev/null";
                }
                elseif( !in_array( $script, $out_exclude ) )
                {
                    $out = $stage_name.$out_counter.".xml";
                    $out_counter = $out_counter+10;
                    $stageFiles[$out] = TRUE;
                }
                else
                    $out = $in;
            }
            elseif( $key > 0 )
            {
                $in = $output;
                if( $output == "/dev/null" )
                    $in = $input;
                elseif( !in_array( $script, $in_exclude ) && !$this->isAPI )
                    $in = $out;
                elseif( $this->isAPI )
                    $in = $input;

                if( $output == "/dev/null" )
                    $out = "/dev/null";
                elseif( !in_array( $script, $out_exclude ) )
                {
                    $out = $stage_name.$out_counter.".xml";
                    $out_counter = $out_counter+10;
                    $stageFiles[$out] = TRUE;
                }
                else
                    $out = $in;
            }

            $inSupplied = FALSE;    // the playbook gives this step $in: the stage file it may remove after the step
            if( !$memStep && !in_array( $script, $in_exclude ) )
            {
                $IN_inarray = false;
                foreach($arguments as $entry)
                {
                    if (strpos($entry, 'in=') !== false) {
                        $IN_inarray = true;
                    }
                }
                if( !$IN_inarray )
                {
                    $arguments[] = "in=".$in;
                    $inSupplied = TRUE;
                }
            }


            $outSupplied = FALSE;   // the playbook gives this step its stage file as out=: the next step reads it
            if( !$memStep && !in_array( $script, $out_exclude ) && !$this->isAPI )
            {
                $OUT_inarray = false;
                $IN_API_inarray = false;
                foreach($arguments as $entry)
                {
                    if (strpos($entry, 'out=') !== false) {
                        $OUT_inarray = true;
                    }
                    if (strpos($entry, 'in=api://') !== false) {
                        $IN_API_inarray = true;
                    }
                }
                if( !$OUT_inarray && !$IN_API_inarray )
                {
                    $arguments[] = "out=".$out;
                    // with out=/dev/null every step reads the input, so no later step reads this one's output
                    $outSupplied = ( $out !== "/dev/null" );
                }
            }

            //validate if arguments include "sleep"
            $SLEEP_inarray = false;
            foreach($arguments as $key => $entry)
            {
                if (strpos($entry, 'sleep') !== false)
                {
                    $SLEEP_inarray = true;
                    unset( $arguments[$key] );
                }
            }

            PH::resetCliArgs( $arguments);

            if( $comment !== null && !empty( $comment ) )
            {
                self::printCOMMENTS( $comment );
            }

            $tool = "pan-os-php type=".$script;
            PH::print_stdout();
            PH::print_stdout( PH::boldText( "[ ".$tool. " ".implode( " ", PH::$argv )." ]" ) );
            PH::print_stdout();
            $stepCount++;
            $stepLine = $tool." ".implode( " ", array_filter( PH::$argv, function( $a ) { return $a !== '' && strpos( $a, 'in=' ) !== 0 && strpos( $a, 'out=' ) !== 0; } ) );

            if( $memStep )
            {
                // on the configuration in memory (UTIL::$sharedConfig): nothing is loaded, nothing is saved, the
                // configuration stays for the next step
                $util = PH::callPANOSPHP( $script, PH::$argv, $argc, $PHP_FILE );
                if( isset( $util->configType ) && $util->configType !== null )
                    $this->memConfigType = $util->configType;
                if( in_array( $script, self::MEMORY_REBUILD_TYPES, TRUE ) )
                    $this->memRebuild = TRUE;
                unset( $util );
                $this->display_container_memory_usage($currentContainerTotalMemory, $memMBtotal);

                PH::print_stdout();
                PH::print_stdout( "############################################################################");
                PH::print_stdout();
                if( $SLEEP_inarray )
                    sleep(5);
                continue;
            }

            // Check if we should use subprocess mode
            // inmemory: a step that works on the file runs as its own process - the memory it needed (a whole
            // configuration, with outputformatset two) is free again before the configuration is loaded for the steps
            // in memory
            $useSubprocess = $this->subprocessMode || $this->inMemory;

            // If memory threshold is set, check current memory usage
            if( !$useSubprocess && $this->memoryThreshold > 0 )
            {
                /*
                    memory_get_usage() only reports the memory managed by the PHP engine's memory manager for the current script.
                    It does not account for the PHP binary itself, loaded extensions, shared libraries,
                    or other processes (like Nginx or PHP-FPM workers) running in the same container.
                 */
                $this->display_container_memory_usage($currentContainerTotalMemory, $memMBtotal);

                if( $currentContainerTotalMemory > $this->memoryThreshold )
                {
                    $useSubprocess = true;
                    if( $this->debugMemory )
                    {
                        $threshMB = number_format($this->memoryThreshold / 1024 / 1024, 2);
                        PH::print_stdout(" - Memory ({$memMBtotal} MB) exceeds threshold ({$threshMB} MB), switching to subprocess mode for this step");
                    }
                }
            }

            // an in-process step that fails ends the whole run (derr), so reaching the end of the step means it ran
            $stepOK = TRUE;
            if( $useSubprocess )
            {
                // Run this step as a subprocess to get clean memory
                $returnCode = $this->runStepAsSubprocess($script, PH::$argv, $argc, $PHP_FILE);
                $stepOK = ( $returnCode === 0 );

                // a failed step whose out= the playbook gave leaves the next step without its input: end the run here,
                // as a failed in-process step does (derr), instead of running every later step on a missing file
                // (137 = the process was killed). A step naming its own out=, and every step of an out=/dev/null run,
                // keep today's warning.
                if( !$stepOK && $this->continueOnError )
                {
                    // reported, the run goes on: the next step reads what this one read (its stage file may be half
                    // written - removed)
                    PH::print_stdout( PH::boldText( "PLAYBOOK STEP FAILED: step ".$stepCount." ".$stepLine." - exit code ".$returnCode
                        .( $returnCode === 137 ? " (killed, most likely out of memory)" : "" )." - continue-on-error: the next step goes on with the configuration before it" ) );
                    $failedSteps[] = array( 'step' => $stepCount, 'command' => $stepLine, 'exit' => $returnCode );
                    if( $outSupplied )
                    {
                        if( isset( $stageFiles[$out] ) && file_exists( $out ) )
                            @unlink( $out );
                        unset( $stageFiles[$out] );
                        $out = $in;
                    }
                }
                elseif( !$stepOK && $outSupplied )
                    derr( "playbook step type=".$script." (in=".$in.", out=".$out.") ended with exit code ".$returnCode
                        .( $returnCode === 137 ? " - the process was killed, most likely out of memory" : "" )
                        ." - the playbook stops here", null, FALSE );
            }
            else
            {
                // Run in-process
                $util = PH::callPANOSPHP( $script, PH::$argv, $argc, $PHP_FILE );

                $this->display_container_memory_usage($currentContainerTotalMemory, $memMBtotal);

                // Enhanced memory cleanup between playbook steps
                // Call cleanupMemory methods explicitly before nullifying to break circular references

                // First clean up the pan config object thoroughly
                if( isset($util->pan) && $util->pan !== null )
                {
                    if( method_exists($util->pan, 'cleanupMemory') )
                    {
                        $util->pan->cleanupMemory();
                    }
                    $util->pan = null;
                }

                // Clean up DOM documents
                if( isset($util->xmlDoc) && $util->xmlDoc !== null )
                {
                    // Clear all child nodes to break references
                    while( $util->xmlDoc->hasChildNodes() )
                    {
                        $util->xmlDoc->removeChild($util->xmlDoc->firstChild);
                    }
                    $util->xmlDoc = null;
                }
                if( isset($util->origXmlDoc) && $util->origXmlDoc !== null )
                {
                    while( $util->origXmlDoc->hasChildNodes() )
                    {
                        $util->origXmlDoc->removeChild($util->origXmlDoc->firstChild);
                    }
                    $util->origXmlDoc = null;
                }

                // Clear processed objects array
                if( isset($util->objectsToProcess) )
                {
                    $util->objectsToProcess = array();
                }

                // Clear nested queries
                if( isset($util->nestedQueries) )
                {
                    $util->nestedQueries = array();
                }

                // Clear filter query
                if( isset($util->objectFilterRQuery) )
                {
                    $util->objectFilterRQuery = null;
                }

                // Clear config input
                if( isset($util->configInput) )
                {
                    $util->configInput = null;
                }

                unset( $util );

                // Use enhanced memory cleanup with verbose output if debugMemory is enabled. It also drops the references
                // this step's configuration added to the predefined objects (PH::dropPredefinedReferences()).
                PH::clearGlobalMemory( true, $this->debugMemory );
            }

            // The step read $in and wrote $out; later steps read $out only. A stage file left on disk stays in the
            // container's page cache, which memory.current (the memorythreshold reading) counts — one configuration
            // per step. Remove the stage file the playbook gave this step as in=, never the input file nor the last
            // stage file, and only one that exists (a step naming its own out= writes none).
            if( $this->removeStageFiles && $stepOK && $inSupplied && $in !== $out && $in !== $input
                && isset($stageFiles[$in]) && file_exists($in) && file_exists($out) )
            {
                if( unlink($in) )
                {
                    unset( $stageFiles[$in] );
                    if( $this->debugMemory )
                        PH::print_stdout(" - removed stage file: ".$in);
                }
            }

            PH::print_stdout();
            PH::print_stdout( "############################################################################");
            PH::print_stdout();

            if( $SLEEP_inarray )
                sleep(5);
        }

        /*
        //todo: is this needed?? swaschkut 20251104
        //this would be type=diff file1=start_config.xml file2=end_config.xml outputformatset=xyz_start_end.txt
        if( $this->outputformatset )
        {
            $arguments = array();
            $arguments[0] = "";
            $arguments[] = "file1=".$input;
            $arguments[] = "file2=".$out;
            $tmp_string_outputformatset = str_replace(".txt", "", $this->outputformatsetFile);
            $arguments[] = "outputformatset=".$tmp_string_outputformatset."_start_end.txt";

            if( $this->projectFolder !== null )
            {
                $string = "=".$this->projectFolder;
                $arguments[] = "projectfolder".$string;
            }

            $script = "diff";

            PH::resetCliArgs( $arguments);

            if( $comment !== null && !empty( $comment ) )
            {
                self::printCOMMENTS( $comment );
            }

            $tool = "pan-os-php type=".$script;
            PH::print_stdout();
            PH::print_stdout( PH::boldText( "[ ".$tool. " ".implode( " ", PH::$argv )." ]" ) );
            PH::print_stdout();

            $util = PH::callPANOSPHP( $script, PH::$argv, $argc, $PHP_FILE );

            PH::print_stdout();
            PH::print_stdout( "############################################################################");
            PH::print_stdout();
        }
        */

        // inmemory: the set commands of the last run of steps, the configuration into a stage file (copied to out= below)
        if( $this->inMemory && UTIL::$sharedConfig !== null )
        {
            $this->memorySetCommands();
            // report=: the page of the plug-in, while the configuration is still in memory
            if( $this->report !== null && UTIL::$sharedConfig['pan'] !== null )
            {
                $file = ( $this->projectFolder !== null ? $this->projectFolder."/" : "" ).$this->report[1];
                $set = array();
                foreach( array_keys( $this->setCommandFiles ) as $f )
                    $set[$f] = is_file( $f ) ? array_values( array_filter( array_map( 'rtrim', file( $f ) ), 'strlen' ) ) : array();
                PH::print_stdout( " - report: page '".$this->report[0]."' into ".$file );
                $html = call_user_func( self::$reportPages[$this->report[0]], array(
                    'input' => $input, 'output' => $finaloutput, 'projectfolder' => $this->projectFolder, 'file' => $file, 'options' => $this->reportOptions,
                    'playbook' => $details, 'commands' => $command_array, 'setcommands' => $set,
                    'statsBefore' => $this->reportStatsBefore === null ? array() : $this->reportStatsBefore, 'statsAfter' => self::memoryStatistics( $this->reportStats ),
                    'setfile' => $this->outputformatsetFile, 'pan' => UTIL::$sharedConfig['pan'], 'xmlDoc' => UTIL::$sharedConfig['xmlDoc'], 'configType' => $this->memConfigType, 'diagram' => dirname( __FILE__ ).'/../common/html/diagram' ) );
                if( !is_string( $html ) || $html === '' )
                    derr( "report: the page '".$this->report[0]."' returned nothing", null, FALSE );
                if( !is_dir( dirname( $file ) ) )
                    mkdir( dirname( $file ), 0755, TRUE );
                file_put_contents( $file, $html );
                unset( $html, $set );
            }
            $out = $stage_name.$out_counter.".xml";
            $stageFiles[$out] = TRUE;
            if( $finaloutput != null && $finaloutput !== "/dev/null" )
                $this->memorySave( $out );
            else
                UTIL::$sharedConfig = null;
        }

        // continue-on-error: the failed steps at the end and as JSON (next to the output, else in the project folder / here)
        if( $this->continueOnError )
        {
            PH::print_stdout();
            PH::print_stdout( PH::boldText( "PLAYBOOK FAILED STEPS: ".count( $failedSteps )." of ".$stepCount ) );
            foreach( $failedSteps as $f )
                PH::print_stdout( " - step ".$f['step'].": ".$f['command']." (exit code ".$f['exit'].")" );
            PH::print_stdout();
            if( isset( $output ) && $output !== null && $output !== "/dev/null" )
                $dir = dirname( $output );
            else
                $dir = $this->projectFolder !== null ? $this->projectFolder : ".";
            file_put_contents( $dir."/playbook-failed-steps.json", json_encode( array( 'steps' => $stepCount, 'failed' => $failedSteps ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
        }

        if( $finaloutput != null && $finaloutput !== "/dev/null" && !$this->isAPI )
        {
            //now save the latest out= from the foreach loop "$out" into "$output" file;
            PH::print_stdout("FINAL script task: the processed PAN-OS configuration are copy to file: ".$output);
            PH::print_stdout("please use this file: ".$output." and upload it to your device");
            PH::print_stdout();
            PH::print_stdout( "############################################################################");

            // 1. Get the directory path from the full output file path
            $dir = dirname($output);

            // 2. Check if the directory exists, if not, create it recursively
            if (!is_dir($dir))
            {
                // mkdir(path, permissions, recursive = true)
                // true allows the creation of nested directories (e.g., folder/subfolder)
                if (!mkdir($dir, 0755, true))
                    die("Failed to create directories...");
            }

            copy( $out, $output );
        }

        // outputformatscmjson= on a configuration that is not SCM (a Panorama, a firewall): nothing to write - said here,
        // not as an error after the whole run is done (a plug-in run names the file for every configuration)
        if( $this->outputformatscmjsonFile !== null && $finaloutput != null && $finaloutput !== "/dev/null" && !$this->isAPI && !self::isScmFile( $input ) )
        {
            PH::print_stdout();
            PH::print_stdout( " - outputformatscmjson: '".$input."' is not an SCM configuration - no SCM API requests are written (".$this->outputformatscmjsonFile.")" );
            $this->outputformatscmjsonFile = null;
        }
        if( $this->outputformatscmjsonFile !== null && $finaloutput != null && $finaloutput !== "/dev/null" && !$this->isAPI )
        {
            PH::print_stdout();
            PH::print_stdout( PH::boldText( "[ pan-os-php type=scm-changes file1=".$input." file2=".$output." out=".$this->outputformatscmjsonFile." ]" ) );
            PH::print_stdout();
            SCMCHANGES::generate( $input, $output, $this->outputformatscmjsonFile );
            PH::print_stdout( "send them with: pan-os-php type=scm-apply changes=".$this->outputformatscmjsonFile." tsg=TSG_ID [dry-run]" );
            PH::print_stdout();
            PH::print_stdout( "############################################################################");
        }


        if( isset($details['footer-comment']) && !empty($details['footer-comment']) )
        {
            self::printCOMMENTS( $details['footer-comment'] );
        }
    }

    /**
     * inmemory: the set commands of the steps since the copy $this->memBefore was taken - one comparison of that copy
     * with the configuration in memory, appended to their file (as UTIL does it for one step)
     */
    private function memorySetCommands()
    {
        $before = $this->memBefore;
        $file = $this->memSetFile;
        $this->memBefore = null;
        $this->memSetFile = FALSE;
        if( is_string( $file ) )
            $this->setCommandFiles[$file] = TRUE;
        if( $before === null || $file === FALSE || UTIL::$sharedConfig === null || UTIL::$sharedConfig['pan'] === null )
            return;
        $pan = UTIL::$sharedConfig['pan'];
        PH::print_stdout( " * inmemory: set commands of the steps".( $file !== null ? " into ".$file : "" )." - please wait for calculation" );
        $utilDiff = new DIFF( "custom", array(), array(), "" );
        $utilDiff->outputFormatSet = TRUE;
        $utilDiff->outputformatsetFile = $file;
        $utilDiff->pan = $pan;
        $utilDiff->configType = $this->memConfigType;
        if( $this->debugAPI )
            $utilDiff->debugAPI = TRUE;
        // as UTIL: the document itself when its first element is the configuration, else a copy of the configuration
        $doc = UTIL::$sharedConfig['xmlDoc'];
        $root = DH::firstChildElement( $doc );
        if( $root === FALSE || !$root->isSameNode( $pan->xmlroot ) )
        {
            $doc = new DOMDocument();
            $doc->appendChild( $doc->importNode( $pan->xmlroot, TRUE ) );
        }
        if( PH::$shadow_multivsys )
            $utilDiff->runDiff( $before, $doc, TRUE );
        else
            $utilDiff->runDiff( $before, $doc );
        $utilDiff->display_outputformatset();
        unset( $utilDiff, $before, $doc );
    }

    /** is the file an SCM configuration (its first element carries the attribute buckbeak, as SCMCHANGES asks for it) ? */
    private static function isScmFile( $file )
    {
        if( !is_string( $file ) || !is_file( $file ) )
            return FALSE;
        $reader = new XMLReader();
        if( !@$reader->open( $file ) )
            return FALSE;
        $scm = FALSE;
        while( @$reader->read() )
            if( $reader->nodeType === XMLReader::ELEMENT )
            {
                $scm = $reader->getAttribute( 'buckbeak' ) !== null;
                break;
            }
        $reader->close();
        return $scm;
    }

    /** the files of loadplugin= and PANOSPHP_LOADPLUGIN, as UTIL::loadplugin() loads them for a step */
    private static function loadPluginFiles()
    {
        $files = array();
        if( isset(PH::$args['loadplugin']) && is_string( PH::$args['loadplugin'] ) && PH::$args['loadplugin'] !== '' )
            $files[] = PH::$args['loadplugin'];
        foreach( explode( ',', (string)getenv( 'PANOSPHP_LOADPLUGIN' ) ) as $f )
            if( trim( $f ) !== '' )
                $files[] = trim( $f );
        foreach( $files as $f )
        {
            PH::print_stdout( " * loadPlugin was used. Now loading file: '".$f."'..." );
            $isPackage = strpos( $f, 'ppp://' ) === 0;
            if( $isPackage ? PluginPackage::content( $f ) === null : !is_file( $f ) )
                derr( "loadplugin: file '".$f."' not found".( $isPackage
                    ? " - the plug-in package is not mounted (PANOSPHP_PLUGIN_PACKAGES, and PANOSPHP_LICENSE with its feature)" : "" ), null, FALSE );
            require_once $f;
        }
    }

    /**
     * the statistic blocks of the configuration in memory, as type=securityprofile takes them for its pages
     * (display_bp_statistics(): the whole configuration; 'all': then, Panorama: shared and every device group; firewall: every vsys;
     * SCM: every folder and snippet)
     */
    private static function memoryStatistics( $which = 'full' )
    {
        if( $which === 'none' )
            return array();
        $all = $which === 'all';
        $pan = UTIL::$sharedConfig['pan'];
        $json = PH::$shadow_json;
        $tmp = PH::$JSON_TMP;
        PH::$shadow_json = TRUE;
        PH::$JSON_TMP = array();
        ob_start();
        try
        {
            if( $pan->isPanorama() )
            {
                $pan->display_bp_statistics( TRUE, "display" );
                if( $all )
                {
                    $pan->display_bp_shared_statistics( TRUE, "display" );
                    foreach( $pan->getDeviceGroups() as $dg )
                        $dg->display_bp_statistics( TRUE, "display" );
                }
            }
            elseif( $pan->isFirewall() )
            {
                $pan->display_bp_statistics( TRUE, "display" );
                if( $all )
                    foreach( $pan->getVirtualSystems() as $vsys )
                        $vsys->display_bp_statistics( TRUE, "display" );
            }
            elseif( ( method_exists( $pan, 'isBuckbeak' ) && $pan->isBuckbeak() ) || ( method_exists( $pan, 'isFawkes' ) && $pan->isFawkes() ) )
            {
                // Strata Cloud Manager, as type=securityprofile takes them (bp-stats): the whole tenant, then folders and snippets
                $pan->display_bp_statistics( TRUE, "display", FALSE, TRUE );
                if( $all )
                {
                    foreach( $pan->getContainers() as $container )
                        $container->display_bp_statistics( TRUE, "display", FALSE, TRUE );
                    foreach( $pan->getSnippets() as $snippet )
                        $snippet->display_bp_statistics( TRUE, "display", FALSE, TRUE );
                }
            }
        }
        finally
        {
            ob_end_clean();
            $blocks = array_values( PH::$JSON_TMP );
            PH::$JSON_TMP = $tmp;
            PH::$shadow_json = $json;
        }
        return $blocks;
    }

    /** inmemory: the configuration in memory into $file; the memory is free for a step that reads the file */
    private function memorySave( $file )
    {
        $dir = dirname( $file );
        if( !is_dir( $dir ) && !mkdir( $dir, 0755, TRUE ) )
            derr( "inmemory: not possible to create ".$dir, null, FALSE );
        $pan = UTIL::$sharedConfig['pan'];
        PH::print_stdout( " - inmemory: saving the configuration to ".$file );
        if( $pan !== null )
            $pan->save_to_file( $file, FALSE );
        else
            UTIL::$sharedConfig['xmlDoc']->save( $file );
        if( $pan !== null && method_exists( $pan, 'cleanupMemory' ) )
            $pan->cleanupMemory();
        UTIL::$sharedConfig = null;
        unset( $pan );
        PH::clearGlobalMemory( TRUE, $this->debugMemory );
    }

    function endOfScript()
    {
    }

    /**
     * Run a playbook step as a subprocess to achieve complete memory cleanup.
     * This spawns a new PHP process for the step, which guarantees all memory
     * is released when the subprocess exits.
     *
     * @param string $script The utility type (e.g., 'rule', 'address', 'device')
     * @param array $arguments The arguments array for the step
     * @param string $PHP_FILE The path to the pan-os-php.php entry point
     */
    function runStepAsSubprocess($script, $arguments, $argc, $PHP_FILE)
    {
        // $PHP_FILE points to PLAYBOOK__.php - we need pan-os-php.php instead
        $panOsPHPFile = dirname(dirname($PHP_FILE)) . '/pan-os-php.php';
        if( !file_exists($panOsPHPFile) )
        {
            // Fallback: try to find it relative to current file
            $panOsPHPFile = dirname(__DIR__) . '/pan-os-php.php';
        }

        // Build the command - redirect stderr to stdout for unified output
        $cmd = 'php ' . escapeshellarg($panOsPHPFile) . ' type=' . escapeshellarg($script);

        // Add all arguments
        foreach( $arguments as $arg )
        {
            if( !empty($arg) )
            {
                $cmd .= " " . escapeshellarg($arg);
            }
        }

        // Redirect stderr to stdout so we get all output in order
        $cmd .= ' 2>&1';

        if( $this->debugMemory )
        {
            PH::print_stdout(" - Running step as subprocess");
        }

        // Use passthru for real-time streaming output
        $returnCode = 0;
        passthru($cmd, $returnCode);

        if( $returnCode !== 0 )
        {
            PH::print_stdout(" ** WARNING: Subprocess exited with code $returnCode");
        }

        $this->display_container_memory_usage($currentContainerTotalMemory, $memMBtotal);

        return $returnCode;
    }


    function get_container_memory_usage(): ?int
    {
        // Path for cgroup v2 (Modern systems, Docker Desktop, newer Linux distros)
        $v2_path = '/sys/fs/cgroup/memory.current';

        // Path for cgroup v1 (Older systems)
        $v1_path = '/sys/fs/cgroup/memory/memory.usage_in_bytes';

        if (file_exists($v2_path)) {
            return (int)trim(file_get_contents($v2_path));
        } elseif (file_exists($v1_path)) {
            return (int)trim(file_get_contents($v1_path));
        }

        return null; // Could not determine
    }

    function display_container_memory_usage( &$currentContainerTotalMemory = 0, &$memMBtotal = 0 ): void
    {
        $currentScriptMemory = memory_get_usage(true);
        $memMB = number_format($currentScriptMemory / 1024 / 1024, 2);
        $currentContainerTotalMemory = $this->get_container_memory_usage();
        if( $currentContainerTotalMemory !== null )
            $memMBtotal = number_format($currentContainerTotalMemory / 1024 / 1024, 2);

        if( $this->debugMemory )
        {
            PH::print_stdout(" - currentScript-Memory=".$memMB." MB");
            if( $currentContainerTotalMemory !== null )
                PH::print_stdout(" - currentTotalContainer-Memory=".$memMBtotal." MB");
        }
    }

    /**
     * in= is an SCM configuration: scm-api:// / sase-api:// / scm-export://, or an XML file whose <config> carries the
     * buckbeak / fawkes attributes
     */
    public static function inputIsSCM( $input )
    {
        if( !is_string($input) || $input === "" )
            return FALSE;
        foreach( array( 'scm-api://', 'sase-api://', 'scm-export://' ) as $prefix )
            if( stripos($input, $prefix) !== FALSE )
                return TRUE;
        if( !is_file($input) )
            return FALSE;
        $fh = fopen($input, 'r');
        if( $fh === FALSE )
            return FALSE;
        $head = fread($fh, 4096);
        fclose($fh);
        return preg_match('/<config\b[^>]*\b(buckbeak|fawkes-config-version|fawkes-config)=/', $head) === 1;
    }

    /**
     * drop the steps of the other platform, apply the "scm" overrides on SCM; the keys "scm" and "platform" are never
     * passed to the utilities
     */
    public static function platformCommands( $commands, $isSCM )
    {
        $ret = array();
        foreach( $commands as $command )
        {
            if( isset($command['platform']) )
            {
                $platform = strtolower($command['platform']);
                unset($command['platform']);
                if( ($platform == 'scm') !== $isSCM )
                    continue;
            }
            if( array_key_exists('scm', $command) )
            {
                $scm = $command['scm'];
                unset($command['scm']);
                if( $isSCM )
                {
                    if( $scm === FALSE )
                        continue;
                    if( is_array($scm) )
                        foreach( $scm as $k => $v )
                        {
                            if( $v === null || $v === FALSE )
                                unset($command[$k]);
                            else
                                $command[$k] = $v;
                        }
                }
            }
            $ret[] = $command;
        }
        return $ret;
    }

    function printCOMMENTS( $string )
    {
        PH::print_stdout();

        $array = explode( "/n", $string );
        foreach( $array as $line )
            PH::print_stdout($line );

        PH::print_stdout();
    }

    public function display_error_usage_exit($msg)
    {
        if( PH::$shadow_json )
            PH::$JSON_OUT['error'] = $msg;
        else
            fwrite(STDERR, PH::boldText("\n**ERROR** ") . $msg . "\n\n");
        $this->display_usage_and_exit(TRUE);
    }

    public function display_usage_and_exit($shortMessage = FALSE)
    {
        if( $this->usageMsg == "" )
            $this->usageMessage();
        else
        {
            PH::print_stdout( $this->usageMsg );
            PH::$JSON_TMP['usage'] = $this->usageMsg;
        }

        PH::print_stdout();
        PH::print_stdout();

        if( !$shortMessage )
        {
            PH::print_stdout( PH::boldText("\nListing available arguments") );
            PH::print_stdout();
            PH::print_stdout();

            ksort($this->supportedArguments);
            foreach( $this->supportedArguments as &$arg )
            {

                PH::$JSON_TMP['arguments'][$arg['niceName']]['name'] = $arg['niceName'];

                $tmp_text = PH::boldText($arg['niceName']);
                if( isset($arg['argDesc']) )
                {
                    $tmp_text .= '=' . $arg['argDesc'] ;
                    PH::$JSON_TMP['arguments'][$arg['niceName']]['argdescription'] = $arg['argDesc'];
                }

                //."=";
                PH::print_stdout( " - " .$tmp_text );
                PH::$JSON_TMP['arguments'][$arg['niceName']]['example'] = $tmp_text;



                if( isset($arg['shortHelp']) )
                {
                    PH::print_stdout( "     " . $arg['shortHelp'] );
                    PH::$JSON_TMP['arguments'][$arg['niceName']]['shorthelp'] = $arg['shortHelp'];
                }


                PH::print_stdout();
            }

            PH::print_stdout( PH::$JSON_TMP, false, 'help' );
            PH::$JSON_TMP = array();


            PH::print_stdout();

        }

        if( PH::$shadow_json )
        {
            PH::$JSON_OUT['log'] = PH::$JSON_OUTlog;
            print json_encode( PH::$JSON_OUT, JSON_PRETTY_PRINT );
            #print json_encode( PH::$JSON_OUT, JSON_PRETTY_PRINT|JSON_FORCE_OBJECT );
        }
        exit(1);
    }

    public function usageMessage()
    {
        $string = PH::boldText("USAGE: ") . "php " . $this->PHP_FILE . " in=inputfile.xml out=outputfile.xml location=any|shared|sub " .
            "json=PLAYBOOK.json projectfolder=DIRECTORY\n";


        PH::print_stdout( $string );
        PH::$JSON_TMP['usage'] = $string;
    }
}