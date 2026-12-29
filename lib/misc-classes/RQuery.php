<?php

/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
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

class RQuery
{
    /**
     * @var null|string
     */
    public $expression = null;

    /**
     * @var RQuery[]
     */
    public $subQueries = array();

    /**
     * @var string[]
     */
    public $subQueriesOperators = array();

    static public $defaultFilters = array();

    /** @var array<string,bool> the warnings about deprecated filters that were shown */
    static private $deprecatedShown = array();

    /**
     * Registers one filter definition for several object types (see filters/filters-Common.php).
     * @param string[] $types  object types, e.g. 'address', 'service', 'tag'
     */
    static public function registerFilter( array $types, string $field, string $operator, array $definition )
    {
        foreach( $types as $type )
            self::$defaultFilters[$type][$field]['operators'][$operator] = $definition;
    }

    /** the name filters every object type has (filters-Common.php, completeNameFilters) */
    const NAME_OPERATORS = array( 'eq', 'eq.nocase', 'contains', 'contains.nocase', 'regex', 'is.in.file' );

    /**
     * every object type gets the name filters of NAME_OPERATORS: a type without its own definition of an operator gets
     * the common one (the definition of type 'tag' in filters-Common.php - it only uses $object->name()). A definition of
     * the type itself (e.g. name regex of rule / address / service) stays. Called once after all filter files are loaded,
     * so a new object type has them without being added to the lists of filters-Common.php.
     */
    static public function completeNameFilters()
    {
        if( !isset(self::$defaultFilters['tag']['name']['operators']) )
            return;
        $common = self::$defaultFilters['tag']['name']['operators'];
        // a test of each added filter (test_filters.php): on the input of the name eq of the type
        $tests = array( 'eq' => '(%PROP% does-not-exist)', 'eq.nocase' => '(%PROP% DOES-NOT-EXIST)', 'contains' => '(%PROP% e)',
            'contains.nocase' => '(%PROP% E)', 'regex' => '(%PROP% /./)' );
        foreach( array_keys(self::$defaultFilters) as $type )
        {
            $input = self::$defaultFilters[$type]['name']['operators']['eq']['ci']['input'] ?? null;
            foreach( self::NAME_OPERATORS as $op )
            {
                if( isset(self::$defaultFilters[$type]['name']['operators'][$op]) || !isset($common[$op]) )
                    continue;
                $def = $common[$op];
                unset($def['ci']);
                if( $input !== null && isset($tests[$op]) )
                    $def['ci'] = array( 'fString' => $tests[$op], 'input' => $input );
                self::$defaultFilters[$type]['name']['operators'][$op] = $def;
            }
        }
    }

    static public $commonFilters = array();

    static public $mathOps = array('>' => '>', '<' => '<', '=' => '==', '==' => '==', '!=' => '!=', '<=' => '<=', '>=' => '>=');

    public $objectType = null;

    /** @var null|string filter argument */
    public $argument = null;


    /** @var null|string[] */
    public $argumentList = null;

    /** @var array pointer to the operator descriptor */
    public $refOperator;

    /** @var string operator of this rquery */
    public $operator;

    /** @var  string field to which this Rquery applies */
    public $field;

    public $isAPI = FALSE;


    public $inverted = FALSE;

    public $level = 0;

    public $text = '';

    public $padded;
    public $contextObject;

    public function __construct($objectType, $level = 0, $isAPI = false)
    {
        $this->level = $level;
        $this->padded = str_pad('', ($this->level + 1) * 2, ' ');

        $objectType = strtolower($objectType);

        $this->objectType = $objectType;

        if( $this->objectType == 'service' )
            $this->contextObject = new ServiceRQueryContext($this);
        elseif( $this->objectType == 'address' )
            $this->contextObject = new AddressRQueryContext($this);
        elseif( $this->objectType == 'rule' )
            $this->contextObject = new RuleRQueryContext($this);
        elseif( $this->objectType == 'tag' )
            $this->contextObject = new TagRQueryContext($this);
        elseif( $this->objectType == 'zone' )
            $this->contextObject = new ZoneRQueryContext($this);
        elseif( $this->objectType == 'securityprofile' )
            $this->contextObject = new SecurityProfileRQueryContext($this);
        elseif( $this->objectType == 'securityprofilegroup' )
            $this->contextObject = new SecurityProfileGroupRQueryContext($this);
        elseif( $this->objectType == 'schedule' )
            $this->contextObject = new ScheduleRQueryContext($this);
        elseif( $this->objectType == 'variable' )
            $this->contextObject = new VariableRQueryContext($this);
        elseif( $this->objectType == 'edl' )
            $this->contextObject = new EDLRQueryContext($this);
        elseif( $this->objectType == 'region' )
            $this->contextObject = new RegionRQueryContext($this);
        elseif( $this->objectType == 'application' )
            $this->contextObject = new ApplicationRQueryContext($this);
        elseif( $this->objectType == 'device' )
            $this->contextObject = new DeviceRQueryContext($this);
        elseif( $this->objectType == 'threat' )
            $this->contextObject = new ThreatRQueryContext($this);
        elseif( $this->objectType == 'interface' )
            $this->contextObject = new InterfaceRQueryContext($this);
        elseif( $this->objectType == 'routing' )
            $this->contextObject = new RoutingRQueryContext($this);
        elseif( $this->objectType == 'dhcp' )
            $this->contextObject = new DHCPRQueryContext($this);
        elseif( $this->objectType == 'virtualwire' )
            $this->contextObject = new VirtualWireRQueryContext($this);
        elseif( $this->objectType == 'certificate' )
            $this->contextObject = new CertificateRQueryContext($this);
        elseif( $this->objectType == 'certificate-profile' )
            $this->contextObject = new CertificateProfileRQueryContext($this);
        elseif( $this->objectType == 'static-route' )
            $this->contextObject = new StaticRouteRQueryContext($this);
        elseif( $this->objectType == 'threat-rule' )
            $this->contextObject = new ThreatRuleRQueryContext($this);
        elseif( $this->objectType == 'dns-rule' )
            $this->contextObject = new DNSRuleRQueryContext($this);
        elseif( $this->objectType == 'gp-gateway' )
            $this->contextObject = new GPGatewayRQueryContext($this);
        elseif( $this->objectType == 'gp-portal' )
            $this->contextObject = new GPPortalRQueryContext($this);

        elseif( $this->objectType == 'ike-profile' )
            $this->contextObject = new IKEprofileRQueryContext($this);
        elseif( $this->objectType == 'ike-gateway' )
            $this->contextObject = new IKEgatewayRQueryContext($this);
        elseif( $this->objectType == 'ipsec-profile' )
            $this->contextObject = new IPSECprofileRQueryContext($this);
        elseif( $this->objectType == 'ipsec-tunnel' )
            $this->contextObject = new IPSECtunnelRQueryContext($this);
        elseif( $this->objectType == 'gre-tunnel' )
            $this->contextObject = new GREtunnelRQueryContext($this);
        elseif( $this->objectType == 'gpgateway-tunnel' )
            $this->contextObject = new GPGatewaytunnelRQueryContext($this);
        elseif( $this->objectType == 'zone-protection-profile' )
            $this->contextObject = new ZoneProtectionProfileRQueryContext($this);
        elseif( $this->objectType == 'interface-management-profile' )
            $this->contextObject = new InterfaceManagementProfileRQueryContext($this);
        elseif( $this->objectType == 'log-profile' )
            $this->contextObject = new LogProfileRQueryContext($this);
        elseif( $this->objectType == 'profile' )
            $this->contextObject = new ProfileRQueryContext($this);

        else
            derr("unsupported object type '$objectType'");

        if( $isAPI )
            $this->contextObject->isAPI = TRUE;

    }

    /**
     * @param $queryContext Object|string[]
     * @return bool
     */
    public function matchSingleObject($queryContext)
    {
        $objectFind = null;

        if( is_array($queryContext) )
        {
            if( !isset($queryContext['object']) )
                derr('no object provided');

            $object = $queryContext['object'];
            $nestedQueries = &$queryContext['nestedQueries'];
        }
        else
        {
            /** @var string[] $nestedQueries */
            $nestedQueries = array();
            /** @var SecurityRule|Address|AddressGroup|Service|ServiceGroup $object */
            $object = $queryContext;
            $queryContext = array('object' => $object, 'nestedQueries' => $nestedQueries);
        }

        if( count($this->subQueries) == 0 )
        {
            // PH::print_stdout( $this->padded."about to eval" );
            if( isset($this->refOperator['Function']) )
            {
                #PH::print_stdout("1");
                $boolReturn = $this->contextObject->execute($object, $nestedQueries);
                if( $boolReturn === null )
                    if( $this->level == 0 )
                        return FALSE;
                    else
                        return null;

                if( $this->inverted )
                    return !$boolReturn;
                return $boolReturn;
            }
            else
            {
                // a filter is a function ( 'eval' / 'argObjectFinder' as closure ): nothing is evaluated as text
                $evalFunction = isset($this->refOperator['eval']) ? $this->refOperator['eval'] : null;
                if( !($evalFunction instanceof Closure) )
                    derr("filter '" . $this->field . ' ' . $this->operator . "': 'eval' has to be a function - a filter written as text ( '... !operator! !value!' ) is not supported any more", null, FALSE);

                $boolReturn = FALSE;
                if( $this->refOperator['arg'] == TRUE )
                {
                    if( isset($this->refOperator['argObjectFinder']) )
                    {
                        $finderFunction = $this->refOperator['argObjectFinder'];
                        if( !($finderFunction instanceof Closure) )
                            derr("filter '" . $this->field . ' ' . $this->operator . "': 'argObjectFinder' has to be a function - written as text it is not supported any more", null, FALSE);

                        $objectFind = $finderFunction($object, $this->argument);
                        // FALSE: the filter is not for this object; null: no object of that name in the location
                        // or above it ( a typo, or try a REGEX based filter instead )
                        if( $objectFind === FALSE || $objectFind === null )
                            return FALSE;

                        $boolReturn = $evalFunction($object, $nestedQueries, $objectFind);
                    }
                    elseif( isset(self::$mathOps[$this->operator]) )
                    {
                        // a math operator ( > < = != >= <= ) takes a number
                        if( !is_numeric($this->argument) )
                            derr("filter '" . $this->field . ' ' . $this->operator . "': the value has to be a number", null, FALSE);

                        $boolReturn = $evalFunction($object, $nestedQueries, $this->argument + 0, $this->operator);
                    }
                    elseif( $this->argumentList !== null )
                        $boolReturn = $evalFunction($object, $nestedQueries, $this->argumentList);
                    else
                        $boolReturn = $evalFunction($object, $nestedQueries, $this->argument);
                }
                else
                    $boolReturn = $evalFunction($object, $nestedQueries, null);

                if( $boolReturn === null )
                    if( $this->level == 0 )
                        return FALSE;
                    else return null;

                if( $this->inverted )
                    return !$boolReturn;
                return $boolReturn;
            }
        }


        $queries = $this->subQueries;
        $operators = $this->subQueriesOperators;

        if( count($queries) == 1 )
        {
            $result = $queries[0]->matchSingleObject($queryContext);

            if( $result === null )
                if( $this->level = 0 )
                    return FALSE;
                else
                    return null;

            if( $this->inverted )
                return !$result;
            return $result;
        }

        $results = array();

        foreach( $queries as $query )
        {
            $results[] = $query->matchSingleObject($queryContext);
        }
        //print_r($results);


        $hasAnd = TRUE;

        // processing AND operators
        while( $hasAnd )
        {
            $hasAnd = FALSE;
            $Rkeys = array_keys($results);
            $Rcount = count($results);
            $Okeys = array_keys($operators);
            $Ocount = count($operators);

            for( $i = 0; $i < $Ocount; $i++ )
            {
                if( $operators[$Okeys[$i]] == 'and' )
                {
                    $hasAnd = TRUE;

                    if( $results[$Rkeys[$i]] === null || $results[$Rkeys[$i + 1]] === null )
                        $results[$Rkeys[$i]] = null;
                    else
                        $results[$Rkeys[$i]] = $results[$Rkeys[$i]] && $results[$Rkeys[$i + 1]];

                    unset($operators[$Okeys[$i]]);
                    unset($results[$Rkeys[$i + 1]]);

                    break;
                }
            }
        }

        // Processing OR conditions
        foreach( $results as $res )
        {
            if( $res === TRUE )
            {
                if( $this->inverted )
                    return FALSE;
                return TRUE;
            }
        }
        foreach( $results as $res )
        {
            if( $res === FALSE )
            {
                if( $this->inverted )
                    return TRUE;
                return FALSE;
            }
        }

        if( $this->level == 0 )
            return FALSE;

        return null;

    }


    /**
     * @param string $text
     * @param string $errorMessage
     * @return bool|int FALSE if an error occured (see $errorMessage content)
     */
    public function parseFromString($text, &$errorMessage)
    {
        $debug = false;
        $this->text = $text;

        $supportedFilters = &self::$defaultFilters[$this->objectType];

        $len = strlen($text);

        $start = 0;
        $previousClose = 0;
        $end = $len - 1;

        $findOpen = strpos($text, '(', $start);
        $findClose = strpos($text, ')', $start);

        if( $debug )
            PH::print_stdout( $this->padded."Parsing \"$text\"" );

        while( $findOpen !== FALSE && ($findClose > $findOpen) )
        {

            $newQuery = new RQuery($this->objectType, $this->level + 1);
            $this->subQueries[] = $newQuery;

            $res = $newQuery->parseFromString(substr($text, $findOpen + 1), $errorMessage);

            if( $res === FALSE )
                return FALSE;

            if( $findOpen != 0 && $text[$findOpen - 1] == '!' )
                $newQuery->inverted = TRUE;

            if( count($this->subQueries) > 1 )
            {
                if( $newQuery->inverted )
                    $operator = substr($text, $previousClose + 1, $findOpen - $previousClose - 2);
                else
                    $operator = substr($text, $previousClose + 1, $findOpen - $previousClose - 1);

                $operator = self::extractOperatorFromString($operator, $errorMessage);
                if( $operator === FALSE )
                    return FALSE;

                $this->subQueriesOperators[] = $operator;

                if( $debug )
                    PH::print_stdout( $this->padded."raw operator found: '$operator'" );
            }


            $previousClose = $findOpen + $res;
            if( $debug )
                PH::print_stdout( $this->padded.'remains to be parsed after subQ extracted: '.substr($text,$previousClose+1) );

            $start = $findOpen + $res + 1;
            $findOpen = strpos($text, '(', $start);
            $findClose = strpos($text, ')', $start);
        }

        if( $this->level != 0 )
        {
            $findClose = strpos($text, ')', $previousClose + 1);
            if( $findClose === FALSE )
            {
                $errorMessage = 'cannot find closing )';
                if( $debug )
                    PH::print_stdout( $this->padded."test" );
                return FALSE;
            }
            elseif( count($this->subQueries) == 0 )
            {
                $this->text = substr($text, 0, $findClose);

                if( !$this->extractWordsFromText($this->text, $supportedFilters, $errorMessage) )
                    return FALSE;

                // once per run, also when the filter names the operator several times
                if( isset($this->refOperator['deprecated']) && !isset(self::$deprecatedShown[$this->refOperator['deprecated']]) )
                {
                    self::$deprecatedShown[$this->refOperator['deprecated']] = TRUE;
                    $msg = PH::boldText("\n* ** WARNING ** * ");
                    $msg .= $this->refOperator['deprecated'] . "\n\n";
                    fwrite(STDERR, $msg);
                }

                return $findClose + 1;
            }
            return $findClose + 1;
        }

        // here we are at top level
        if( count($this->subQueries) == 0 )
        {
            if( $debug )
                PH::print_stdout( $this->padded."No subquery found, this is an expression: $text" );
            $this->text = $text;
            if( !$this->extractWordsFromText($this->text, $supportedFilters, $errorMessage) )
            {
                return FALSE;
            }
        }
        else
        {
            if( $debug )
                PH::print_stdout( $this->padded . "Sub-queries found" );
            $this->text = $text;
        }

        return 1;
    }

    private function extractWordsFromText($text, &$supportedOperations, &$errorMessage)
    {
        $text = trim($text);

        $pos = strpos($text, ' ');

        if( $pos === FALSE )
            $pos = strlen($text);

        $this->field = strtolower(substr($text, 0, $pos));

        if( strlen($this->field) < 1 || !isset($supportedOperations[$this->field]) )
        {
            $errorMessage = "unsupported field name '" . $this->field . "' in expression '$text'";
            //derr();
            return FALSE;
        }

        $subtext = substr($text, $pos + 1);
        $pos = strpos($subtext, ' ');

        if( $pos === FALSE )
            $pos = strlen($subtext);


        $this->operator = strtolower(substr($subtext, 0, $pos));


        $isMathOp = FALSE;

        if( isset(self::$mathOps[$this->operator]) )
        {
            $isMathOp = TRUE;
        }

        if( strlen($this->field) < 1 ||
            !(isset($supportedOperations[$this->field]['operators'][$this->operator]) ||
                ($isMathOp && isset($supportedOperations[$this->field]['operators']['>,<,=,!']))) )
        {
            $errorMessage = "unsupported operator name '" . $this->operator . "' in expression '$text'";
            return FALSE;
        }

        if( $isMathOp )
            $this->refOperator = &$supportedOperations[$this->field]['operators']['>,<,=,!'];
        else
            $this->refOperator = &$supportedOperations[$this->field]['operators'][$this->operator];

        $subtext = substr($subtext, $pos + 1);

        if( (!isset($this->refOperator['arg']) || $this->refOperator['arg'] === FALSE) && strlen(trim($subtext)) != 0 )
        {
            $errorMessage = "this field/operator does not support argument in expression '$text'";
            return FALSE;
        }


        if( !isset($this->refOperator['arg']) || $this->refOperator['arg'] === FALSE )
            return TRUE;


        $subtext = trim($subtext);

        if( strlen($subtext) < 1 )
        {
            $errorMessage = "missing arguments in expression '$text'";
            return FALSE;
        }

        $this->argument = $subtext;

        // a regular expression that does not compile is said here, when the filter is read ( before: the PHP warning of
        // preg_match() at the first object )
        if( $this->operator === 'regex' || substr($this->operator, -6) === '.regex' )
        {
            set_error_handler(function() { return TRUE; });
            $compiles = preg_match($subtext, '') !== FALSE;
            restore_error_handler();
            if( !$compiles && strpos($subtext, '$$') === FALSE && strpos($subtext, '%') === FALSE )
            {
                $errorMessage = "'" . $subtext . "' is no valid regular expression ( give it with delimiters: /text/ ) in expression '$text'";
                return FALSE;
            }
        }

        // 'eval' filters with a math operator ( refcount > 1 ): the value has to be a number - said here, when the
        // filter is read, and not for every object
        if( $isMathOp && isset($this->refOperator['eval']) && !isset($this->refOperator['argObjectFinder']) && !is_numeric($subtext) )
        {
            $errorMessage = "the value of '" . $this->field . ' ' . $this->operator . "' has to be a number in expression '$text'";
            return FALSE;
        }

        if( isset($this->refOperator['argType']) && $this->refOperator['argType'] == 'commaSeparatedList' )
        {
            $this->argumentList = explode(',', $subtext);
            if( count($this->argumentList) == 0 )
            {
                $errorMessage = 'expected a list but got an empty string instead';
                return FALSE;
            }
            elseif( count($this->argumentList) == 1 )
            {
                //
                // if the list is only 1 argument long, may be it's a an alias to a text file

                $this->argumentList[0] = trim($this->argumentList[0]);

                if( strlen($this->argumentList[0]) < 1 )
                {
                    $errorMessage = 'expected a list but got an empty string instead';
                    return FALSE;
                }

                // Yes it's an alias !
                if( $this->argumentList[0][0] == '@' )
                {
                    $fileContent = file_get_contents(substr($this->argumentList[0], 1));
                    $this->argumentList = explode("\n", $fileContent);
                    foreach( $this->argumentList as $itemIndex => &$listItem )
                    {
                        $listItem = trim($listItem);
                        if( strlen($listItem) < 1 )
                            unset($this->argumentList[$itemIndex]);
                    }
                }
            }
            else
            {
                foreach( $this->argumentList as &$listItem )
                {
                    $listItem = trim($listItem);
                }
            }
        }

        return TRUE;

    }

    /**
     * left <operator> right for an 'eval' filter with a math operator ( > < = == != >= <= ): the comparison PHP does
     * for the two values - left is what the object has ( a number, or a text like a port list ), right the number of
     * the filter.
     */
    static public function compare($left, string $operator, $right): bool
    {
        if( !isset(self::$mathOps[$operator]) )
            derr("unsupported math operator '" . $operator . "'", null, FALSE);
        if( !is_int($right) && !is_float($right) )
        {
            if( !is_numeric($right) )
                derr("filter with operator '" . $operator . "': the value has to be a number", null, FALSE);
            $right = $right + 0;
        }

        switch( self::$mathOps[$operator] )
        {
            case '>':
                return $left > $right;
            case '<':
                return $left < $right;
            case '==':
                return $left == $right;
            case '!=':
                return $left != $right;
            case '<=':
                return $left <= $right;
            case '>=':
                return $left >= $right;
        }
        return FALSE;
    }

    /**
     * left <operator> right for the math operators of a filter ( > < = == != >= <= ), without eval. left is the
     * number of the object, right the value of the filter.
     */
    static public function mathCompare($left, string $operator, $right): bool
    {
        if( !isset(self::$mathOps[$operator]) )
            derr("unsupported math operator '" . $operator . "'", null, FALSE);
        if( is_bool($left) )
            $left = (int)$left;
        if( is_bool($right) )
            $right = (int)$right;
        if( is_string($left) )
            $left = trim($left);
        if( is_string($right) )
            $right = trim($right);
        // right: the value of the filter; left: what the object has ( nothing to compare: no match )
        if( !is_numeric($right) )
            derr("filter with operator '" . $operator . "': the value has to be a number", null, FALSE);
        if( !is_numeric($left) )
            return FALSE;
        $left = $left + 0;
        $right = $right + 0;

        switch( self::$mathOps[$operator] )
        {
            case '>':
                return $left > $right;
            case '<':
                return $left < $right;
            case '==':
                return $left == $right;
            case '!=':
                return $left != $right;
            case '<=':
                return $left <= $right;
            case '>=':
                return $left >= $right;
        }
        return FALSE;
    }

    static private function extractOperatorFromString($text, &$errorMessage)
    {
        $text = trim($text);

        if( count(explode(' ', $text)) != 1 )
        {
            $errorMessage = "unsupported operator: '$text'. Supported is: or,and,&&,||";
            return FALSE;
        }

        $text = strtolower($text);

        if( $text == 'or' || $text == '||' )
            return 'or';

        if( $text == 'and' || $text == '&&' )
            return 'and';

        $errorMessage = "unsupported operator: '$text'. Supported is: or,and,&&,||";
        return FALSE;

    }


    public function display($indentLevel = 0)
    {
        if( $indentLevel == 0 )
            PH::print_stdout( $this->sanitizedString() );
        else
            PH::print_stdout( str_pad($this->sanitizedString(), $indentLevel) );
    }

    public function sanitizedString()
    {
        $retString = '';

        if( $this->inverted )
            $retString .= '!';

        if( $this->level != 0 )
            $retString .= '(';

        $loop = 0;

        if( count($this->subQueries) > 0 )
        {
            $first = TRUE;
            foreach( $this->subQueries as $query )
            {
                if( $loop > 0 )
                    $retString .= ' ' . $this->subQueriesOperators[$loop - 1] . ' ';

                $retString .= $query->sanitizedString();
                $loop++;
            }
        }
        else
        {
            if( isset($this->argument) )
                $retString .= $this->field . ' ' . $this->operator . ' ' . $this->argument;
            else
                $retString .= $this->field . ' ' . $this->operator;
        }

        if( $this->level != 0 )
            $retString .= ")";

        return $retString;
    }

    public function toString()
    {
        return 'RQuery::' . $this->text;
    }
}


require_once 'filters/filters-Common.php';
require_once 'filters/filters-Rule.php';
require_once 'filters/filters-Address.php';
require_once 'filters/filters-Service.php';
require_once 'filters/filters-Tag.php';
require_once 'filters/filters-Zone.php';
require_once 'filters/filters-Application.php';
require_once 'filters/filters-Threat.php';
require_once 'filters/filters-Interface.php';
require_once 'filters/filters-Routing.php';
require_once 'filters/filters-VirtualWire.php';
require_once 'filters/filters-SecurityProfile.php';
require_once 'filters/filters-SecurityProfileGroup.php';
require_once 'filters/filters-Schedule.php';
require_once 'filters/filters-Variable.php';
require_once 'filters/filters-EDL.php';
require_once 'filters/filters-Device.php';
require_once 'filters/filters-DHCP.php';
require_once 'filters/filters-Certificate.php';
require_once 'filters/filters-CertificateProfile.php';
require_once 'filters/filters-Static-Route.php';
require_once 'filters/filters-ThreatRule.php';
require_once 'filters/filters-DNSRule.php';
require_once 'filters/filters-GPGateway.php';
require_once 'filters/filters-GPGatewaytunnel.php';
require_once 'filters/filters-GPPortal.php';

require_once 'filters/filters-IKEgateway.php';
require_once 'filters/filters-IKEprofile.php';
require_once 'filters/filters-IPSECprofile.php';
require_once 'filters/filters-IPSECtunnel.php';
require_once 'filters/filters-GREtunnel.php';

require_once 'filters/filters-ZoneProtectionProfile.php';
require_once 'filters/filters-InterfaceManagementProfile.php';
require_once 'filters/filters-LogProfile.php';
require_once 'filters/filters-Region.php';

require_once 'filters/filters-Profile.php';

// every object type: the name filters eq, eq.nocase, contains, contains.nocase, regex, is.in.file
RQuery::completeNameFilters();


