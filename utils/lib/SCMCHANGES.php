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

/**
 * type=scm-changes
 *
 * Compares an SCM configuration as downloaded by pan-os-php (file1) with the same configuration after
 * pan-os-php changed it (file2) and writes one SCM API request per added, changed or deleted object
 * into a JSON file. type=scm-apply sends that file to Strata Cloud Manager.
 */
class SCMCHANGES extends UTIL
{
    public $file1 = null;
    public $file2 = null;
    public $outFile = null;
    public $schemaFile = null;

    public function utilStart()
    {
        $this->usageMsg = PH::boldText('USAGE: ') . "\n" .
            "  - php " . basename(__FILE__) . " type=scm-changes file1=ORIGINAL_SCM.xml file2=CHANGED_SCM.xml out=changes.json\n" .
            "\n" .
            "  file1   configuration as downloaded with in=scm-api://TSG_ID out=ORIGINAL_SCM.xml\n" .
            "  file2   the same configuration after pan-os-php changed it (e.g. a playbook with out=CHANGED_SCM.xml)\n" .
            "  out     JSON file with one SCM API request per changed object; without out= it is printed\n" .
            "  schema  optional, SCM schema file (default lib/resources/scm/scm-ngfw-config-schema.json)\n" .
            "\n" .
            "  send it with: pan-os-php type=scm-apply changes=changes.json tsg=TSG_ID [dry-run]\n";

        PH::processCliArgs();

        if( isset(PH::$args['help']) )
        {
            PH::print_stdout($this->usageMsg);
            exit(0);
        }

        $this->main();
    }

    public function supportedArguments()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['file1'] = array('niceName' => 'file1', 'shortHelp' => 'SCM configuration as downloaded (XML)', 'argDesc' => '[filename]');
        $this->supportedArguments['file2'] = array('niceName' => 'file2', 'shortHelp' => 'the same SCM configuration after the changes (XML)', 'argDesc' => '[filename]');
        $this->supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'JSON file for the SCM API requests', 'argDesc' => '[filename]');
        $this->supportedArguments['schema'] = array('niceName' => 'schema', 'shortHelp' => 'SCM schema file', 'argDesc' => '[filename]');
        $this->supportedArguments['projectfolder'] = array('niceName' => 'projectfolder', 'shortHelp' => 'folder for the output file', 'argDesc' => '[folder]');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
    }

    public function main()
    {
        if( !isset(PH::$args['file1']) || !isset(PH::$args['file2']) )
            $this->display_error_usage_exit('"file1" and "file2" are required');

        $this->file1 = PH::$args['file1'];
        $this->file2 = PH::$args['file2'];
        if( isset(PH::$args['out']) )
            $this->outFile = PH::$args['out'];
        if( isset(PH::$args['schema']) )
            $this->schemaFile = PH::$args['schema'];

        if( isset(PH::$args['projectfolder']) && $this->outFile !== null )
        {
            $this->projectFolder = PH::$args['projectfolder'];
            if( !file_exists($this->projectFolder) )
                mkdir($this->projectFolder, 0777, TRUE);
            if( strpos($this->outFile, $this->projectFolder) === FALSE )
                $this->outFile = $this->projectFolder . "/" . $this->outFile;
        }

        $json = self::generate($this->file1, $this->file2, $this->outFile, $this->schemaFile);

        if( $this->outFile === null )
            PH::print_stdout($json);
    }

    /**
     * Also used by the playbook (argument outputformatscmjson=).
     * @return string the JSON document
     */
    static public function generate($file1, $file2, $outFile = null, $schemaFile = null)
    {
        $docs = array();
        $sides = array();
        foreach( array($file1, $file2) as $file )
        {
            if( !file_exists($file) )
                derr("file '" . $file . "' not found", null, FALSE);
            $doc = new DOMDocument();
            if( !$doc->load($file, XML_PARSE_BIG_LINES) )
                derr("error while reading xml file '" . $file . "'", null, FALSE);
            if( !$doc->documentElement->hasAttribute('buckbeak') )
                derr("'" . $file . "' is not an SCM configuration (in=scm-api://)", null, FALSE);
            // the sections of security profiles the public API does not have (SCMCommon::INTERNAL_GAPS) are taken out:
            // the public requests are made without them, their change is the 'internal' part of the request
            $stripped = tempnam(sys_get_temp_dir(), "scm-changes-") . ".xml";
            $sides[] = SCMInternalProfile::sides($file, $stripped);
            $doc = new DOMDocument();
            $doc->load($stripped, XML_PARSE_BIG_LINES);
            @unlink($stripped);
            @unlink(substr($stripped, 0, -4));
            self::removeFormerBaseRules($doc);
            $docs[] = $doc;
        }

        self::removeFormerBaseLogProfile( $docs[0], $docs[1] );

        $gen = new SCMChangeGenerator($schemaFile);
        $gen->file1 = $file1;
        $gen->file2 = $file2;
        $gen->run($docs[0], $docs[1]);
        $result = self::withInternal($gen->result(), $sides[0], $sides[1]);
        $json = json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";

        $s = $result['summary'];
        PH::print_stdout(" * SCM API requests: POST " . $s['POST'] . ", PUT " . $s['PUT'] . ", DELETE " . $s['DELETE'] . " (to review: " . $s['review'] . ")"
            . ( $s['internal'] > 0 ? "; with sections for the internal UI API: " . $s['internal'] . " (of them without a public request: " . $s['INTERNAL'] . ")" : "" ));
        foreach( $result['warnings'] as $w )
            PH::print_stdout("   - WARNING: " . $w);
        foreach( $result['requests'] as $r )
            if( $r['review'] )
                PH::print_stdout("   - REVIEW request " . $r['seq'] . " " . $r['method'] . " " . $r['object']['resource'] . " '" . $r['object']['name'] . "': " . implode(" | ", $r['warnings']));

        if( $outFile !== null )
        {
            file_put_contents($outFile, $json);
            PH::print_stdout(" * SCM API requests are stored in FILE: " . $outFile);
        }

        return $json;
    }

    /**
     * The base configuration (utils/develop/buckbeak_baseconfig.xml) had three rules until 2026-12-28 that no tenant
     * holds. A file saved before has them, the other side does not any more: no change of the tenant, no request.
     * Only an unchanged one: a rule of the tenant (uuid) or an edited rule stays.
     */
    private static function removeFormerBaseRules(DOMDocument $doc): void
    {
        $former = array( 'BlockBadIPs' => '9808fff26bbe1547f562a1147113d6d0', 'best-practice-no-decryption' => 'fc90d80de64c73279fdfcc6d90809b01',
            'best-practice-decryption' => '9e2421a4f6199e1ff16b6f1aee111eca' );
        $xp = new DOMXPath($doc);
        foreach( $former as $name => $hash )
            foreach( iterator_to_array($xp->query("//rules/entry[@name='" . $name . "' and not(@uuid)]")) as $rule )
            {
                $fields = array();
                foreach( $rule->childNodes as $field )
                {
                    if( $field->nodeType != XML_ELEMENT_NODE )
                        continue;
                    $values = array();
                    foreach( $xp->query('.//*[not(*)]', $field) as $value )
                        $values[] = trim($value->textContent) !== '' ? trim($value->textContent) : $value->nodeName;
                    if( count($values) == 0 )
                        $values = array( trim($field->textContent) );
                    sort($values);
                    $fields[] = $field->nodeName . '=' . implode(',', $values);
                }
                sort($fields);
                if( md5(implode('|', $fields)) === $hash )
                    $rule->parentNode->removeChild($rule);
            }
    }

    /**
     * Until 2027-01-02 the base configuration also had the log forwarding profile 'Cortex Data Lake' in the folder 'Prisma
     * Access': in every file, also when the tenant does not hold it there - and instead of the one of the tenant when it
     * does. An unchanged one in one file only is no change of the tenant: it is removed, or taken from the other file.
     */
    private static function removeFormerBaseLogProfile( DOMDocument $a, DOMDocument $b ): void
    {
        $find = function( DOMDocument $doc ) {
            return ( new DOMXPath( $doc ) )->query( "/config/devices/entry/container/entry[@name='Prisma Access']/log-settings/profiles/entry[@name='Cortex Data Lake']" )->item( 0 );
        };
        $isFormer = function( $e ): bool {
            if( $e === null || $e->hasAttribute( 'uuid' ) )
                return FALSE;
            $values = array();
            foreach( ( new DOMXPath( $e->ownerDocument ) )->query( './/*[not(*)]', $e ) as $v )
                $values[] = ( $v->parentNode->hasAttribute( 'name' ) && $v->parentNode !== $e ? $v->parentNode->getAttribute( 'name' ) . '/' : '' ) . $v->nodeName . '=' . trim( $v->textContent );
            sort( $values );
            return md5( implode( '|', $values ) ) === '7ccfa356ed72c8bfaab8054cb2930bed';
        };
        $ea = $find( $a );
        $eb = $find( $b );
        foreach( array( array( $ea, $eb ), array( $eb, $ea ) ) as list( $e, $other ) )
        {
            // the other file: no profile, or the one of the tenant (uuid) - not a copy somebody changed
            if( !$isFormer( $e ) || ( $other !== null && !$other->hasAttribute( 'uuid' ) ) )
                continue;
            if( $other === null )
                $e->parentNode->removeChild( $e );
            else
                $e->parentNode->replaceChild( $e->ownerDocument->importNode( $other, TRUE ), $e );
        }
    }

    /**
     * Adds the part of the security profiles the public SCM API does not have to the requests. $orig / $new: the
     * profiles of both files (SCMInternalProfile::sides). A profile whose internal part differs:
     *  - its request (POST / PUT) gets 'internal': array( 'api' => 'internal-ui', 'path', 'prefix', 'sections' (the
     *    sections that differ), 'entry' (the complete profile as the internal UI API writes it), 'base' (the entry of
     *    the first file - type=scm-apply does not overwrite a section that was changed in SCM since) ); written by
     *    type=scm-apply after the public request
     *  - no public request (only internal sections changed): a request of its own, method INTERNAL
     *  - not possible (profile of a snippet / device: the internal UI API edit works on folders; sections the import
     *    could not read from SCM): a warning, the request is to review
     * 'summary' gets 'INTERNAL' (requests without a public part) and 'internal' (requests with an internal part).
     */
    public static function withInternal(array $result, array $orig, array $new): array
    {
        $byKey = array();
        $maxSeq = 0;
        foreach( $result['requests'] as $i => $r )
        {
            $maxSeq = max($maxSeq, (int)$r['seq']);
            if( $r['method'] != 'DELETE' )
                $byKey[$r['object']['resource'] . "|" . $r['object']['scope_type'] . "|" . $r['object']['scope'] . "|" . $r['object']['name']] = $i;
        }
        $result['summary']['INTERNAL'] = 0;
        $result['summary']['internal'] = 0;
        foreach( SCMInternalProfile::changed($orig, $new) as $k )
        {
            list( $resource, $scopeType, $scope, $name ) = explode("|", $k, 4);
            $np = $new[$k];
            $op = $orig[$k] ?? null;
            $sections = array();
            foreach( $np['gaps'] as $section => $v )
                if( $op === null || !array_key_exists($section, $op['gaps']) || SCMInternalProfile::comparable($op['gaps'][$section]) != SCMInternalProfile::comparable($v) )
                    $sections[] = $section;
            if( $op !== null )
                foreach( array_keys($op['gaps']) as $section )
                    if( !array_key_exists($section, $np['gaps']) )
                        $sections[] = $section;
            $reason = null;
            if( $scopeType != 'folder' )
                $reason = "sections only the internal UI API has changed (" . implode(", ", $sections) . ") - not written: it edits profiles of folders only, this one is in " . $scopeType . " '" . $scope . "'";
            elseif( $op !== null && count( array_intersect( $op['not_read'], SCMCommon::INTERNAL_ONLY_SECTIONS[$resource] ?? array() ) ) > 0 )
                $reason = "sections only the internal UI API has changed (" . implode(", ", $sections) . ") - not written: the import could not read " . implode(", ", $op['not_read'])
                    . " of this profile from SCM (no internal UI API answer), an edit would overwrite values pan-os-php never saw";
            if( $reason !== null )
            {
                $result['warnings'][] = $resource . " '" . $name . "' (" . $scopeType . " '" . $scope . "'): " . $reason;
                if( isset($byKey[$k]) )
                {
                    $result['requests'][$byKey[$k]]['warnings'][] = $reason;
                    if( !$result['requests'][$byKey[$k]]['review'] )
                    {
                        $result['requests'][$byKey[$k]]['review'] = TRUE;
                        $result['summary']['review']++;
                    }
                }
                continue;
            }
            $internal = array( 'api' => 'internal-ui', 'path' => SCMInternalProfile::EDIT_PATH, 'prefix' => "profiles/" . $np['type'], 'sections' => $sections, 'entry' => $np['entry'] );
            if( $op !== null )
                $internal['base'] = $op['entry'];
            $result['summary']['internal']++;
            if( isset($byKey[$k]) )
            {
                $result['requests'][$byKey[$k]]['internal'] = $internal;
                continue;
            }
            $result['summary']['INTERNAL']++;
            $result['requests'][] = array( 'seq' => ++$maxSeq, 'method' => 'INTERNAL', 'path' => SCMInternalProfile::EDIT_PATH, 'id' => null, 'query' => array(),
                'merge' => FALSE, 'body' => null, 'before' => null,
                'object' => array( 'resource' => $resource, 'name' => $name, 'scope_type' => $scopeType, 'scope' => $scope, 'position' => null, 'xpath' => null ),
                'lookup' => array( 'name' => $name, 'folder' => $scope ), 'depends_on' => array(), 'review' => FALSE, 'warnings' => array(), 'internal' => $internal );
        }
        if( $result['summary']['internal'] > 0 )
            $result['notes'][] = "Requests with 'internal': sections of security profiles the public SCM API does not have (antivirus decoder actions, inline ML, inline cloud analysis, "
                . "rule action default, advanced DNS security) are written through the internal UI API of the tenant (POST " . SCMInternalProfile::EDIT_PATH . " on its UI API host, "
                . "the call of the SCM web UI) after the public request - type=scm-apply does it and does not overwrite a section that was changed in SCM since.";
        return $result;
    }
}
