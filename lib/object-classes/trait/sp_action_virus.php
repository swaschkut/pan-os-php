<?php
/**
 * ISC License
 *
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

trait sp_action_virus
{
    public function load_from_domxml_virus_decoder( DOMElement $xml )
    {
        $tmp_decoder = DH::findFirstElement('decoder', $xml);
        if( $tmp_decoder !== FALSE )
        {
            $tmp_array = array();

            $tmp_decoder_http2_found = false;
            foreach( $tmp_decoder->childNodes as $tmp_entry )
            {
                if( $tmp_entry->nodeType != XML_ELEMENT_NODE )
                    continue;


                $appName = DH::findAttribute('name', $tmp_entry);
                if( $appName == "http2" )
                    $tmp_decoder_http2_found = true;
                if( $appName === FALSE )
                    derr("Virus SecurityProfile decoder name not found\n");

                $action = DH::findFirstElement('action', $tmp_entry);
                if( $action !== FALSE )
                {
                    $this->$appName['action'] = $action->textContent;
                }
                else
                {
                    //should be not possible
                    $this->$appName['action'] = "----";
                }


                $action_wildfire = DH::findFirstElement('wildfire-action', $tmp_entry);
                if( $action_wildfire !== FALSE )
                {
                    $this->$appName['wildfire-action'] = $action_wildfire->textContent;
                }
                else
                {
                    //should be not possible
                    $this->$appName['wildfire-action'] = "----";
                }

                $action_mlav_action = DH::findFirstElement('mlav-action', $tmp_entry);
                if( $action_mlav_action !== FALSE )
                {
                    $this->$appName['mlav-action'] = $action_mlav_action->textContent;
                }
                else
                {
                    //starting with version PAN-os 11.1 set it to default
                    if( $this->owner->owner->version >= 111 )
                    {
                        //creat mlav-action under $tmp_entry!!!!!
                        //set it to allow
                        $action_mlav_action = DH::findFirstElementOrCreate('mlav-action', $tmp_entry);
                        $action_mlav_action->textContent = "allow";
                        $this->$appName['mlav-action'] = "allow";
                    }
                    else
                        $this->$appName['mlav-action'] = "----";
                }
            }

            $http2_xml_string = '<entry name="http2">
  <action>allow</action>
  <wildfire-action>allow</wildfire-action>
  <mlav-action>allow</mlav-action>
</entry>';

            if( !$tmp_decoder_http2_found && $this->owner->owner->version >= 90 )
            {
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $http2_xml_string);
                $tmp_decoder->appendChild($xmlElement);

                $this->http2['action'] = "allow";
                $this->http2['wildfire-action'] = "allow";
                $this->http2['mlav-action'] = "allow";
            }
        }
    }

    public function load_from_domxml_virus_threat_exception( DOMElement $xml )
    {
        $tmp_threat_exception = DH::findFirstElement('threat-exception', $xml);
        if( $tmp_threat_exception !== FALSE )
        {
            $tmp_array[$this->secprof_type][$this->name]['threat-exception'] = array();
            foreach( $tmp_threat_exception->childNodes as $tmp_entry1 )
            {
                if( $tmp_entry1->nodeType != XML_ELEMENT_NODE )
                    continue;

                $tmp_name = DH::findAttribute('name', $tmp_entry1);
                if( $tmp_name === FALSE )
                    derr("VB severity name not found\n");

                $this->threatException[$tmp_name]['name'] = $tmp_name;

                $action = DH::findFirstElement('action', $tmp_entry1);
                if( $action !== FALSE )
                {
                    if( $action->nodeType != XML_ELEMENT_NODE )
                        continue;

                    $tmp_action = DH::firstChildElement($action);
                    $tmp_array[$this->secprof_type][$this->name]['threat-exception'][$tmp_name]['action'] = $tmp_action->nodeName;
                    $this->threatException[$tmp_name]['action'] = $tmp_action->nodeName;
                }
            }
        }
    }

    public function load_from_domxml_virus_inlineml( DOMElement $xml )
    {
        // SCM: the models were not read - unknown, not 'disable'
        if( $this->isScmNotRead( 'mlav-engine-filebased-enabled' ) )
            return;

        $tmp_rule = DH::findFirstElement('mlav-engine-filebased-enabled', $xml);
        if( $tmp_rule !== FALSE && !$tmp_rule->hasChildNodes() )
        {
            $xml->removeChild($tmp_rule);
            $tmp_rule = DH::findFirstElement('mlav-engine-filebased-enabled', $xml);
        }

        if( $tmp_rule !== FALSE )
        {
            $this->additional['mlav-engine-filebased-enabled'] = array();
            $tmp_mica_MSOffice_found = false;
            $tmp_mica_Shell_found = false;
            $tmp_mica_OOXML_found = false;
            $tmp_mica_MachO_found = false;
            foreach( $tmp_rule->childNodes as $tmp_entry1 )
            {
                if ($tmp_entry1->nodeType != XML_ELEMENT_NODE)
                    continue;

                $name = DH::findAttribute("name", $tmp_entry1);
                if( $name == "MSOffice" )
                    $tmp_mica_MSOffice_found = TRUE;
                elseif( $name == "Shell" )
                    $tmp_mica_Shell_found = TRUE;
                elseif( $name == "OOXML" )
                    $tmp_mica_OOXML_found = TRUE;
                elseif( $name == "MachO" )
                    $tmp_mica_MachO_found = TRUE;

                $tmp_inline_policy_action = DH::findFirstElement("mlav-policy-action", $tmp_entry1);
                if( $tmp_inline_policy_action !== FALSE )
                    $this->additional['mlav-engine-filebased-enabled'][$name]['mlav-policy-action'] = $tmp_inline_policy_action->textContent;
                else
                {
                    $tmp_inline_policy_action = DH::findFirstElementOrCreate("mlav-policy-action", $tmp_entry1);
                    $tmp_inline_policy_action->textContent = "disable";
                    $this->additional['mlav-engine-filebased-enabled'][$name]['mlav-policy-action'] = "disable";
                }
            }

            $MSOFFICE_xmlstring = '<entry name="MSOffice">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>';
            $Shell_xmlstring = '<entry name="Shell">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>';

            $OOXML_xmlstring = '<entry name="OOXML">
  <mlav-policy-action>disable</mlav-policy-action>
</entry>';
            $MachO_xmlstring = '<entry name="MachO">
  <mlav-policy-action>disable</mlav-policy-action>
</entry>';

            if( !$tmp_mica_MSOffice_found && $this->bpFeatureSupported( 'virus-mica' ))
            {
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $MSOFFICE_xmlstring);
                $tmp_rule->appendChild($xmlElement);

                $this->additional['mlav-engine-filebased-enabled']['MSOffice']['mlav-policy-action'] = "disable";
            }
            if( !$tmp_mica_Shell_found && $this->bpFeatureSupported( 'virus-mica' ))
            {
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $Shell_xmlstring);
                $tmp_rule->appendChild($xmlElement);

                $this->additional['mlav-engine-filebased-enabled']['Shell']['mlav-policy-action'] = "disable";
            }
            if( !$tmp_mica_OOXML_found && $this->owner->owner->version >= 111)
            {
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $OOXML_xmlstring);
                $tmp_rule->appendChild($xmlElement);

                $this->additional['mlav-engine-filebased-enabled']['OOXML']['mlav-policy-action'] = "disable";
            }
            if( !$tmp_mica_MachO_found && $this->owner->owner->version >= 111 )
            {
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $MachO_xmlstring);
                $tmp_rule->appendChild($xmlElement);

                $this->additional['mlav-engine-filebased-enabled']['MachO']['mlav-policy-action'] = "disable";
            }
        }
        else
        {
            $xmlstring = '<mlav-engine-filebased-enabled>
  <entry name="Windows Executables">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="PowerShell Script 1">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="PowerShell Script 2">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="Executable Linked Format">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="MSOffice">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="Shell">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
</mlav-engine-filebased-enabled>';

            $xmlstring_111 = '<mlav-engine-filebased-enabled>
  <entry name="Windows Executables">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="PowerShell Script 1">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="PowerShell Script 2">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="Executable Linked Format">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="MSOffice">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="Shell">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="OOXML">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
  <entry name="MachO">
    <mlav-policy-action>disable</mlav-policy-action>
  </entry>
</mlav-engine-filebased-enabled>';

            if( $this->owner->owner->version >= 111 )
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $xmlstring_111);
            elseif( $this->bpFeatureSupported( 'virus-mica' ) )
                $xmlElement = DH::importXmlStringOrDie($this->xmlroot->ownerDocument, $xmlstring);

            if( $this->bpFeatureSupported( 'virus-mica' ) )
                $xml->appendChild($xmlElement);

            if( $this->bpFeatureSupported( 'virus-mica' ) )
            {
                $this->additional['mlav-engine-filebased-enabled']['Windows Executables']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['PowerShell Script 1']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['PowerShell Script 2']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['Executable Linked Format']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['MSOffice']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['Shell']['mlav-policy-action'] = "disable";
            }
            if( $this->owner->owner->version >= 111 )
            {
                $this->additional['mlav-engine-filebased-enabled']['OOXML']['mlav-policy-action'] = "disable";
                $this->additional['mlav-engine-filebased-enabled']['MachO']['mlav-policy-action'] = "disable";
            }
        }
    }

    public function display_virus_decoder(): void
    {
        if( $this->isScmNotRead( 'decoder' ) )
            PH::print_stdout( "       - decoder: " . self::SCM_NOT_READ_TEXT );
        foreach( $this->tmp_virus_prof_array as $key => $type )
        {
            PH::print_stdout(  "       o " . PH::boldText($type) );
            //was not set in specific config files
            if( isset( $this->$type['action'] ) )
            {
                PH::print_stdout(  "          - action:          '" . $this->$type['action'] . "'");
                PH::$JSON_TMP['sub']['object'][$this->name()]['decoder'][$type]['action'] = $this->$type['action'];
            }

            if( isset( $this->$type['wildfire-action'] ) )
            {
                PH::print_stdout(  "          - wildfire-action: '" . $this->$type['wildfire-action'] . "'" );
                PH::$JSON_TMP['sub']['object'][$this->name()]['decoder'][$type]['wildfire-action'] = $this->$type['wildfire-action'];
            }

            if( isset( $this->$type['mlav-action'] ) )
            {
                PH::print_stdout(  "          - mlav-action: '" . $this->$type['mlav-action'] . "'" );
                PH::$JSON_TMP['sub']['object'][$this->name()]['decoder'][$type]['mlav-action'] = $this->$type['mlav-action'];
            }
        }
    }

    public function display_virus_threat_exception(): void
    {
        if( !empty( $this->threatException ) )
        {
            PH::print_stdout("        - threat-exception:" );

            foreach( $this->threatException as $threatname => $threat )
            {
                PH::$JSON_TMP['sub']['object'][$this->name()]['threat-exception'][$threatname]['name'] = $threat['name'];

                $string = "             '" . $threat['name'] . "'";
                if( isset( $threat['action'] ) )
                {
                    $string .= "  - action : ".$threat['action'];
                    PH::$JSON_TMP['sub']['object'][$this->name()]['threat-exception'][$threatname]['action'] = $threat['action'];
                }

                PH::print_stdout(  $string );
            }
        }
    }

    public function display_virus_inlineml(): void
    {
        foreach( array( 'mlav-engine-filebased-enabled', 'mica-engine-wildfire-rules' ) as $section )
            if( $this->isScmNotRead( $section ) )
                PH::print_stdout( "        - " . $section . ": " . self::SCM_NOT_READ_TEXT );
        if( !empty( $this->additional['mlav-engine-filebased-enabled'] ) )
        {
            if( !empty( $this->additional['mlav-engine-filebased-enabled'] ) )
            {
                PH::print_stdout("        ----------------------------------------");
                PH::print_stdout("        - mlav-engine-filebased-enabled: ");

                foreach ($this->additional['mlav-engine-filebased-enabled'] as $name => $threat)
                    PH::print_stdout("          * " . $name . " - mlav-policy-action :" . $this->additional['mlav-engine-filebased-enabled'][$name]['mlav-policy-action']);
            }
        }
    }


    public function virus_bp_visibility_JSON( $checkType, $secprof_type, $av_action_type = null )
    {
        $checkArray = array();

        if( $checkType !== "bp" && $checkType !== "visibility" )
            derr( "only 'bp' or 'visibility' argument allowed" );

        if( $secprof_type == "virus" )
        {
            if( $av_action_type !== "action" && $av_action_type !== "wildfire-action" && $av_action_type !== "mlav-action")
                derr( "only 'action' or 'wildfire-action' or 'mlav-action' argument allowed as av_action_type" );
        }


        ###############################
        $details = PH::getBPjsonFile( );

        $array_type = "rule";

        if( isset($details[$secprof_type][$array_type]) )
        {
            if( $checkType == "bp" )
            {
                if( isset($details[$secprof_type][$array_type]['bp'][$av_action_type]))
                    $checkArray = $details[$secprof_type][$array_type]['bp'][$av_action_type];
                else
                    mwarning( "this JSON bp/visibility JSON file customised 'bp' -> '".$array_type."' for: '".$secprof_type."' '".$av_action_type."'", null, FALSE );
            }
            elseif( $checkType == "visibility")
            {
                if( isset($details[$secprof_type][$array_type]['visibility'][$av_action_type]))
                    $checkArray = $details[$secprof_type][$array_type]['visibility'][$av_action_type];
                else
                    mwarning( "this JSON bp/visibility JSON file customised 'visibility' -> '".$array_type."' for: '".$secprof_type."' '".$av_action_type."'", null, FALSE );
            }
        }

        return $checkArray;
    }

    /** @return bool|null null: the list for this decoder is not in the BP JSON (N/A) */
    public function check_bp_json($av_type, $check_array, $av_action_type): ?bool
    {
        $bestpractise = FALSE;

        if( in_array( $av_type, $check_array['type'] ?? array() ) )
        {
            if( empty( $check_array['action'] ) )
                return null;
            foreach ($check_array['action'] as $validate_action)
            {
                $negate_string = "";
                if (strpos($validate_action, "!") !== FALSE)
                    $negate_string = "!";
                if ($negate_string . $this->$av_type[$av_action_type] === $validate_action)
                {
                    $bestpractise = TRUE;
                    break;
                }
                else
                    $bestpractise = FALSE;
            }
        }
        else
        {
            if( empty( $check_array['action-not-matching-type'] ) )
                return null;
            foreach ($check_array['action-not-matching-type'] as $validate_action)
            {
                $negate_string = "";
                if (strpos($validate_action, "!") !== FALSE)
                    $negate_string = "!";
                if ($negate_string . $this->$av_type[$av_action_type] === $validate_action)
                {
                    $bestpractise = TRUE;
                    break;
                }
                else
                    $bestpractise = FALSE;
            }
        }

        return $bestpractise;
    }

    /** @return bool|null null: nothing listed in the visibility JSON (N/A) */
    public function check_visibility_json($av_type, $check_array, $av_action_type)
    {
        if( empty( $check_array ) || !is_array( $check_array ) )
            return null;

        $bestpractise = FALSE;

        foreach( $check_array as $validate )
        {
            $negate_string = "";
            if( strpos($validate, "!" ) !== FALSE )
                $negate_string = "!";

            if( $negate_string.$this->$av_type[$av_action_type] === $validate)
                $bestpractise = FALSE;
            else
                $bestpractise = TRUE;
        }

        return $bestpractise;
    }

    public function av_action_best_practice()
    {
        return $this->av_general_action_best_practice( "action" );
    }

    /** @return bool|null null: none of action / wildfire-action / mlav-action listed in the visibility JSON (N/A) */
    public function av_actions_visibility()
    {
        return $this->bpCombineRead( function() { return array( $this->av_action_visibility(), $this->av_wildfireaction_visibility(), $this->av_mlavaction_visibility() ); } );
    }

    /** @return bool|null null: none of action / wildfire-action / mlav-action listed in the BP JSON (N/A) */
    public function av_actions_best_practice()
    {
        return $this->bpCombineRead( function() { return array( $this->av_action_best_practice(), $this->av_wildfireaction_best_practice(), $this->av_mlavaction_best_practice() ); } );
    }

    public function av_action_visibility()
    {
        return $this->av_general_action_visibility( "action" );
    }

    public function av_wildfireaction_best_practice()
    {

        return $this->av_general_action_best_practice( "wildfire-action" );
    }

    public function av_wildfireaction_visibility()
    {

        return $this->av_general_action_visibility( "wildfire-action" );
    }

    public function av_mlavaction_best_practice()
    {

        return $this->av_general_action_best_practice( "mlav-action" );
    }

    public function av_mlavaction_visibility(): ?bool
    {
        return $this->av_general_action_visibility( "mlav-action" );
    }


    public function av_general_action_best_practice( $av_action_type ): ?bool
    {
        if( $av_action_type != "action" && $av_action_type != "wildfire-action" && $av_action_type != "mlav-action")
            derr( "only support specific valued like action / wildfire-action / mlav-action" );

        // the PAN-OS version has no mlav-action: N/A
        if( $av_action_type == "mlav-action" && !$this->bpFeatureSupported( 'mlav-action' ) )
            return null;

        $bestpractise = FALSE;

        #if( $this->secprof_type != 'virus' )
        #    return null;

        $check_array = $this->virus_bp_visibility_JSON( "bp", "virus", $av_action_type );
        // not listed in the JSON: not checked -> N/A
        if( empty( $check_array ) )
            return null;
        if( $this->isScmNotRead( 'decoder' ) )
            return $this->scmNotReadNA();

        if( isset($this->tmp_virus_prof_array) )
        {
            $checked = FALSE;
            foreach( $this->tmp_virus_prof_array as $key => $type )
            {
                if( isset( $this->$type[$av_action_type] ) )
                {
                    $bestpractise = $this->check_bp_json($type, $check_array, $av_action_type);

                    if( $bestpractise === FALSE )
                        return FALSE;
                    if( $bestpractise !== null )
                        $checked = TRUE;
                }
            }
            // decoders there, but none of them listed in the JSON -> N/A
            if( !$checked && $bestpractise === null )
                return null;
            $bestpractise = $checked;
        }

        return $bestpractise;
    }

    public function av_general_action_visibility( $av_action_type ): ?bool
    {
        if( $av_action_type != "action" && $av_action_type != "wildfire-action" && $av_action_type != "mlav-action")
            derr( "only support specific valued like action / wildfire-action / mlav-action" );

        // the PAN-OS version has no mlav-action: N/A
        if( $av_action_type == "mlav-action" && !$this->bpFeatureSupported( 'mlav-action' ) )
            return null;

        $bestpractise = FALSE;

        #if( $this->secprof_type != 'virus' )
        #    return null;

        $check_array = $this->virus_bp_visibility_JSON( "visibility", "virus", $av_action_type );
        // not listed in the JSON: not checked -> N/A
        if( empty( $check_array ) )
            return null;
        if( $this->isScmNotRead( 'decoder' ) )
            return $this->scmNotReadNA();

        if( isset($this->tmp_virus_prof_array) )
        {
            $checked = FALSE;
            foreach( $this->tmp_virus_prof_array as $key => $type )
            {
                if( isset( $this->$type[$av_action_type] ) )
                {
                    $bestpractise = $this->check_visibility_json($type, $check_array, $av_action_type);

                    if( $bestpractise === FALSE )
                        return FALSE;
                    if( $bestpractise !== null )
                        $checked = TRUE;
                }
            }
            // decoders there, but none of them listed in the JSON -> N/A
            if( !$checked && $bestpractise === null )
                return null;
            $bestpractise = $checked;
        }

        return $bestpractise;
    }

    public function getFullActionTextSPhtml( &$array, $bestPractice = false, $visibility = false, $bp_NOT_sign = "", $visible_NOT_sign = "" )
    {
        if( $this->isScmNotRead( 'decoder' ) )
        {
            $array[] = "decoder: " . self::SCM_NOT_READ_TEXT;
            return;
        }
        if( !empty( $this->tmp_virus_prof_array ) )
        {
            foreach( $this->tmp_virus_prof_array as $key => $type )
            {
                if( !empty($bp_NOT_sign) && !empty($visible_NOT_sign) )
                    $add_to_array = true;
                else
                    $add_to_array = false;

                $string = $type;

                $actionTypeArray = array('action', 'wildfire-action', 'mlav-action');

                foreach( $actionTypeArray as $actionType )
                {
                    if( isset( $this->$type[$actionType] ) )
                    {
                        $tmp_string = "          - ".$actionType.":          '" . $this->$type[$actionType] . "'";
                        if( !empty($bp_NOT_sign) && !empty($visible_NOT_sign) )
                            $string .= $tmp_string;

                        // the same checks as av_general_action_best_practice() / _visibility();
                        // not listed in the JSON (null) or no such setting in this PAN-OS version: no sign
                        $versionHasIt = ( $actionType != 'mlav-action' || $this->bpFeatureSupported( 'mlav-action' ) );
                        if( $bestPractice && $versionHasIt )
                        {
                            $check_array = PH::getBPjsonFile()['virus']['rule']['bp'][$actionType] ?? array();
                            if( !empty( $check_array ) && $this->check_bp_json( $type, $check_array, $actionType ) === FALSE )
                            {
                                $add_to_array = true;
                                if( !empty($bp_NOT_sign) )
                                    $string .= $bp_NOT_sign;
                                else
                                    $string .= $tmp_string;
                            }
                        }
                        if( $visibility && $versionHasIt )
                        {
                            $check_array = PH::getBPjsonFile()['virus']['rule']['visibility'][$actionType] ?? array();
                            if( $this->check_visibility_json( $type, $check_array, $actionType ) === FALSE )
                            {
                                $add_to_array = true;
                                if( !empty($visible_NOT_sign) )
                                    $string .= $visible_NOT_sign;
                                else
                                    $string .= $tmp_string;
                            }
                        }
                    }
                }

                if( $add_to_array )
                    $array[] = $string;
            }

        }
    }

    /**
     * alert-only-set of the AV decoders: action / wildfire-action / mlav-action of every decoder that fails the
     * BP JSON virus -> rule -> visibility check (check_visibility_json()) gets 'alert' ('!allow': not allow).
     * Nothing listed for an action type, or mlav-action on a PAN-OS version without it: not changed.
     */
    public function av_decoder_AlertOnlySet()
    {
        $this->av_decoder_setFromJSON( 'visibility' );
    }

    /**
     * alert-only-set of the AV inline-ML models: every model gets what the BP JSON virus -> cloud-inline -> visibility
     * asks for; a negated condition ('!disable') keeps a compliant value, else 'enable(alert-only)'
     */
    public function av_inlineML_AlertOnlySet(): void
    {
        $ret = $this->inlineML_setEntriesFromJSON( 'visibility', 'virus', 'mlav-engine-filebased-enabled', 'mlav-policy-action', 'enable(alert-only)' );
        if( $ret !== null && $this->secprof_type == 'virus' )
            $this->bpSetVerify( 'visibility', 'AV inline ML', $this->cloud_inline_analysis_visibility() );
    }

    public function AlertOnlySet(): void
    {
        $this->av_decoder_AlertOnlySet();

        $this->av_inlineML_AlertOnlySet();
    }

    /**
     * best-practice-set of the AV inline-ML models: every model gets what the BP JSON virus -> cloud-inline -> bp
     * asks for; a negated condition keeps a compliant value, else 'enable'
     */
    public function av_inlineML_BestPracticeSet(): void
    {
        $ret = $this->inlineML_setEntriesFromJSON( 'bp', 'virus', 'mlav-engine-filebased-enabled', 'mlav-policy-action', 'enable' );
        if( $ret !== null && $this->secprof_type == 'virus' )
            $this->bpSetVerify( 'bp', 'AV inline ML', $this->cloud_inline_analysis_best_practice() );
    }

    /**
     * best-practice-set of the AV decoders: action / wildfire-action / mlav-action of every decoder that fails the
     * BP JSON virus -> rule -> bp check (check_bp_json()) gets the first action listed for it ('action' for the
     * decoders in 'type', 'action-not-matching-type' for the others). Nothing listed: not changed.
     */
    public function av_decoder_BestPracticeSet(): void
    {
        $this->av_decoder_setFromJSON( 'bp' );
    }

    private function av_decoder_setFromJSON( string $section ): void
    {
        $tmp_decoder = DH::findFirstElement( 'decoder', $this->xmlroot );
        if( $tmp_decoder === FALSE )
            $this->scmNotReadWarning( 'decoder' );
        if( $tmp_decoder === FALSE || empty( $this->tmp_virus_prof_array ) )
            return;

        foreach( array( "action", "wildfire-action", "mlav-action" ) as $actionType )
        {
            if( $actionType == "mlav-action" && !$this->bpFeatureSupported( 'mlav-action' ) )
                continue;
            $check_array = PH::getBPjsonFile()['virus']['rule'][$section][$actionType] ?? array();
            if( empty( $check_array ) )
                continue;

            foreach( $this->tmp_virus_prof_array as $decoder )
            {
                if( !isset( $this->$decoder[$actionType] ) )
                    continue;
                $ok = ( $section == 'bp' ) ? $this->check_bp_json( $decoder, $check_array, $actionType ) : $this->check_visibility_json( $decoder, $check_array, $actionType );
                if( $ok !== FALSE )
                    continue;

                $target = null;
                if( $section == 'bp' )
                {
                    $allowed = in_array( $decoder, $check_array['type'] ?? array() ) ? ( $check_array['action'] ?? array() ) : ( $check_array['action-not-matching-type'] ?? array() );
                    foreach( (array)$allowed as $value )
                        if( strpos( $value, '!' ) !== 0 )
                        {
                            $target = $value;
                            break;
                        }
                }
                else
                {
                    $negated = TRUE;
                    foreach( (array)$check_array as $value )
                        if( strpos( $value, '!' ) !== 0 )
                            $negated = FALSE;
                    if( $negated && !in_array( '!alert', (array)$check_array, TRUE ) )
                        $target = 'alert';
                }
                if( $target === null )
                {
                    mwarning( "'".$this->name()."' decoder ".$decoder." ".$actionType.": the BP JSON ".$section." condition gives no value to set - not changed", null, FALSE );
                    continue;
                }

                $xmlNode = DH::findFirstElementByNameAttr( "entry", $decoder, $tmp_decoder );
                if( $xmlNode === FALSE || $xmlNode === null )
                    continue;
                $this->$decoder[$actionType] = $target;
                DH::findFirstElementOrCreate( $actionType, $xmlNode )->textContent = $target;
            }
        }

        if( $this->secprof_type == 'virus' )
            $this->bpSetVerify( $section, 'AV decoders', $section == 'bp' ? $this->av_actions_best_practice() : $this->av_actions_visibility() );
    }

    public function BestPracticeSet(): void
    {
        $this->av_decoder_BestPracticeSet();

        $this->av_inlineML_BestPracticeSet();
    }

}