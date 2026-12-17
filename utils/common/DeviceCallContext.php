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

class DeviceCallContext extends CallContext
{
    /** @var array rows of action display-devicegroup-firewalls (collected for the HTML table) */
    public $dgFirewallRows = array();

    // set by actions while they run ( declared: PHP 8.2 deprecates properties created on the fly )
    public $device_array;
    public $rule;

    /** @var  VirtualSystem|DeviceGroup|Template|TemplateStack|Container|DeviceCloud|ManagedDevice */
    public $object;

    public static $commonActionFunctions = array();
    public static $supportedActions = array();

    public $first;
    /** @var DOMDocument|null action xml-extract */
    public $newdoc;
    public $jsonArray;
    public $fields;
    public $ruleContext;

    public $av_xmlString;
    public $as_xmlString;
    public $vp_xmlString;
    public $url_xmlString;
    public $fb_xmlString;
    public $wf_xmlString;

    public $avwf_xmlString;
    public $dnssec_xmlString;

    public $cachedIPmapping;

    static public function prepareSupportedActions()
    {
        $tmpArgs = array();
        foreach( self::$supportedActions as &$arg )
        {
            $tmpArgs[strtolower($arg['name'])] = $arg;
        }
        ksort($tmpArgs);
        self::$supportedActions = $tmpArgs;
    }
}