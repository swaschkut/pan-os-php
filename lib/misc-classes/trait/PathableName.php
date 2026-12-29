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
 * Class PathableName
 * @property AppStore|AddressStore|ServiceStore|RuleStore|Rule|PanoramaConf|PANConf|DeviceGroup|VirtualSystem $owner
 * @property string $name
 * @property string $saseID
 */
trait PathableName
{
    public $saseID = null;
    /**
     *
     * @return String
     */
    public function toString()
    {
        if( isset($this->name) )
            if( isset($this->_alternativeName) && $this->_alternativeName != "" )
                $ret = get_class($this) . ':' . $this->name . " *" . $this->_alternativeName . "*";
            else
                $ret = get_class($this) . ':' . $this->name;
        else
            $ret = get_class($this);

        if( isset($this->owner) && $this->owner !== null )
            $ret = $this->owner->toString() . ' / ' . $ret;

        return $ret;
    }

    public function _PANC_shortName()
    {
        $str = '';

        $owner = $this;

        while( $owner !== null )
        {
            if( is_subclass_of($owner, 'ObjRuleContainer') ||
                get_class($owner) == 'DeviceGroup' || get_class($owner) == 'VirtualSystem' )
                $str = $owner->name() . $str;
            elseif( is_subclass_of($owner, 'Rule') )
            {
                $str = $owner->ruleNature() . ':' . $owner->name() . $str;
                $owner = $owner->owner;
            }
            else
            {
                if( method_exists($owner, 'name') )
                    $str = get_class($owner) . ':' . $owner->name() . $str;
                else
                    $str = get_class($owner) . $str;
            }

            $str = '/' . $str;

            if( !isset($owner->owner) )
                break;
            if( get_class($owner) == 'DeviceGroup' )
                break;
            if( get_class($owner) == 'VirtualSystem' )
            {
                // vsys of a Panorama template / template stack: also name the template (stack), otherwise
                // 'vsys1/...' of different templates cannot be told apart
                if( isset($owner->owner->owner) && ( $owner->owner->owner instanceof Template || $owner->owner->owner instanceof TemplateStack ) )
                    $str = '/' . get_class($owner->owner->owner) . ':' . $owner->owner->owner->name() . $str;
                break;
            }
            $owner = $owner->owner;
        }

        return $str;
    }

    public function getLocationString()
    {
        // every kind of location ( Panorama / firewall and SCM / Prisma Access folders, devices, snippets ) - before
        // only Panorama / firewall: "cannot find PanoramaConf or PANConf object" for an object of an SCM configuration
        $location = PH::getLocationString($this);
        // a predefined object ( service-http, panw-… lists, predefined log forwarding profiles, … ) is in no location
        // of the configuration
        if( $location === FALSE && PH::isPredefinedObject($this) )
            return 'predefined';
        if( $location === FALSE )
            derr("cannot find the location of '" . ( method_exists($this, 'name') ? $this->name() : get_class($this) ) . "'");
        return $location;
    }

    public function setSaseID( $saseID )
    {
        $this->saseID = $saseID;
        // ( an entry of SCM without id: no attribute )
        if( $saseID === null || !is_scalar($saseID) )
            return;
        $this->xmlroot->setAttribute('uuid', (string)$saseID);
    }

    public function getSaseID()
    {
        return $this->saseID;
    }
}
