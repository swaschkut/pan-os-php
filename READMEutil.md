UTIL
============

**You hate scripting ?** 

 - pan-os-php type=rule / type=address / type=service / type=tag
 [utils/doc](/utils/doc/help.html)

Utility script 'pan-os-php type=rule' is a swiss knife to edit rules and takes advantage of PAN-OS-PHP
 library from a single CLI query, ie :

Do you want to enable log at start for rule going to DMZ zone and that has only object group 'Webfarms' as a destination ?

    pan-os-php type=rule in=api://fw1.mycompany.com actions=logStart-Enable 'filter=(to has dmz) and (dst has.only Webfarms)'

You are not sure about your filter and want to see rules before making changes ? Use action 'display' :

    pan-os-php type=rule  in=api://fw1.mycompany.com actions=display 'filter=(to has dmz) and (dst has.only Webfarms)'

Change all rules using Application + Any service to application default ?

    pan-os-php type=rule in=api://fw1.mycompany.com actions=service-Set-AppDefault 'filter=!(app is.any) and (service is.any)'

Move post-SecurityRules with source zone 'dmz' or source object 'Admin-networks' to pre-Security rule ?

    pan-os-php type=rule  in=api://panorama.mycompany.com actions=invertPreAndPost 'filter=((from has dmz) or (source has Admin-networks) and (rule is.postrule))'

Want to know what actions are supported ?

    pan-os-php type=rule listActions
    pan-os-php type=rule listFilters

**UTIL plugin** 

The UTIL scripts rules-edit/address-edit/service-edit/tag-edit can be easily and flexible extend by writing your own plugin:

- pan-os-php type=rule actions plugin example:
```php
    RuleCallContext::$supportedActions[] = Array(
        'name' => 'schedule_remove_update_desc',
        'MainFunction' => function(RuleCallContext $context)
        {
            /*
             * @var securityRule $rule
             */
            $rule = $context->object;
    
            if( !$rule->isSecurityRule() )
                return false;
            if(  $rule->schedule() == null )
                return false;
    
            $schedule_name = $rule->schedule();
            $rule->removeSchedule();
            $old_desc = $rule->description();
            $rule->setDescription( $old_desc." | remove schedule: ".$schedule_name );
    
            if( $context->isAPI )
                $rule->API_sync();
        }
    );
```

- pan-os-php type=rule filter plugin example:
```php
RQuery::$defaultFilters['rule']['description']['operators']['is.geq'] = Array(
    'Function' => function(RuleRQueryContext $context )
    {
        $rule = $context->object;

        return strlen($rule->description() )  >= $context->value;
    },
    'arg' => true
    )
);
```

- plugin usage from above for rule:

    rules-edit.php  in=api://panorama.mycompany.com loadplugin=your_plugin_file.php ['actions=YOUR_PLUGIN_ACTION_NAME'] ['filter=(YOUR_PLUGIN_FILTER_NAME)']

**UTIL usage via PAN-OS XML API** 
- PAN-OS API-KEYs are stored automatically at file: '.panconfkeystore' in your Systems User folder at the first time using a script with connection type API
- or you can manage your API-KEY store with UTIL script pan-os-php type=key-manager:
```php
    pan-os-php type=key-manager add=MGMT-IP
    pan-os-php type=key-manager delete=MGMT-IP
```


**Available UTIL scripts, provided by Alias:**
---
These UTIL scripts can help to manipulate/improve PAN-OS config files or help automating the daily work. 
- Excel reports: `exportToExcel` and `type=html-merger`
  
      pan-os-php type=rule in=config.xml location=any 'actions=exportToExcel:rules.html,ResolveAddressSummary|ResolveServiceSummary'
      pan-os-php type=rule in=config.xml location=any 'actions=exportToExcel:rules.xls,ResolveAddressSummary|ResolveServiceSummary'
      pan-os-php type=rule in=config.xml location=any 'actions=exportToExcel:rules.xlsx,ResolveAddressSummary|ResolveServiceSummary'
      pan-os-php type=html-merger projectfolder=reports exportCSV=report.xlsx pretty

  - a `.html` name: the report as a page for the browser (search, filter per column).
  - a `.xlsx` name: a real workbook, for Excel and Google Sheets - serial numbers keep their leading zeros in both.
  - a `.xls` name: the same table as a sheet for Excel - Tahoma 10, each column as wide as its lines need (a few very
    long lines do not widen a column for every row; at most about 100 characters), cells aligned to the top, every
    second row shaded, the header row fixed and with Excel's filter. Excel keeps 32,767 characters of a cell: a longer
    cell is cut at a line, ends with a line that says so and is named in the output (`WARNING: cell cut at the Excel
    limit`) - a `.html` name has all of it, and so has the JSON table of `shadow-json`.
  - columns of the rule report, each directly beside its column, line for line:
    - `ResolveAddressSummary`: `src_resolved_type` / `dst_resolved_type` - what each entry of source / destination is,
      in the words of the `type` column of the address report: `ip-netmask`, `ip-range`, `ip-wildcard`, `fqdn`,
      `group-static`, `group-dynamic`, `region`, `EDL`, `variable` (a `$name`), `tmp` (a name no object has; an
      address written into the rule itself has the type of its form). `any`: no line.
    - `ResolveServiceSummary`: `service_resolved_type` - `service-tcp`, `service-udp`, `group`, `variable`, `unknown`;
      `any` / `application-default`: no line.
    - `ResolveZoneSummary`: `from_resolved_value` / `to_resolved_value` - the zone of each entry; for a zone variable
      (`$name`, Strata Cloud Manager) the zone it gets and where from, as `actions=display` prints it
      (`trust (from folder-a)`, `differs per firewall: …`, `UNDEFINED`, `unattached`).
    - `ResolveGroupPath`: `..._resolved_nested_group`; in the group reports (`type=address` / `type=service` with
      `NestedMembers|ResolveGroupPath`) the column `member type` has the words of the type columns above.
  - `type=variable actions=exportToExcel:<file>` / `exportToHtml`: the variables of a Strata Cloud Manager tenant, one
    row per definition - location, name, type, value, description, what uses it, the firewalls / deployments that take
    the value.
  - variables of a Strata Cloud Manager tenant are resolved in every report: the placeholder of a variable (`$name` in
    a rule / group) has the type `variable` and the value it gets (`10.0.0.1 (from folder-a)`, `differs per firewall:
    …`, `UNDEFINED`, `unattached`); an address object whose value is a variable shows `$name = ` and that value; the
    summaries (`src_resolved_sum`, `dst_resolved_sum`, `ip resolution`) hold the addresses of every value.
  - the cells read line for line: a column beside another has as many lines, none empty (`---`: an entry that comes
    from no group; `unresolved`: a name no object has). `service_resolved_sum` has one line per port / range, the
    timeouts of a service behind it: `udp/4455 timeout:3600`.
  - `type=html-merger`: every `.html` report of `projectfolder` as one tab of a workbook (`exportCSV=<name>.xlsx`).
    `pretty`: the workbook with the look of the HTML reports and the column widths of a `.xls` export; without it the
    workbook is plain. In a playbook step: `"pretty": "pretty"`.

- **pan-os-php type=**
  - address
  - address-merger
  - addressgroup-merger
  - appid-enabler
  - application
  - bpa-generator
  - config-size
  - device
  - diff
  - download-predefined
  - interface
  - key-manager
  - override-finder
  - register-ip-mgr
  - routing
  - rule
  - rule-merger
  - schedule
  - securityprofile
  - securityprofilegroup
  - service
  - service-merger
  - servicegroup-merger
  - stats
  - tag
  - tag-merger
  - threat
  - upload
  - userid-mgr
  - virtualwire
  - xml-issue
  - xml-op-json
  - zone

APP-ID ToolBox
---
`type=appid-toolbox` (from port based rules to App-ID rules) is not part of pan-os-php any more. It is a licensed plug-in:
[Licences and plug-ins](utils/develop/config-viewer/docs/4-licences-and-plug-ins.md).


UTIL scripts under Development
---
The scripts under Development contain complete variable usage. From downloading software and license to remove old software on firewall devices.
But also parts for future automation like system-log or traffic-log are available.
Please remind yourself about the additional argument 'shadow-json', to display the output in JSON format instead of human text readable format.

- pa_ckp-exclude
- pa_ike
- pa_ssh-connector
- pa_license
- pa_software-preparation
- pa_software-downloader
- pa_config-commit
- pa_config-reset
- pa_get_system-user-info
- pa_software-remove
- pa_system-log
- pa_traffic-log

[Documentation](utils/doc/software-download.md) for air gap usage of pa_license / pa_software-downloader script