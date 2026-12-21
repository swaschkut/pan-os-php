# Variables as objects (SCM, Panorama templates)

Status: step 1 built 2026-12-21 (SCM); step 2 (Panorama) open.

## Model

* `Variable` - one definition (`<variable><entry name="$x"><type><ip-netmask>…`), referenceable.
* `VariableStore` - the definitions of one place (`->variableStore` of an SCM folder / snippet / device).
* `VariableUses` - after the load (file, `scm-api://`, `scm-export://`, `scm-export-xml`): every use of a `$name` is
  bound to the definitions that serve it.
  * uses: placeholders of rules / groups (TMP address / zone / service `$name`), address objects with a variable as
    value, every other `$name` in the XML of a place (`VariableXmlUse`: NAT `to-interface` / `interface`, network,
    device settings)
  * a use at place L serves every folder / device whose chain (`PH::scmResolutionLevels`) holds L; for each of them the
    nearest definition gives the value (`DeviceVariables::effective`) and gets the users as references
  * undefined (no definition serves it), missing on a device, unattached (snippet attached nowhere)
* CLI: `type=variable` (display, displayReferences, filters incl. `object is.unused`), address / zone / service
  filters `object is.variable*`, `type=device actions=display-variable-check` (value per folder / device or UNDEFINED).

## Open

1. **Panorama**: `VariableStore` for template, template stack, firewall override (template-stack/devices/entry);
   uses in the template configuration (network, device settings, IKE, HA, BGP, SD-WAN, QoS) - `VariableXmlUse`;
   served firewalls: the members of the stacks (order: firewall override, stack, templates in their order).
2. **Config viewer**: list of the variables (type `variable`), "used by" / "value per firewall" in the window of a
   variable, the filters in the object list.
3. **Device variables of SCM in the viewer import**: the viewer runs `scm-export` without `config-devices` - the
   variables / interfaces of the on-prem firewalls are not exported, interface variables used in NAT of a folder
   (`$ae1`, `$ethernet1-10`) show as undefined. Decide: option of the import (more API calls).
4. SCM documentation on conflicts: "the firewall inherits the variable value from the folder containing the nested
   folders" - `DeviceVariables::effective` takes the nearest; to verify on a tenant.
