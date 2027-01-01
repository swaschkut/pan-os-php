var subjectObject =
{
    "address": {
        "name": "address",
        "action": {
            "add-member": {
                "name": "add-member",
                "MainFunction": {},
                "args": {
                    "membername": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds an object \/ group of the location of the group or above it to a static address \/ service group.\nExample: 'actions=add-member:h-10.0.0.1'"
            },
            "addobjectwhereused": {
                "name": "addObjectWhereUsed",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "skipNatRules": {
                        "type": "bool",
                        "default": false
                    }
                }
            },
            "address-group-create-edl-fqdn": {
                "name": "address-group-create-edl-fqdn",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "address-group-create-edl-ip": {
                "name": "address-group-create-edl-ip",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "addtogroup": {
                "name": "AddToGroup",
                "MainFunction": {},
                "args": {
                    "addressgroupname": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "devicegroupname": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "please define a DeviceGroup name for Panorama config or vsys name for Firewall config.\n"
                    }
                }
            },
            "combine-addressgroups": {
                "name": "combine-addressgroups",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "new_addressgroup_name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace_groups": {
                        "type": "bool",
                        "default": false
                    }
                }
            },
            "create-address": {
                "name": "create-address",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "tmp, ip-netmask, ip-range, fqdn, dynamic, ip-wildcard"
                    },
                    "description": {
                        "type": "string",
                        "default": "-"
                    }
                }
            },
            "create-address-from-file": {
                "name": "create-address-from-file",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "file syntax:   AddressObjectName,IP-Address,Address-group\n\nexample:\n    h-192.168.0.1,192.168.0.1\/32,private-network-AddressGroup\n    n-192.168.2.0m24,192.168.2.0\/24,private-network-AddressGroup\n"
                    },
                    "force-add-to-group": {
                        "type": "bool",
                        "default": false
                    },
                    "force-change-value": {
                        "type": "bool",
                        "default": false
                    }
                }
            },
            "create-addressgroup": {
                "name": "create-addressgroup",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "decommission": {
                "name": "decommission",
                "MainFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "description-append": {
                "name": "description-Append",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ ; example 'actions=description-append:$$comma$$word1'\n"
                    }
                },
                "help": ""
            },
            "description-delete": {
                "name": "description-Delete",
                "MainFunction": {}
            },
            "description-replace-character": {
                "name": "description-Replace-Character",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "possible variable $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$  or $$pipe$$; example \"actions=description-Replace-Character:$$comma$$word1\""
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": "",
                        "help": "the new description (empty: removed); , : \/ | written as $$comma$$ $$colon$$ $$forwardslash$$ $$pipe$$"
                    }
                },
                "help": "sets (replaces) the description of an address, service, rule or security profile; empty: removed.\nExample: 'actions=description-set:web servers$$comma$$ DMZ'"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-nat-usage": {
                "name": "display-NAT-usage",
                "MainFunction": {}
            },
            "display-xpath-usage": {
                "name": "display-xpath-usage",
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "display_lower_level_object": {
                "name": "display_lower_level_object",
                "MainFunction": {}
            },
            "display_upper_level_object": {
                "name": "display_upper_level_object",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers",
                            "ResolveGroupPath",
                            "ReachedDevices"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ReachedDevices : columns reached_devices (line for line), SCM: reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment), and reached_devices_count: the firewalls \/ Prisma Access deployments reached by the rules that use the object, directly or through a group that holds it - every rule, also a disabled one. As ReachedDevices of type=rule: SCM a Prisma Access deployment is marked '(not known)' when the configuration does not say whether it is set up, Panorama with the target of the rule. '---' \/ 0: the object reaches nothing. Empty on a firewall\n  - ResolveGroupPath : beside the members a column 'member type' (address \/ address-group); with NestedMembers beside the nested members a column 'parent of nested member' (the group that holds the object)\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers",
                            "ResolveGroupPath",
                            "ReachedDevices"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ReachedDevices : columns reached_devices (line for line), SCM: reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment), and reached_devices_count: the firewalls \/ Prisma Access deployments reached by the rules that use the object, directly or through a group that holds it - every rule, also a disabled one. As ReachedDevices of type=rule: SCM a Prisma Access deployment is marked '(not known)' when the configuration does not say whether it is set up, Panorama with the target of the rule. '---' \/ 0: the object reaches nothing. Empty on a firewall\n  - ResolveGroupPath : beside the members a column 'member type' (address \/ address-group); with NestedMembers beside the nested members a column 'parent of nested member' (the group that holds the object)\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch",
                            "removeIfNumericalMatch"
                        ]
                    },
                    "recursive": {
                        "type": "bool",
                        "default": false
                    }
                }
            },
            "move-range2network": {
                "name": "move-range2network",
                "MainFunction": {}
            },
            "move-wildcard2network": {
                "name": "move-wildcard2network",
                "MainFunction": {}
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-Rename",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$netmask$$ : netmask\n  - $$netmask.blank32$$ : netmask or nothing if 32\n  - $$reverse-dns$$ : value truncated of netmask if any\n  - $$value$$ : value of the object\n  - $$value.no-netmask$$ : value truncated of netmask if any\n  - $$tag$$ : name of first tag object - if no tag attached '' blank\n"
                    }
                },
                "help": ""
            },
            "name-rename-location": {
                "name": "name-Rename-location",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$location$$ : name of the location where this object is based\n"
                    }
                },
                "help": ""
            },
            "name-rename-wrong-characters": {
                "name": "name-rename-wrong-characters",
                "MainFunction": {},
                "help": ""
            },
            "name-replace-character": {
                "name": "name-Replace-Character",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": ""
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "remove-member": {
                "name": "remove-member",
                "MainFunction": {},
                "args": {
                    "membername": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes a member of a static address \/ service group (not the last one).\nExample: 'actions=remove-member:h-10.0.0.1'"
            },
            "removewhereused": {
                "name": "removeWhereUsed",
                "MainFunction": {},
                "args": {
                    "actionIfLastMemberInRule": {
                        "type": "string",
                        "default": "delete",
                        "choices": [
                            "delete",
                            "disable",
                            "setAny"
                        ]
                    },
                    "actionIfLastMemberInGroup": {
                        "type": "string",
                        "default": "delete",
                        "choices": [
                            "delete",
                            "skip"
                        ]
                    }
                },
                "help": "removes the object from every rule and group it is used in.\n  - actionIfLastMemberInRule: what to do with a rule if the object is the last member of its source\/destination\/service: delete | disable | setAny\n  - actionIfLastMemberInGroup: what to do with a group if the object is its last member:\n     - delete: remove the group where it is used (using actionIfLastMemberInRule, also for nested groups) and delete it\n     - skip: keep the object in this group\n  example: 'actions=removeWhereUsed:disable,skip'"
            },
            "replace-ip-by-mt-like-object": {
                "name": "replace-IP-by-MT-like-Object",
                "MainFunction": {}
            },
            "replace-object-by-ip": {
                "name": "replace-Object-by-IP",
                "MainFunction": {}
            },
            "replacebymembers": {
                "name": "replaceByMembers",
                "MainFunction": {},
                "args": {
                    "keepgroupname": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "tag",
                            "description"
                        ],
                        "help": "- replaceByMembersAndDelete:tag -> create Tag with name from AddressGroup name and add to the object\n- replaceByMembersAndDelete:description -> create Tag with name from AddressGroup name and add to the object\n"
                    }
                }
            },
            "replacebymembersanddelete": {
                "name": "replaceByMembersAndDelete",
                "MainFunction": {},
                "args": {
                    "keepgroupname": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "tag",
                            "description"
                        ],
                        "help": "- replaceByMembersAndDelete:tag -> create Tag with name from AddressGroup name and add to the object\n- replaceByMembersAndDelete:description -> create Tag with name from AddressGroup name and add to the object\n"
                    }
                }
            },
            "replacewithobject": {
                "name": "replaceWithObject",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "showip4mapping": {
                "name": "showIP4Mapping",
                "MainFunction": {}
            },
            "split-large-address-groups": {
                "name": "split-large-address-groups",
                "MainFunction": {},
                "args": {
                    "largeGroupsCount": {
                        "type": "string",
                        "default": "2490"
                    }
                }
            },
            "tag-add": {
                "name": "tag-Add",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-add-force": {
                "name": "tag-Add-Force",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-add_lower_level_object": {
                "name": "tag-add_lower_level_object",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-remove": {
                "name": "tag-Remove",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-remove-all": {
                "name": "tag-Remove-All",
                "section": "tag",
                "MainFunction": {}
            },
            "tag-remove-regex": {
                "name": "tag-Remove-Regex",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "regex": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "upload-address-2cloudmanager": {
                "name": "upload-address-2cloudmanager",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "panorama_file": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "dg_name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "upload-addressgroup-2cloudmanager": {
                "name": "upload-addressgroup-2cloudmanager",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "panorama_file": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "dg_name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "value-host-object-add-netmask-m32": {
                "name": "value-host-object-add-netmask-m32",
                "MainFunction": {}
            },
            "value-replace": {
                "name": "value-replace",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "1.1.1."
                    },
                    "replace": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "2.2.2."
                    }
                },
                "help": "search for a full or partial value and replace; example \"actions=value-replace:1.1.1.,2.2.2.\" it is recommend to use additional filter: \"filter=(value string.regex \/^1.1.1.\/)\"\n                \"actions=value-replace:$$netmask.32$$,$$netmask.blank32$$\"\n    "
            },
            "value-set": {
                "name": "value-set",
                "MainFunction": {},
                "args": {
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "the new value; '\/' written as '\/\/' or $$forwardslash$$, ':' (IPv6) as $$colon$$"
                    },
                    "type": {
                        "type": "string",
                        "default": "",
                        "help": "ip-netmask, ip-range, ip-wildcard or fqdn; empty: the type stays"
                    }
                },
                "help": "sets the value (and the type) of an address object. Examples: 'actions=value-set:10.0.0.0\/\/24', 'actions=value-set:www.example.com,fqdn', 'actions=value-set:2001$$colon$$db8$$colon$$$$colon$$1,ip-netmask'"
            },
            "value-set-ip-for-fqdn": {
                "name": "value-set-ip-for-fqdn",
                "MainFunction": {}
            },
            "value-set-reverse-dns": {
                "name": "value-set-reverse-dns",
                "MainFunction": {}
            },
            "z_beta_summarize": {
                "name": "z_BETA_summarize",
                "MainFunction": {}
            }
        },
        "filter": {
            "description": {
                "operators": {
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "ip.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object IP value describe multiple IP addresses; e.g. ip-range: 10.0.0.0-10.0.0.255 will match \"ip.count > 200\"",
                        "ci": {
                            "fString": "(%PROP% 5)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "member.name": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "members.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% -)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% new test 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% new test 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.wrong.characters": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "possible variables to bring in as argument: $$value$$ \/ $$ipv4$$ \/ $$ipv6$$ \/ $$value.no-netmask$$ \/ $$netmask$$ \/ $$netmask.blank32$$",
                        "ci": {
                            "fString": "(%PROP% \/n-\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "same.as.region.predefined": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name.length": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 63)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "netmask": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 27)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.group.as.member": {
                        "Function": {},
                        "arg": false
                    },
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.member.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is a direct member of the group specified in argument (members of sub-groups: is.recursive.member.of)",
                        "ci": {
                            "fString": "(%PROP% shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.group": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.misconfigured": {
                        "Function": {},
                        "arg": false,
                        "help": "the name names another IPv4 value than the object has (ip-netmask: address \/ prefix, ip-range: start \/ end, fqdn with an IPv4 address in the name)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.missconfigured": {
                        "deprecated": "this filter \"object is.missconfigured\" is deprecated, you should use \"object is.misconfigured\" instead!",
                        "help": "deprecated, use is.misconfigured",
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.region": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.dynamic": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ip-range": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ip-netmask": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.fqdn": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.edl": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ip-wildcard": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ipv4": {
                        "Function": {},
                        "arg": false
                    },
                    "is.ipv6": {
                        "Function": {},
                        "arg": false
                    },
                    "is.recursive.member.of": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp-in-grp-test-1)",
                            "input": "input\/panorama-8.0-merger.xml"
                        }
                    },
                    "is.variable": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable ($name) - the placeholder of a rule \/ group, or an address object with a variable as value"
                    },
                    "is.variable.undefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable no definition serves where it is used (no folder \/ device of its place defines it)"
                    },
                    "is.variable.missing.on.device": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable that at least one firewall \/ deployment of its place gets no value for"
                    },
                    "is.variable.unattached": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable used in a snippet attached to no folder \/ device (no firewall gets a value)"
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocationcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocationtype": {
                "operators": {
                    "is.template": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only.template": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.templatestack": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.devicegroup": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only.devicegroup": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.virtualsystem": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only.virtualsystem": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object locationtype is Template or TemplateStack",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject": {
                "operators": {
                    "tag.has": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobjectname": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if RUE if object name matches only refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.recursive": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.rulestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only.rulestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.addressstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only.addressstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.logicalrouterstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.virtualrouterstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tunnelifstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.gpgatewaystore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ikegatewaystore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ethernetifstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.gpportalstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.gretunnelstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.loopbackifstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.vlanifstore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.zonestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "all.interfacestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tag": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "argObjectFinder": {},
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% test)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/grp\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "argObjectFinder": {},
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tag.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "value": {
                "operators": {
                    "string.eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "ip4.match.exact": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "ip4.match.exact.from.file": {
                        "Function": {},
                        "arg": true
                    },
                    "ip4.included-in": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml",
                            "help": "value ip4.included-in 1.1.1.1 or also possible with a variable 'value ip4.included-inl RFC1918' to cover all IPv4 private addresses"
                        }
                    },
                    "ip4.includes-full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml",
                            "help": "value ip4.included-in 1.1.1.1 or also possible with a variable 'value ip4.included-in RFC1918' to cover all IPv4 private addresses"
                        }
                    },
                    "ip4.includes-full-or-partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml",
                            "help": "value ip4.includes-full-or-partial 1.1.1.1 or also possible with a variable 'value ip4.includes-full-or-partial RFC1918' to cover all IPv4 private addresses"
                        }
                    },
                    "ip6.match.exact.from.file": {
                        "Function": {},
                        "arg": true
                    },
                    "ip6.included-in.from.file": {
                        "Function": {},
                        "arg": true
                    },
                    "ip6.includes-full.from.file": {
                        "Function": {},
                        "arg": true
                    },
                    "ip6.includes-full-or-partial.from.file": {
                        "Function": {},
                        "arg": true
                    },
                    "string.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.included-in.name": {
                        "Function": {},
                        "arg": false
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "has.wrong.network": {
                        "Function": {},
                        "arg": false
                    },
                    "netmask.blank32": {
                        "Function": {},
                        "arg": false
                    }
                }
            }
        }
    },
    "address-merger": {
        "name": "address-merger",
        "action": [],
        "filter": []
    },
    "addressgroup-merger": {
        "name": "addressgroup-merger",
        "action": [],
        "filter": []
    },
    "appid-enabler": {
        "name": "appid-enabler",
        "action": [],
        "filter": []
    },
    "appid-toolbox": {
        "name": "appid-toolbox",
        "action": [],
        "filter": []
    },
    "application": {
        "name": "application",
        "action": {
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "detail-entry-add": {
                "name": "detail-entry-add",
                "MainFunction": {},
                "args": {
                    "list": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "custom application: port; group: member; filter: category, subcategory, technology, risk, tag, exclude"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds an entry: the default port of a custom application (tcp\/80,443 - '\/' and ',' as aliases), a member of an application group, a category \/ subcategory \/ technology \/ risk \/ tag \/ excluded application of an application filter. Example: 'actions=detail-entry-add:port,tcp$$forwardslash$$8443'"
            },
            "detail-entry-remove": {
                "name": "detail-entry-remove",
                "MainFunction": {},
                "args": {
                    "list": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an entry (see detail-entry-add); the last member of a group stays"
            },
            "detail-option-set": {
                "name": "detail-option-set",
                "MainFunction": {},
                "args": {
                    "option": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "custom application: category, subcategory, technology, description, timeout, tcp-timeout, udp-timeout, tcp-half-closed-timeout, tcp-time-wait-timeout, risk, evasive-behavior, consume-big-bandwidth, used-by-malware, able-to-transfer-files, has-known-vulnerabilities, tunnels-other-apps, prone-to-misuse, pervasive-use, file-type-ident, virus-ident, data-ident, parent-app, ip-protocol - application filter: evasive, excessive-bandwidth-use, used-by-malware, transfers-files, has-known-vulnerabilities, tunnels-other-apps, prone-to-misuse, pervasive"
                    },
                    "value": {
                        "type": "string",
                        "default": "",
                        "help": "empty: removed (description, timeouts, parent-app, ip-protocol); yes \/ no for the characteristics"
                    }
                },
                "help": "an option of a custom application (category, subcategory, technology, risk, description, timeouts, characteristics, content scanning, parent-app, ip-protocol) or a characteristic of an application filter. Example: 'actions=detail-option-set:risk,4'"
            },
            "display": {
                "name": "display",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict"
                        ]
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a custom application, application group or filter and every rule \/ group that uses it"
            }
        },
        "filter": {
            "alg-disable-capability": {
                "operators": {
                    "is.available": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "apptag": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% Web App)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "category": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% networking)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "characteristic": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% evasive) ",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "decoder": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% http)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "ip-protocol": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% evasive) ",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.application-group": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.application-filter": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.application-custom": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.container": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.member": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "risk": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "subcategory": {
                "operators": {
                    "is.ip-protocol": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% file-sharing)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tcp": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 80)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tcp_half_closed_timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tcp_secure": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tcp_time_wait_timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tcp_timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "technology": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% evasive) ",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tunnelapp": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "type": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% application-group)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "udp": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 53)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "udp_secure": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "udp_timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "bpa-generator": {
        "name": "bpa-generator",
        "action": [],
        "filter": []
    },
    "certificate": {
        "name": "certificate",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "ca": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if the certificate is a CA (<ca>yes<\/ca> of the configuration or basicConstraints CA:TRUE)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "chain": {
                "operators": {
                    "is.incomplete": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if an issuer of the chain is not in the configuration (its key can not be checked here)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "chain-ca-curve": {
                "operators": {
                    "is.p256": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if a CA of the chain (the certificate itself when it is a CA, its issuers in the configuration) has an ECDSA P-256 key - Chrome distrusts such CA keys from 2027-03-15 (CertificateChain::CHROME_P256_DISTRUST)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "expired": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% -)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% new test 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% new test 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "publickey-algorithm": {
                "operators": {
                    "is.rsa": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.ec": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "publickey-curve": {
                "operators": {
                    "is.p256": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if the public key is EC with the curve P-256 (prime256v1 \/ secp256r1)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.p384": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if the public key is EC with the curve P-384 (secp384r1)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.p521": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if the public key is EC with the curve P-521 (secp521r1)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the public key is EC with this curve: P-256 \/ secp256r1 \/ prime256v1, P-384, P-521 or an OpenSSL name",
                        "ci": {
                            "fString": "(%PROP% P-256)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "publickey-hash": {
                "operators": {
                    "is.sha1": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.sha256": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.sha384": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.sha512": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object hash value matches \"publickey-hash >= 256\" || \"publickey-hash < sha256\"",
                        "ci": {
                            "fString": "(%PROP% 5)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "publickey-length": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "used-by": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if the certificate is used: SSL\/TLS service profile, SSL decryption (forward trust \/ untrust, trusted root CA, inbound inspection), certificate profile",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.text": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if a use of the certificate contains this text, e.g. \"GlobalProtect\", \"forward trust\", \"management\"",
                        "ci": {
                            "fString": "(%PROP% GlobalProtect)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "certificate-profile": {
        "name": "certificate-profile",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "ca": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% RootCA)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/root\/i)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.unresolved": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% -)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% new test 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% new test 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "setting": {
                "operators": {
                    "is.yes": {
                        "Function": {},
                        "arg": true,
                        "help": "setting name, e.g. use-ocsp, use-crl, block-expired-cert, block-unknown-cert",
                        "ci": {
                            "fString": "(%PROP% block-expired-cert)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "chainguard": {
        "name": "chainguard",
        "action": [],
        "filter": []
    },
    "config-anonymize": {
        "name": "config-anonymize",
        "action": [],
        "filter": []
    },
    "config-commit": {
        "name": "config-commit",
        "action": [],
        "filter": []
    },
    "config-download-all": {
        "name": "config-download-all",
        "action": [],
        "filter": []
    },
    "config-section": {
        "name": "config-section",
        "action": [],
        "filter": []
    },
    "config-size": {
        "name": "config-size",
        "action": [],
        "filter": []
    },
    "config-split": {
        "name": "config-split",
        "action": [],
        "filter": []
    },
    "config-validation": {
        "name": "config-validation",
        "action": [],
        "filter": []
    },
    "custom-report": {
        "name": "custom-report",
        "action": [],
        "filter": []
    },
    "custom-url-category-merger": {
        "name": "custom-url-category-merger",
        "action": [],
        "filter": []
    },
    "device": {
        "name": "device",
        "action": {
            "addressstore-rewrite": {
                "name": "addressstore-rewrite",
                "GlobalInitFunction": {},
                "MainFunction": {}
            },
            "authkey-add": {
                "name": "authkey-add",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "authkey-name": {
                        "type": "string",
                        "default": "pan-os-php-authkey"
                    },
                    "lifetime": {
                        "type": "string",
                        "default": "86400"
                    }
                },
                "help": "This Action is displaying the default authkey available in the Panorama"
            },
            "authkey-display-all": {
                "name": "authkey-display-all",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "help": "This Action is displaying the default authkey available in the Panorama"
            },
            "authkey-display-default": {
                "name": "authkey-display-default",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "help": "This Action is displaying the default authkey available in the Panorama"
            },
            "authkey-set": {
                "name": "authkey-set",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "authkey": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "This Action is displaying the actual logged in admin sessions"
            },
            "cleanuprule-create-bp": {
                "name": "cleanuprule-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "logprof": {
                        "type": "string",
                        "default": "default",
                        "help": "LogForwardingProfile name"
                    }
                }
            },
            "defaultsecurityrule-create-bp": {
                "name": "defaultsecurityRule-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "logprof": {
                        "type": "string",
                        "default": "default",
                        "help": "LogForwardingProfile name"
                    }
                }
            },
            "defaultsecurityrule-remove-override": {
                "name": "defaultsecurityrule-remove-override",
                "GlobalInitFunction": {},
                "MainFunction": {}
            },
            "defaultsecurityrule-securityprofile-setalert": {
                "name": "defaultsecurityrule-securityprofile-setAlert",
                "GlobalInitFunction": {},
                "MainFunction": {}
            },
            "devicegroup-addserial": {
                "name": "devicegroup-addserial",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "serial": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "devicegroup-create": {
                "name": "devicegroup-create",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "parentdg": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "devicegroup-delete": {
                "name": "devicegroup-delete",
                "MainFunction": {}
            },
            "devicegroup-removeserial": {
                "name": "devicegroup-removeserial",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "serial": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "devicegroup-removeserial-any": {
                "name": "devicegroup-removeserial-any",
                "MainFunction": {}
            },
            "devicegroup-setparentdg": {
                "name": "devicegroup-setparentdg",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "parentdg": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "display": {
                "name": "display",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "listserial": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "display-ancestor-precedence-impact": {
                "name": "display-ancestor-precedence-impact",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*none*"
                    }
                },
                "help": "offline report: what changes on the firewalls of each device group when Panorama setting\n'ancestor-objects-take-precedence' is switched (no -> yes or yes -> no, depending on the current value)\noptional: filename=report.csv"
            },
            "display-devicegroup-firewalls": {
                "name": "display-devicegroup-firewalls",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "false",
                        "help": "HTML table of the firewalls (optional, without: only on screen \/ JSON). Select the device group with devicetype=devicegroup 'filter=(name eq IDMZ)'"
                    }
                }
            },
            "display-shadowrule": {
                "name": "display-shadowrule",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "exportToExcel": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "define an argument with filename to also store shadow rule to an excel\/html speardsheet file"
                    }
                }
            },
            "display-variable-check": {
                "name": "display-variable-check",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exportinventorytoexcel": {
                "name": "exportInventoryToExcel",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "only usable with 'devicetype=manageddevice'"
                    }
                }
            },
            "exportlicensetoexcel": {
                "name": "exportLicenseToExcel",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "only usable with 'devicetype=manageddevice'"
                    }
                }
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "Panorama, device groups: the rows are in the order of the device group tree, by name, the names indented; the first row is 'shared' (not with a filter). At the end parent, dg_level (top device group = 1, the one below it 2, \u2026; shared: ---; the filter level counts shared as 1, so it is one higher) and path.\nSCM \/ Prisma Access (devicetype=container \/ snippet \/ devicecloud \/ deviceonprem): columns of their own instead of the Panorama ones: display_name (the name Strata Cloud Manager shows: Global for All, All Firewalls for ngfw-shared, GlobalProtect for Mobile Users, the host name of a firewall; name stays the name of the API, for filters and commands), type, parent, snippets, attached to, reached_devices (the firewalls \/ Prisma Access deployments that get the configuration; a deployment that is not set up is left out; it is marked '(not known)' when the configuration does not say it), reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment: GlobalProtect for Mobile Users) and reached_devices_count; at the end folder_level (ngfw-shared = 0, a folder in it 1, \u2026), firewalls (host name and serial number of the firewalls directly in the folder), firewalls_model and firewalls_software_version (line for line; '---': not known) and path. The rows are in the order of the folder tree as Strata Cloud Manager shows it (Prisma Access first, the firewalls of a folder by host name, folders by name), the names indented; devicetype=container,devicecloud,deviceonprem shows the deployments and firewalls below their folder, 'filter=!(folder is.not.deployed)' leaves out the deployments that are not set up. Snippets are sorted by type ( snippet, snippet (predefined), snippet (readonly) ), then by name.\npipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "Panorama, device groups: the rows are in the order of the device group tree, by name, the names indented; the first row is 'shared' (not with a filter). At the end parent, dg_level (top device group = 1, the one below it 2, \u2026; shared: ---; the filter level counts shared as 1, so it is one higher) and path.\nSCM \/ Prisma Access (devicetype=container \/ snippet \/ devicecloud \/ deviceonprem): columns of their own instead of the Panorama ones: display_name (the name Strata Cloud Manager shows: Global for All, All Firewalls for ngfw-shared, GlobalProtect for Mobile Users, the host name of a firewall; name stays the name of the API, for filters and commands), type, parent, snippets, attached to, reached_devices (the firewalls \/ Prisma Access deployments that get the configuration; a deployment that is not set up is left out; it is marked '(not known)' when the configuration does not say it), reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment: GlobalProtect for Mobile Users) and reached_devices_count; at the end folder_level (ngfw-shared = 0, a folder in it 1, \u2026), firewalls (host name and serial number of the firewalls directly in the folder), firewalls_model and firewalls_software_version (line for line; '---': not known) and path. The rows are in the order of the folder tree as Strata Cloud Manager shows it (Prisma Access first, the firewalls of a folder by host name, folders by name), the names indented; devicetype=container,devicecloud,deviceonprem shows the deployments and firewalls below their folder, 'filter=!(folder is.not.deployed)' leaves out the deployments that are not set up. Snippets are sorted by type ( snippet, snippet (predefined), snippet (readonly) ), then by name.\npipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "find-zone-from-ip": {
                "name": "find-zone-from-ip",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*noDefault*",
                        "help": "Please bring in an IP-Address, to find the corresponding Zone."
                    },
                    "virtualRouter": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "Can optionally be provided if script cannot find which virtualRouter it should be using (ie: there are several VR in same VSYS)"
                    },
                    "template": {
                        "type": "string",
                        "default": "*notPanorama*",
                        "help": "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden or if you are not using Templates then you will want load firewall config in lieu of specifying a template. \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then specify file@\/folderXYZ\/config.xml."
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "specify vsys when script cannot autodetermine it or when you when to manually override"
                    }
                },
                "help": "This Action will use routing tables to resolve zones. When the program cannot find all parameters by itself (like vsys or template name you will have to manually provide them.\n\nUsage examples:\n\n    - find-zone-from-ip:8.8.8.8\n    - find-zone-from-ip:8.8.8.8,vr1\n    - find-zone-from-ip:8.8.8.8,vr3,api@0011C890C,vsys1\n    - find-zone-from-ip:8.8.8.8,vr5,Datacenter_template\n    - find-zone-from-ip:8.8.8.8,vr3,file@firewall.xml,vsys1\n"
            },
            "geoip-check": {
                "name": "geoIP-check",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "checkIP": {
                        "type": "string",
                        "default": "8.8.8.8",
                        "help": "checkIP is IPv4 or IPv6 host address"
                    }
                }
            },
            "logforwardingprofile-create-bp": {
                "name": "logforwardingprofile-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "shared": {
                        "type": "bool",
                        "default": "false",
                        "help": "if set to true; LogForwardingProfile is create at SHARED level; at least one DG must be available"
                    }
                }
            },
            "manageddevice-create": {
                "name": "manageddevice-create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "serial": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "manageddevice-delete": {
                "name": "manageddevice-delete",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "serial": {
                        "type": "string",
                        "default": "false"
                    },
                    "force": {
                        "type": "bool",
                        "default": "false",
                        "help": "decommission Manageddevice, also if used on Device-Group or Template-stack"
                    }
                }
            },
            "manageddevice-delete-any": {
                "name": "manageddevice-delete-any",
                "MainFunction": {},
                "args": {
                    "force": {
                        "type": "bool",
                        "default": "false",
                        "help": "decommission Manageddevice, also if used on Device-Group or Template-stack"
                    },
                    "debug": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "rename-wrong-characters": {
                "name": "rename-wrong-characters",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "string",
                        "default": "no"
                    }
                },
                "help": "enable function: possible values: 'yes' or 'no'"
            },
            "sharedgateway-delete": {
                "name": "sharedgateway-delete",
                "MainFunction": {}
            },
            "sharedgateway-migrate-to-vsys": {
                "name": "sharedgateway-migrate-to-vsys",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "sp_spg-create-alert-only-bp": {
                "name": "sp_spg-create-alert-only-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "shared": {
                        "type": "bool",
                        "default": "false",
                        "help": "if set to true; securityProfiles are create at SHARED level; at least one DG must be available"
                    }
                }
            },
            "sp_spg-create-bp": {
                "name": "sp_spg-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "shared": {
                        "type": "bool",
                        "default": "false",
                        "help": "if set to true; securityProfiles are create at SHARED level; at least one DG must be available"
                    },
                    "sp-name": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "if set, only ironskillet SP called 'Outbound' are created with the name defined"
                    }
                }
            },
            "system-admin-session": {
                "name": "system-admin-session",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "action": {
                        "type": "string",
                        "default": "display"
                    },
                    "idle-since-hours": {
                        "type": "string",
                        "default": "8"
                    }
                },
                "help": "This Action is displaying the actual logged in admin sessions | possible action 'display' 'delete'"
            },
            "system-mgt-config_users": {
                "name": "system-mgt-config_users",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "help": "This Action will display the configured Admin users on the Device"
            },
            "system-restart": {
                "name": "system-restart",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "help": "This Action is rebooting the Device"
            },
            "telemetry-enable": {
                "name": "telemetry-enable",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "string",
                        "default": "no"
                    }
                },
                "help": "enable function: possible values: 'yes' or 'no'"
            },
            "template-add": {
                "name": "template-add",
                "MainFunction": {},
                "args": {
                    "templateName": {
                        "type": "string",
                        "default": "false"
                    },
                    "position": {
                        "type": "string",
                        "default": "bottom"
                    }
                }
            },
            "template-clone": {
                "name": "template-clone",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "template-create": {
                "name": "template-create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "template-create-vsys": {
                "name": "template-create-vsys",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "vsys-name": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "template-delete": {
                "name": "template-delete",
                "MainFunction": {}
            },
            "template-remove": {
                "name": "template-remove",
                "MainFunction": {},
                "args": {
                    "templateName": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "templatestack-addserial": {
                "name": "templatestack-addserial",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "serial": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "templatestack-clone": {
                "name": "templatestack-clone",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "templatestack-create": {
                "name": "templatestack-create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "templatestack-delete": {
                "name": "templatestack-delete",
                "MainFunction": {}
            },
            "templatestack-removeserial": {
                "name": "templatestack-removeserial",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "false"
                    },
                    "serial": {
                        "type": "string",
                        "default": "null"
                    }
                }
            },
            "templatestack-removeserial-any": {
                "name": "templatestack-removeserial-any",
                "MainFunction": {}
            },
            "threat-report-bp-change-plan": {
                "name": "threat-report-bp-change-plan",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "csvfilename": {
                        "type": "string",
                        "default": "bp_threat_report.csv"
                    },
                    "days": {
                        "type": "string",
                        "default": "30"
                    }
                },
                "help": "enable function: possible values: 'yes' or 'no'"
            },
            "variable-remove": {
                "name": "variable-remove",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "serial": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "variable-set": {
                "name": "variable-set",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "type": {
                        "type": "string",
                        "default": "ip-netmask"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "serial": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "template stack: the variable of this firewall (override)"
                    },
                    "description": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "virtualsystem-delete": {
                "name": "virtualsystem-delete",
                "MainFunction": {}
            },
            "xml-extract": {
                "name": "xml-extract",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "zoneprotectionprofile-create-bp": {
                "name": "zoneprotectionprofile-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {}
            },
            "zpp-create-alert-only-bp": {
                "name": "zpp-create-alert-only-bp",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "zpp-availability-validation": {
                        "type": "bool",
                        "default": "false",
                        "help": "if set to true; the script validate if already another ZPP is available, if available no creation of ZPP"
                    }
                }
            },
            "zpp-create-bp": {
                "name": "zpp-create-bp",
                "GlobalInitFunction": {},
                "MainFunction": {}
            }
        },
        "filter": {
            "devicegroup": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.vsys": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.template-name-reference": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "with-no-serial": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "folder": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "help": "SCM \/ Prisma Access (devicetype=container): TRUE for a folder with no firewall and no Prisma Access deployment in it or in the folders below it - what it holds is pushed nowhere. A Prisma Access deployment (Remote Networks, Mobile Users, \u2026) counts as used, except one that is not set up: an export with the Prisma Access areas says it. e.g. 'filter=(folder is.unused)'"
                    },
                    "is.not.deployed": {
                        "Function": {},
                        "arg": false,
                        "help": "SCM \/ Prisma Access (devicetype=container,devicecloud): TRUE for a Prisma Access deployment that is not set up, and for a folder of the Prisma Access part with no deployment in it or below it that is set up. FALSE for every other folder, and when the configuration does not say it (an export with the Prisma Access areas does). e.g. the folders with the deployments that are set up: 'devicetype=container,devicecloud' 'filter=!(folder is.not.deployed)'"
                    }
                }
            },
            "level": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "help": "level in the hierarchy (shared = 1, top device group = 2, \u2026); a firewall \/ template stack \/ template: one of the levels of its device groups. ie: (level >= 3)",
                        "ci": {
                            "fString": "(%PROP% 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "manageddevice": {
                "operators": {
                    "with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches \/ is child the one specified in argument",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "snippet": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "help": "SCM \/ Prisma Access (devicetype=snippet): TRUE for a snippet that is attached to no firewall, no Prisma Access deployment and no folder that has one in it or below it (see 'folder is.unused') - also a snippet that is attached to nothing. The predefined objects of SCM ('predefined-snippet') are available everywhere and count as used. e.g. 'filter=(snippet is.unused)'"
                    }
                }
            },
            "template": {
                "operators": {
                    "has-multi-vsys": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "manageddevice.all.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the template (through any template stack) or the template-stack is listed in the file, one serial per line, e.g. 'filter=(template manageddevice.all.in.file FILENAME)'"
                    },
                    "manageddevice.all.in.list": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the template (through any template stack) or the template-stack is listed, e.g. 'filter=(template manageddevice.all.in.list serial1,serial2)'"
                    },
                    "manageddevice.all.with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when the template (through any template stack) or the template-stack reaches at least one firewall and none of these firewalls is assigned to a device group, e.g. 'filter=(template manageddevice.all.with-no-dg)'"
                    },
                    "manageddevice.with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when at least one firewall that receives the template (through any template stack) or the template-stack is not assigned to a device group, e.g. 'filter=(template manageddevice.with-no-dg)'"
                    }
                }
            },
            "templatestack": {
                "operators": {
                    "has.member": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "device-config-bundle": {
        "name": "device-config-bundle",
        "action": [],
        "filter": []
    },
    "dhcp": {
        "name": "dhcp",
        "action": {
            "dhcp-server-reservation": {
                "name": "dhcp-server-reservation",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "false"
                    },
                    "mac": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "dns-set": {
                "name": "dns-Set",
                "MainFunction": {},
                "args": {
                    "primary": {
                        "type": "string",
                        "default": ""
                    },
                    "secondary": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "DNS servers; empty: removed"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "gateway-set": {
                "name": "gateway-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "default gateway; empty: removed"
            },
            "ip-pool-add": {
                "name": "ip-pool-Add",
                "MainFunction": {},
                "args": {
                    "pool": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "a range (10.0.0.10-10.0.0.99) or a network (\/\/ is a \/)"
                    }
                },
                "help": "add an IP pool"
            },
            "ip-pool-remove": {
                "name": "ip-pool-Remove",
                "MainFunction": {},
                "args": {
                    "pool": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove an IP pool"
            },
            "lease-set": {
                "name": "lease-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "unlimited",
                            "timeout"
                        ]
                    },
                    "minutes": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "lease"
            },
            "mode-set": {
                "name": "mode-Set",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "auto",
                            "enabled",
                            "disabled"
                        ]
                    }
                },
                "help": "DHCP server mode"
            },
            "relay-server-add": {
                "name": "relay-server-Add",
                "MainFunction": {},
                "args": {
                    "server": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "add a DHCP relay server"
            },
            "relay-server-remove": {
                "name": "relay-server-Remove",
                "MainFunction": {},
                "args": {
                    "server": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove a DHCP relay server"
            },
            "relay-set": {
                "name": "relay-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "DHCP relay (IPv4)"
            },
            "reservation-add": {
                "name": "reservation-Add",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mac": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "e.g. 00-11-22-33-44-55"
                    },
                    "description": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "reserve an address for a MAC"
            },
            "reservation-remove": {
                "name": "reservation-Remove",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove a reserved address"
            },
            "subnet-mask-set": {
                "name": "subnet-mask-Set",
                "MainFunction": {},
                "args": {
                    "mask": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "subnet mask; empty: removed"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "diff": {
        "name": "diff",
        "action": [],
        "filter": []
    },
    "dns-rule": {
        "name": "dns-rule",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-xml": {
                "name": "display-xml",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            }
        },
        "filter": {
            "action": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% reset-both )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "log-level": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% default )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "packet-capture": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% single-packet )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "download-predefined": {
        "name": "download-predefined",
        "action": [],
        "filter": []
    },
    "edl": {
        "name": "edl",
        "action": {
            "certificate-profile-set": {
                "name": "certificate-profile-set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "name of the certificate profile, none: removed"
                    }
                },
                "help": "the certificate profile that checks the server of an https source. Example: 'actions=certificate-profile-set:none'"
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "the description of the list (empty: removed); in the type element of the EDL"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exception-add": {
                "name": "exception-add",
                "MainFunction": {},
                "args": {
                    "entry": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "an entry of the list the firewall ignores (IP, domain, URL). Example: 'actions=exception-add:192.0.2.10'"
            },
            "exception-remove": {
                "name": "exception-remove",
                "MainFunction": {},
                "args": {
                    "entry": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an entry of the exception list"
            },
            "expand-domain-set": {
                "name": "expand-domain-set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "type domain: also the subdomains of every entry. Example: 'actions=expand-domain-set:true'"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch"
                        ]
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames the list and every rule that uses it (as source \/ destination)"
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "recurring-set": {
                "name": "recurring-set",
                "MainFunction": {},
                "args": {
                    "interval": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "five-minute",
                            "hourly",
                            "daily",
                            "weekly",
                            "monthly"
                        ]
                    },
                    "at": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "daily \/ weekly \/ monthly: the hour 0-23"
                    },
                    "day": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "weekly: monday \u2026 sunday; monthly: 1-31"
                    }
                },
                "help": "how often the firewall reads the list. Example: 'actions=recurring-set:hourly', 'actions=recurring-set:weekly,3,monday'"
            },
            "source-set": {
                "name": "source-set",
                "MainFunction": {},
                "args": {
                    "source": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "the URL of the list (predefined types: the name of the predefined list). ':' and '\/' as aliases. Example: 'actions=source-set:https$$colon$$$$forwardslash$$$$forwardslash$$lists.example.com$$forwardslash$$ip.txt'"
            },
            "type-set": {
                "name": "type-set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ip",
                            "domain",
                            "url",
                            "imsi",
                            "imei",
                            "predefined-ip",
                            "predefined-url"
                        ]
                    },
                    "source": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "needed when the source does not fit the new type (URL \/ name of a predefined list)"
                    }
                },
                "help": "the type of the list: ip, domain, url, imsi, imei, predefined-ip, predefined-url. Example: 'actions=type-set:domain' or 'actions=type-set:predefined-ip,panw-bulletproof-ip-list'"
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "type": {
                "operators": {
                    "is.ip": {
                        "Function": {},
                        "arg": false
                    },
                    "is.url": {
                        "Function": {},
                        "arg": false
                    },
                    "is.domain": {
                        "Function": {},
                        "arg": false
                    },
                    "is.imei": {
                        "Function": {},
                        "arg": false
                    },
                    "is.imsi": {
                        "Function": {},
                        "arg": false
                    },
                    "is.predefined-ip": {
                        "Function": {},
                        "arg": false
                    },
                    "is.predefined-url": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "url": {
                "operators": {
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "gcp": {
        "name": "gcp",
        "action": [],
        "filter": []
    },
    "gp-gateway": {
        "name": "gp-gateway",
        "action": {
            "client-access-route-add": {
                "name": "client-access-route-Add",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "add access route (split tunnel) of a client setting"
            },
            "client-access-route-remove": {
                "name": "client-access-route-Remove",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "remove access route (split tunnel) of a client setting"
            },
            "client-exclude-access-route-add": {
                "name": "client-exclude-access-route-Add",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "add excluded access route (split tunnel) of a client setting"
            },
            "client-exclude-access-route-remove": {
                "name": "client-exclude-access-route-Remove",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "remove excluded access route (split tunnel) of a client setting"
            },
            "client-ip-pool-add": {
                "name": "client-ip-pool-Add",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "add IP pool of a client setting"
            },
            "client-ip-pool-remove": {
                "name": "client-ip-pool-Remove",
                "MainFunction": {},
                "args": {
                    "config": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "network (\/\/ is a \/), range or address object"
                    }
                },
                "help": "remove IP pool of a client setting"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "local-interface-set": {
                "name": "local-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "local interface (an interface of the vsys)"
            },
            "local-ip-set": {
                "name": "local-ip-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "",
                        "help": "IPv4 address with mask (\/\/ is a \/) or address object; empty: removed"
                    }
                },
                "help": "local IPv4 address"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "ssl-tls-profile-set": {
                "name": "ssl-tls-profile-Set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": "",
                        "help": "empty: removed"
                    }
                },
                "help": "SSL\/TLS service profile of the gateway"
            },
            "tunnel-interface-set": {
                "name": "tunnel-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "tunnel interface for remote users"
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "gp-portal": {
        "name": "gp-portal",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "local-interface-set": {
                "name": "local-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "local interface (an interface of the vsys)"
            },
            "local-ip-set": {
                "name": "local-ip-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "",
                        "help": "IPv4 address with mask (\/\/ is a \/) or address object; empty: removed"
                    }
                },
                "help": "local IPv4 address"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "ssl-tls-profile-set": {
                "name": "ssl-tls-profile-Set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": "",
                        "help": "empty: removed"
                    }
                },
                "help": "SSL\/TLS service profile of the portal"
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "gpgateway-tunnel": {
        "name": "gpgateway-tunnel",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "gratuitous-arp": {
        "name": "gratuitous-arp",
        "action": [],
        "filter": []
    },
    "gre-tunnel": {
        "name": "gre-tunnel",
        "action": {
            "copy-tos-set": {
                "name": "copy-tos-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "copy TOS header"
            },
            "disabled-set": {
                "name": "disabled-Set",
                "MainFunction": {},
                "args": {
                    "disabled": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "disable the tunnel"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "keep-alive-set": {
                "name": "keep-alive-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    },
                    "interval": {
                        "type": "string",
                        "default": "",
                        "help": "1-50 s; empty: kept"
                    },
                    "retry": {
                        "type": "string",
                        "default": "",
                        "help": "1-255; empty: kept"
                    },
                    "hold-timer": {
                        "type": "string",
                        "default": "",
                        "help": "1-64; empty: kept"
                    }
                },
                "help": "keep alive"
            },
            "local-interface-set": {
                "name": "local-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "local interface (it must exist)"
            },
            "local-ip-set": {
                "name": "local-ip-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "",
                        "help": "IPv4 address with mask (\/\/ is a \/) or address object; empty: removed"
                    }
                },
                "help": "local IP"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "peer-address-set": {
                "name": "peer-address-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "peer address"
            },
            "ttl-set": {
                "name": "ttl-Set",
                "MainFunction": {},
                "args": {
                    "ttl": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "1-255"
                    }
                },
                "help": "TTL"
            },
            "tunnel-interface-set": {
                "name": "tunnel-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "tunnel interface (it must exist)"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "html-merger": {
        "name": "html-merger",
        "action": [],
        "filter": []
    },
    "idmz-onboarding": {
        "name": "idmz-onboarding",
        "action": [],
        "filter": []
    },
    "ike-gateway": {
        "name": "ike-gateway",
        "action": {
            "disabled-set": {
                "name": "disabled-Set",
                "MainFunction": {},
                "args": {
                    "disabled": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "disable the gateway"
            },
            "display": {
                "name": "display",
                "MainFunction": {},
                "args": {
                    "psk-cleartext": {
                        "type": "bool",
                        "default": false
                    },
                    "master-key": {
                        "type": "string",
                        "default": "--default--"
                    }
                }
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "dpd-set": {
                "name": "dpd-Set",
                "MainFunction": {},
                "args": {
                    "ike-version": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ikev1",
                            "ikev2"
                        ]
                    },
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "dead peer detection of IKEv1 \/ IKEv2"
            },
            "exchange-mode-set": {
                "name": "exchange-mode-Set",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "auto",
                            "main",
                            "aggressive"
                        ]
                    }
                },
                "help": "IKEv1 exchange mode"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "PSKcleartext"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - PSKcleartext : show IKE gateway PSK in cleartext\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "PSKcleartext"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - PSKcleartext : show IKE gateway PSK in cleartext\n"
                    }
                }
            },
            "fragmentation-set": {
                "name": "fragmentation-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "IKEv2 fragmentation"
            },
            "ike-crypto-profile-set": {
                "name": "ike-crypto-profile-Set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "ike-version": {
                        "type": "string",
                        "default": "ikev2",
                        "choices": [
                            "ikev1",
                            "ikev2"
                        ]
                    }
                },
                "help": "IKE crypto profile of IKEv1 or IKEv2 - must exist in the location of the gateway or above it"
            },
            "local-id-set": {
                "name": "local-id-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "",
                        "choices": [
                            "",
                            "ipaddr",
                            "fqdn",
                            "ufqdn",
                            "keyid",
                            "dn"
                        ]
                    },
                    "id": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "local identification; type empty: removed"
            },
            "local-interface-set": {
                "name": "local-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "local interface of the gateway"
            },
            "local-ip-set": {
                "name": "local-ip-Set",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "local IP address (with mask, or address object); empty: removed"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "nat-traversal-set": {
                "name": "nat-traversal-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "NAT traversal"
            },
            "passive-mode-set": {
                "name": "passive-mode-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "passive mode"
            },
            "peer-address-set": {
                "name": "peer-address-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ip",
                            "fqdn",
                            "dynamic"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "peer address: ip (address or address object), fqdn, or dynamic"
            },
            "peer-id-set": {
                "name": "peer-id-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "",
                        "choices": [
                            "",
                            "ipaddr",
                            "fqdn",
                            "ufqdn",
                            "keyid",
                            "dn"
                        ]
                    },
                    "id": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "peer identification; type empty: removed"
            },
            "version-set": {
                "name": "version-Set",
                "MainFunction": {},
                "args": {
                    "version": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ikev1",
                            "ikev2",
                            "ikev2-preferred"
                        ]
                    }
                },
                "help": "IKE version"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "ike-profile": {
        "name": "ike-profile",
        "action": {
            "authentication-multiple-set": {
                "name": "authentication-multiple-Set",
                "MainFunction": {},
                "args": {
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "0-50 (0: off)"
                    }
                },
                "help": "IKEv2 authentication multiple"
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "dh-group-set": {
                "name": "dh-group-Set",
                "MainFunction": {},
                "args": {
                    "groups": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "one or more, separated by | (e.g. group14|group19)"
                    }
                },
                "help": "DH groups"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "encryption-set": {
                "name": "encryption-Set",
                "MainFunction": {},
                "args": {
                    "algorithms": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "one or more, separated by | (e.g. aes-256-cbc|aes-128-cbc)"
                    }
                },
                "help": "encryption algorithms"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "hash-set": {
                "name": "hash-Set",
                "MainFunction": {},
                "args": {
                    "algorithms": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "one or more, separated by | (e.g. sha256|sha384)"
                    }
                },
                "help": "authentication (hash) algorithms"
            },
            "lifetime-set": {
                "name": "lifetime-Set",
                "MainFunction": {},
                "args": {
                    "unit": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "seconds",
                            "minutes",
                            "hours",
                            "days"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "key lifetime"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            }
        },
        "filter": {
            "authentication": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% sha1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "dhgroup": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% group2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "encryption": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% aes-128-cbc)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "interface": {
        "name": "interface",
        "action": {
            "adjust-tcp-mss-set": {
                "name": "adjust-tcp-mss-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "adjust TCP MSS"
            },
            "ae-group-set": {
                "name": "ae-group-set",
                "MainFunction": {},
                "args": {
                    "newAE": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "comment-set": {
                "name": "comment-Set",
                "MainFunction": {},
                "args": {
                    "comment": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "comment; empty: removed"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-migration-warning": {
                "name": "display-migration-warning",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayreferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "interface-management-profile-set": {
                "name": "interface-management-profile-Set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "interface management profile - must exist in the location or above it; empty: removed"
            },
            "ip-add": {
                "name": "ip-Add",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "IPv4 address with mask (e.g. 10.0.0.1\/\/24 - \/\/ is a \/) or an address object"
                    }
                },
                "help": "add an IPv4 address (layer3 \/ loopback \/ tunnel \/ VLAN \/ sub-interface)"
            },
            "ip-remove": {
                "name": "ip-Remove",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove an IPv4 address"
            },
            "link-state-set": {
                "name": "link-state-Set",
                "MainFunction": {},
                "args": {
                    "state": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "auto",
                            "up",
                            "down"
                        ]
                    }
                },
                "help": "link state of an ethernet \/ aggregate interface"
            },
            "mtu-set": {
                "name": "mtu-Set",
                "MainFunction": {},
                "args": {
                    "mtu": {
                        "type": "string",
                        "default": "",
                        "help": "576-9216; empty: default"
                    }
                },
                "help": "MTU"
            },
            "name-rename": {
                "name": "name-Rename",
                "MainFunction": {},
                "args": {
                    "newName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "instead of '\/' use '$$' => 'actions=name-rename:ethernet1\/1' please use 'actions=name-rename:ethernet1$$1'"
                    }
                }
            },
            "remove": {
                "name": "remove",
                "MainFunction": {}
            },
            "replace_ipv4_objects_by_value": {
                "name": "replace_IPv4_objects_by_value",
                "MainFunction": {}
            },
            "replace_ipv6_objects_by_value": {
                "name": "replace_IPv6_objects_by_value",
                "MainFunction": {}
            },
            "tag-set": {
                "name": "tag-Set",
                "MainFunction": {},
                "args": {
                    "tag": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "1-4094"
                    }
                },
                "help": "VLAN tag of a sub-interface"
            },
            "type-aggregate-ethernet-set": {
                "name": "type-aggregate-ethernet-set",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "ipv4": {
                "operators": {
                    "includes": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 192.0.2.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "mgmt-profile": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(mgmt-profile has.from.query subquery1)' 'subquery1=(enabled-service has.telnet)'"
                    }
                }
            },
            "name": {
                "operators": {
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.subinterface": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.aggregate-group": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.layer3": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.layer2": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tunnel": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.virtual-wire": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.vlan": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "type": {
                "operators": {
                    "is.ethernet": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.aggregate": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "interface-management-profile": {
        "name": "interface-management-profile",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "permitted-ip-add": {
                "name": "permitted-ip-Add",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "address \/ network (e.g. 10.0.0.0\/\/24 - \/\/ is a \/)"
                    }
                },
                "help": "add a permitted IP"
            },
            "permitted-ip-remove": {
                "name": "permitted-ip-Remove",
                "MainFunction": {},
                "args": {
                    "ip": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove a permitted IP"
            },
            "service-set": {
                "name": "service-Set",
                "MainFunction": {},
                "args": {
                    "service": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ping",
                            "telnet",
                            "ssh",
                            "http",
                            "https",
                            "snmp",
                            "response-pages",
                            "http-ocsp",
                            "userid-service",
                            "userid-syslog-listener-ssl",
                            "userid-syslog-listener-udp"
                        ]
                    },
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "allow a service"
            }
        },
        "filter": {
            "enabled-service": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true
                    },
                    "has.only": {
                        "Function": {},
                        "arg": true
                    },
                    "has.ping": {
                        "Function": {},
                        "arg": false
                    },
                    "has.ssh": {
                        "Function": {},
                        "arg": false
                    },
                    "has.https": {
                        "Function": {},
                        "arg": false
                    },
                    "has.http": {
                        "Function": {},
                        "arg": false
                    },
                    "has.telnet": {
                        "Function": {},
                        "arg": false
                    },
                    "has.userid-service": {
                        "Function": {},
                        "arg": false
                    },
                    "has.response-pages": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "permitted-ip": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "ipsec-profile": {
        "name": "ipsec-profile",
        "action": {
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "dh-group-set": {
                "name": "dh-group-Set",
                "MainFunction": {},
                "args": {
                    "group": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "no-pfs or a group (e.g. group14)"
                    }
                },
                "help": "DH group (PFS)"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "esp-authentication-set": {
                "name": "esp-authentication-Set",
                "MainFunction": {},
                "args": {
                    "algorithms": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "one or more, separated by | (e.g. sha256 or none)"
                    }
                },
                "help": "ESP authentication algorithms"
            },
            "esp-encryption-set": {
                "name": "esp-encryption-Set",
                "MainFunction": {},
                "args": {
                    "algorithms": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "one or more, separated by | (e.g. aes-256-gcm|aes-128-gcm)"
                    }
                },
                "help": "ESP encryption algorithms (an AH profile becomes ESP)"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "lifesize-set": {
                "name": "lifesize-Set",
                "MainFunction": {},
                "args": {
                    "unit": {
                        "type": "string",
                        "default": "",
                        "choices": [
                            "",
                            "kb",
                            "mb",
                            "gb",
                            "tb"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "lifesize; unit empty: removed"
            },
            "lifetime-set": {
                "name": "lifetime-Set",
                "MainFunction": {},
                "args": {
                    "unit": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "seconds",
                            "minutes",
                            "hours",
                            "days"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "lifetime"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            }
        },
        "filter": {
            "authentication": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% sha1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "dhgroup": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% group2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "encryption": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% aes-128-cbc)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "ipsec-tunnel": {
        "name": "ipsec-tunnel",
        "action": {
            "anti-replay-set": {
                "name": "anti-replay-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "anti replay"
            },
            "copy-tos-set": {
                "name": "copy-tos-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "copy TOS header"
            },
            "disabled-set": {
                "name": "disabled-Set",
                "MainFunction": {},
                "args": {
                    "disabled": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "disable the tunnel"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "ike-gateway-set": {
                "name": "ike-gateway-Set",
                "MainFunction": {},
                "args": {
                    "gateway": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "IKE gateway - must exist in the location of the tunnel or above it"
            },
            "ipsec-crypto-profile-set": {
                "name": "ipsec-crypto-profile-Set",
                "MainFunction": {},
                "args": {
                    "profile": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "IPsec crypto profile - must exist in the location of the tunnel or above it"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "proxy-id-add": {
                "name": "proxy-id-Add",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "local": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "remote": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "add a proxy ID (protocol any)"
            },
            "proxy-id-remove": {
                "name": "proxy-id-Remove",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "remove a proxy ID"
            },
            "tunnel-interface-set": {
                "name": "tunnel-interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "tunnel interface"
            },
            "tunnel-monitor-set": {
                "name": "tunnel-monitor-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    },
                    "destination-ip": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "tunnel monitor (with a destination IP)"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "key-manager": {
        "name": "key-manager",
        "action": [],
        "filter": []
    },
    "ldap-query": {
        "name": "ldap-query",
        "action": [],
        "filter": []
    },
    "license": {
        "name": "license",
        "action": [],
        "filter": []
    },
    "log-profile": {
        "name": "log-profile",
        "action": {
            "create": {
                "name": "create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "logprofile-name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": "",
                        "help": "the new description (empty: removed); , : \/ | written as $$comma$$ $$colon$$ $$forwardslash$$ $$pipe$$"
                    }
                },
                "help": "sets (replaces) the description of an address, service, rule or security profile; empty: removed.\nExample: 'actions=description-set:web servers$$comma$$ DMZ'"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "enhanced-application-logging-set": {
                "name": "enhanced-application-logging-set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "enhanced application logging to Cortex Data Lake \/ Strata Logging Service"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "match-add": {
                "name": "match-add",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "logtype": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "traffic, threat, wildfire, url, data, tunnel, auth, decryption, dns-security, gtp, sctp"
                    },
                    "filter": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "All Logs (default) or a log filter, e.g. (severity geq high)"
                    },
                    "panorama": {
                        "type": "bool",
                        "default": "false"
                    }
                },
                "help": "a match list entry. Example: 'actions=match-add:threat-high,threat,(severity geq high),true'"
            },
            "match-remove": {
                "name": "match-remove",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes a match list entry"
            },
            "match-send-add": {
                "name": "match-send-add",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "kind": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "syslog",
                            "email",
                            "http",
                            "snmptrap"
                        ]
                    },
                    "profile": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "name of the server profile"
                    }
                },
                "help": "sends the logs of a match list entry to a server profile. Example: 'actions=match-send-add:threat-high,syslog,siem'"
            },
            "match-send-remove": {
                "name": "match-send-remove",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "kind": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "syslog",
                            "email",
                            "http",
                            "snmptrap"
                        ]
                    },
                    "profile": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "name of the server profile"
                    }
                },
                "help": "stops sending to a server profile. Example: 'actions=match-send-remove:threat-high,syslog,siem'"
            },
            "match-set": {
                "name": "match-set",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "field": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "log-type",
                            "filter",
                            "send-to-panorama",
                            "quarantine"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "one field of a match list entry. Example: 'actions=match-set:threat-high,send-to-panorama,yes'"
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch"
                        ]
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames the profile and every rule \/ zone that names it"
            }
        },
        "filter": {
            "filter": {
                "operators": {
                    "is.all-logs": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "send-to-panorama": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "type": {
                "operators": {
                    "auth.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "data.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "decryption.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "traffic.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "tunnel.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "url.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "wildfire.is.set": {
                        "Function": {},
                        "arg": false
                    },
                    "dns-security.is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            }
        }
    },
    "master-key": {
        "name": "master-key",
        "action": [],
        "filter": []
    },
    "maxmind-update": {
        "name": "maxmind-update",
        "action": [],
        "filter": []
    },
    "merger-possible-report": {
        "name": "merger-possible-report",
        "action": [],
        "filter": []
    },
    "object-merger": {
        "name": "object-merger",
        "action": [],
        "filter": []
    },
    "override-finder": {
        "name": "override-finder",
        "action": [],
        "filter": []
    },
    "panorama-move": {
        "name": "panorama-move",
        "action": [],
        "filter": []
    },
    "panw-data": {
        "name": "panw-data",
        "action": [],
        "filter": []
    },
    "playbook": {
        "name": "playbook",
        "action": [],
        "filter": []
    },
    "playbook-validation": {
        "name": "playbook-validation",
        "action": [],
        "filter": []
    },
    "profile": {
        "name": "profile",
        "action": {
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "protocoll-number-download": {
        "name": "protocoll-number-download",
        "action": [],
        "filter": []
    },
    "region": {
        "name": "region",
        "action": {
            "address-add": {
                "name": "address-add",
                "MainFunction": {},
                "args": {
                    "address": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "ip-netmask or ip-range, IPv4 or IPv6"
                    }
                },
                "help": "adds an address to the region. '\/' and ':' as aliases. Example: 'actions=address-add:192.0.2.0$$forwardslash$$24', 'actions=address-add:198.51.100.1-198.51.100.20'"
            },
            "address-remove": {
                "name": "address-remove",
                "MainFunction": {},
                "args": {
                    "address": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an address of the region"
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "geo-location-remove": {
                "name": "geo-location-remove",
                "MainFunction": {},
                "help": "removes the geo-location of the region"
            },
            "geo-location-set": {
                "name": "geo-location-set",
                "MainFunction": {},
                "args": {
                    "latitude": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "-90 .. 90"
                    },
                    "longitude": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "-180 .. 180"
                    }
                },
                "help": "the place of the region on the map (ACC \/ reports). Example: 'actions=geo-location-set:48.137,11.575'"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames the region and every rule \/ address group that uses it; not to a predefined region (country code) or an IP value"
            }
        },
        "filter": {
            "address": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "help": "the region has this address (ip-netmask \/ ip-range, as written)",
                        "ci": {
                            "fString": "(%PROP% 192.0.2.0\/24)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "help": "a custom region without addresses"
                    }
                }
            },
            "address.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "geo-location": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.custom": {
                        "Function": {},
                        "arg": false,
                        "help": "a region of the configuration (not a predefined region \/ country code)"
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "register-ip-mgr": {
        "name": "register-ip-mgr",
        "action": [],
        "filter": []
    },
    "routing": {
        "name": "routing",
        "action": {
            "admin-distance-set": {
                "name": "admin-distance-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "static",
                            "static-ipv6",
                            "ospf-int",
                            "ospf-ext",
                            "ospfv3-int",
                            "ospfv3-ext",
                            "ibgp",
                            "ebgp",
                            "rip"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": "",
                        "help": "10-240; empty: default"
                    }
                },
                "help": "administrative distance of a route type"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-route-table-fast": {
                "name": "display-route-table-fast",
                "MainFunction": {}
            },
            "ecmp-set": {
                "name": "ecmp-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "ECMP"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "interface-add": {
                "name": "interface-add",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "an interface of the location or above it ('\/' written as '\/\/'); a zone: of its type, imported into its vsys, in no other zone; a router: in no other router"
                    }
                },
                "help": "adds an interface to a virtual \/ logical router or a zone. Example: 'actions=interface-add:ethernet1\/\/2'"
            },
            "interface-remove": {
                "name": "interface-remove",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an interface from a virtual \/ logical router or a zone. Example: 'actions=interface-remove:ethernet1\/\/2'"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "static-route-add": {
                "name": "static-route-Add",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "destination": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "IPv4 network (e.g. 10.0.0.0\/\/8 - \/\/ is a \/) or address object"
                    },
                    "nexthop-type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ip-address",
                            "next-vr",
                            "discard",
                            "none"
                        ]
                    },
                    "nexthop": {
                        "type": "string",
                        "default": ""
                    },
                    "interface": {
                        "type": "string",
                        "default": ""
                    },
                    "metric": {
                        "type": "string",
                        "default": "",
                        "help": "1-65535; empty: 10"
                    }
                },
                "help": "add an IPv4 static route"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "protocol.bgp": {
                "operators": {
                    "is.enabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "rule": {
        "name": "rule",
        "action": {
            "action-set": {
                "name": "action-Set",
                "section": "action",
                "MainFunction": {},
                "args": {
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "supported Security Rule actions: 'allow','deny','drop','reset-client','reset-server','reset-both'"
                    }
                }
            },
            "app-add": {
                "name": "app-Add",
                "section": "app",
                "MainFunction": {},
                "args": {
                    "appName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "app-add-force": {
                "name": "app-Add-Force",
                "section": "app",
                "MainFunction": {},
                "args": {
                    "appName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "app-fix-dependencies": {
                "name": "app-Fix-Dependencies",
                "MainFunction": {},
                "args": {
                    "fix": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "app-postgres-fix": {
                "name": "app-postgres-fix",
                "section": "action",
                "MainFunction": {}
            },
            "app-remove": {
                "name": "app-Remove",
                "section": "app",
                "MainFunction": {},
                "args": {
                    "appName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "app-remove-force-any": {
                "name": "app-Remove-Force-Any",
                "section": "app",
                "MainFunction": {},
                "args": {
                    "appName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "app-set-any": {
                "name": "app-Set-Any",
                "section": "app",
                "MainFunction": {}
            },
            "app-usage-clear": {
                "name": "app-Usage-clear",
                "section": "app",
                "MainFunction": {}
            },
            "appid-toolbox-cleanup": {
                "name": "appid-toolbox-cleanup",
                "MainFunction": {}
            },
            "bidirnat-split": {
                "name": "biDirNat-Split",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "-DST"
                    }
                }
            },
            "category-add": {
                "name": "category-add",
                "MainFunction": {},
                "args": {
                    "category": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds a URL category (custom URL category, EDL of type URL, predefined category) to a security \/ decryption rule. Example: 'actions=category-add:social-networking'"
            },
            "category-remove": {
                "name": "category-remove",
                "MainFunction": {},
                "args": {
                    "category": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes a URL category of a security \/ decryption rule (not the last one - see category-set-any). Example: 'actions=category-remove:social-networking'"
            },
            "category-set-any": {
                "name": "category-set-any",
                "MainFunction": {},
                "help": "sets the URL category of a security \/ decryption rule to any"
            },
            "clone": {
                "name": "clone",
                "MainFunction": {},
                "args": {
                    "before": {
                        "type": "bool",
                        "default": "yes"
                    },
                    "suffix": {
                        "type": "string",
                        "default": "-cloned"
                    }
                }
            },
            "cloneforappoverride": {
                "name": "cloneForAppOverride",
                "MainFunction": {},
                "args": {
                    "applicationName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the application to put in the resulting App-Override rule"
                    },
                    "restrictToListOfServices": {
                        "type": "string",
                        "default": "*sameAsInRule*",
                        "help": "you can limit which services will be included in the AppOverride rule by providing a #-separated list or a subquery prefixed with a @:\n  - svc1#svc2#svc3... : #-separated list\n  - @subquery1 : script will look for subquery1 filter which you have to provide as an additional argument to the script (ie: 'subquery1=(name eq tcp-50-web)')"
                    }
                },
                "help": "This action will take a Security rule and clone it as an App-Override rule. By default all services specified in the rule will also be in the AppOverride rule."
            },
            "copy": {
                "name": "copy",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "preORpost": {
                        "type": "string",
                        "default": "pre",
                        "choices": [
                            "pre",
                            "post"
                        ]
                    }
                }
            },
            "create-new-rule-from-file-fastapi": {
                "name": "create-new-Rule-from-file-FastAPI",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "fileName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "description-append": {
                "name": "description-Append",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ ; example 'actions=description-append:$$comma$$word1'"
                    },
                    "newline": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "description-prepend": {
                "name": "description-Prepend",
                "MainFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ ; example 'actions=description-prepend:$$comma$$word1'"
                    },
                    "newline": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "description-replace-character": {
                "name": "description-Replace-Character",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "possible variable $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ or $$appRID#$$; example \"actions=description-Replace-Character:$$comma$$word1\""
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": "",
                        "help": "the new description (empty: removed); , : \/ | written as $$comma$$ $$colon$$ $$forwardslash$$ $$pipe$$"
                    }
                },
                "help": "sets (replaces) the description of an address, service, rule or security profile; empty: removed.\nExample: 'actions=description-set:web servers$$comma$$ DMZ'"
            },
            "disabled-set": {
                "name": "disabled-Set",
                "MainFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "yes"
                    }
                }
            },
            "disabled-set-fastapi": {
                "name": "disabled-Set-FastAPI",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "yes"
                    }
                }
            },
            "display": {
                "name": "display",
                "MainFunction": {},
                "args": {
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "ResolveAddressSummary",
                            "ResolveServiceSummary",
                            "ResolveServiceAppDefaultSummary",
                            "ResolveApplicationSummary",
                            "ResolveScheduleSummary",
                            "ApplicationSeen",
                            "HitCount"
                        ],
                        "help": "example: 'actions=display:HitCount|ApplicationSeen'\npipe(|) separated list of additional field to include in the report. The following is available:\n  - ResolveAddressSummary : fields with address objects will be resolved to IP addressed and summarized in a new column)\n  - ResolveServiceSummary : fields with service objects will be resolved to their value and summarized in a new column)\n  - ResolveServiceAppDefaultSummary : fields with application objects will be resolved to their service default value and summarized in a new column)\n  - ResolveApplicationSummary : fields with application objects will be resolved to their category and risk)\n  - ResolveScheduleSummary : fields with schedule objects will be resolved to their expire time)\n  - ApplicationSeen : all App-ID seen on the Device SecurityRule will be listed\n  - HitCount : Rule - 'first-hit' - 'last-hit' - 'hit-count' - 'rule-creation' - 'rule-modification' - 'last-reset' (aggregated over all firewalls) and 'hit-count-per-firewall' will be listed"
                    }
                }
            },
            "display-app-id-change": {
                "name": "display-app-id-change",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "display-app-seen": {
                "name": "display-app-seen",
                "MainFunction": {}
            },
            "display-nat-security": {
                "name": "display-nat-security",
                "MainFunction": {},
                "help": "NAT rule: the allow security rules its traffic really reaches, in their order (a deny rule that blocks it before is named) - pre-NAT addresses and service, post-NAT zones (destination NAT: the zone of the translated address by the route lookup in the virtual \/ logical router of the ingress interface). Per rule zones \/ source \/ destination \/ service full or partial, until the first rule that covers the traffic fully. Destination NAT: also the allow rules to adapt (written the way of other vendors - see nat-security-fix). Panorama: per firewall of the device group (template stack merged, variables of the firewall); bi-directional static NAT also the reverse direction. Limits: dynamic routes are not in the configuration (default route: uncertain), IPv4 NAT rules only."
            },
            "dnat-remove": {
                "name": "DNat-remove",
                "MainFunction": {}
            },
            "dnat-set": {
                "name": "DNat-set",
                "MainFunction": {},
                "args": {
                    "DNATtype": {
                        "type": "string",
                        "default": "static",
                        "help": "The following DNAT-type are possible:\n  - static\n  - dynamic\n  - none\n"
                    },
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "servicePort": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "dsri-set": {
                "name": "dsri-Set",
                "MainFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "dsri-set-fastapi": {
                "name": "dsri-Set-FastAPI",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "dst-add": {
                "name": "dst-Add",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds an object in the 'DESTINATION' field of a rule, if that field was set to 'ANY' it will then be replaced by this object."
            },
            "dst-add-from-file": {
                "name": "dst-Add-from-file",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds all objects to the 'DESTINATION' field of a rule, if that field was set to 'ANY' it will then be replaced by these objects defined in file."
            },
            "dst-calculate-by-zones": {
                "name": "dst-calculate-by-zones",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "append",
                        "choices": [
                            "replace",
                            "append",
                            "show",
                            "unneeded-tag-add"
                        ],
                        "help": "Will determine what to do with resolved zones : show them, replace them in the rule , only append them (removes none but adds missing ones) or tag-add for unneeded zones"
                    },
                    "virtualRouter": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "Can optionally be provided if script cannot find which virtualRouter it should be using (ie: there are several VR in same VSYS)"
                    },
                    "template": {
                        "type": "string",
                        "default": "*notPanorama*",
                        "help": "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden or if you are not using Templates then you will want load firewall config in lieu of specifying a template. \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then specify file@\/folderXYZ\/config.xml."
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "specify vsys when script cannot autodetermine it or when you when to manually override"
                    }
                },
                "help": "This Action will use routing tables to resolve zones. When the program cannot find all parameters by itself (like vsys or template name you will have ti manually provide them.\n\nUsage examples:\n\n    - xxx-calculate-zones\n    - xxx-calculate-zones:replace\n    - xxx-calculate-zones:append,vr1\n    - xxx-calculate-zones:replace,vr3,api@0011C890C,vsys1\n    - xxx-calculate-zones:show,vr5,Datacenter_template\n    - xxx-calculate-zones:replace,vr3,file@firewall.xml,vsys1\n"
            },
            "dst-negate-set": {
                "name": "dst-Negate-Set",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "YESorNO": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "manages Destination Negation enablement"
            },
            "dst-remove": {
                "name": "dst-Remove",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "dst-remove-force-any": {
                "name": "dst-Remove-Force-Any",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "dst-remove-objects-matching-filter": {
                "name": "dst-Remove-Objects-Matching-Filter",
                "MainFunction": {},
                "args": {
                    "SubqueryFilterName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the subquery that will be used to filter the objects to be removed: \"actions=dst-Remove-Objects-Matching-Filter:subquery1\" \"subquery1=!(value ip4.included-in 192.168.10.0\/24)\""
                    }
                },
                "help": "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
            },
            "dst-set-any": {
                "name": "dst-set-Any",
                "section": "address",
                "MainFunction": {}
            },
            "enabled-set": {
                "name": "enabled-Set",
                "MainFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "yes"
                    }
                }
            },
            "enabled-set-fastapi": {
                "name": "enabled-Set-FastAPI",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "yes"
                    }
                }
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "ResolveAddressSummary",
                            "ResolveAddressSummaryOLD",
                            "ResolveServiceSummary",
                            "ResolveServiceAppDefaultSummary",
                            "ResolveApplicationSummary",
                            "ResolveScheduleSummary",
                            "ResolveGroupPath",
                            "ResolveZoneSummary",
                            "ReachedDevices",
                            "ApplicationSeen",
                            "HitCount",
                            "BestPractice",
                            "Visibility",
                            "Adoption",
                            "Visibility-from-ZPP",
                            "Visibility-from-LFP"
                        ],
                        "help": "example: 'actions=exporttoexcel:file.html,HitCount|ApplicationSeen'\npipe(|) separated list of additional field to include in the report. The following is available:\n  - ResolveAddressSummary : fields with address objects will be resolved to IP addressed and summarized in a new column\n  - ResolveAddressSummaryOLD : as ResolveAddressSummary, plus the former summary (src\/dst_resolved_sumOLD: the objects as the rule references them) - for comparing\n  - ResolveServiceSummary : fields with service objects will be resolved to their value and summarized in a new column\n  - ResolveServiceAppDefaultSummary : fields with application objects will be resolved to their service default value and summarized in a new column\n  - ResolveApplicationSummary : fields with application objects will be resolved to their category and risk\n  - ResolveScheduleSummary : fields with schedule objects will be resolved to their expire time\n  - ResolveGroupPath : with ResolveAddressSummary \/ ResolveServiceSummary: beside each ..._resolved_nested_name a column ..._resolved_nested_group, line for line the groups the object comes from (G-ALL > G-WEB); empty: named by the rule itself\n  - ResolveZoneSummary : beside from \/ to a column from_resolved_value \/ to_resolved_value, line for line the zone of each entry - for a zone variable ($name) the zone it gets and where from\n  - ReachedDevices : a column reached_devices, line for line the firewalls \/ Prisma Access deployments the rule reaches, and reached_devices_count. SCM: also reached_devices_resolved, the same lines with the host name of a firewall and the name SCM shows for a deployment; the firewalls and deployments in the folder of the rule and below it, for a rule of a snippet those of the places the snippet is attached to; a Prisma Access deployment that is not set up is left out (an export with the Prisma Access areas says it), it is marked '(not known)' when the configuration does not say it. Panorama: the firewalls (serial, with the vsys when not only vsys1) in the device group of the rule and below it, narrowed by the target of the rule. '---' \/ 0: the rule reaches nothing. Empty on a firewall\n  - ApplicationSeen : all App-ID seen on the Device SecurityRule will be listed\n  - HitCount : Rule - 'first-hit' - 'last-hit' - 'hit-count' - 'rule-creation' - 'rule-modification' - 'last-reset' (aggregated over all firewalls)\n               and 'hit-count-per-firewall' (one line per firewall\/vsys) will be listed\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if Visibility is configured\n  - Adoption : show if Adoption is configured\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "ResolveAddressSummary",
                            "ResolveAddressSummaryOLD",
                            "ResolveServiceSummary",
                            "ResolveServiceAppDefaultSummary",
                            "ResolveApplicationSummary",
                            "ResolveScheduleSummary",
                            "ResolveGroupPath",
                            "ResolveZoneSummary",
                            "ReachedDevices",
                            "ApplicationSeen",
                            "HitCount",
                            "BestPractice",
                            "Visibility",
                            "Adoption",
                            "Visibility-from-ZPP",
                            "Visibility-from-LFP"
                        ],
                        "help": "example: 'actions=exporttoexcel:file.html,HitCount|ApplicationSeen'\npipe(|) separated list of additional field to include in the report. The following is available:\n  - ResolveAddressSummary : fields with address objects will be resolved to IP addressed and summarized in a new column\n  - ResolveAddressSummaryOLD : as ResolveAddressSummary, plus the former summary (src\/dst_resolved_sumOLD: the objects as the rule references them) - for comparing\n  - ResolveServiceSummary : fields with service objects will be resolved to their value and summarized in a new column\n  - ResolveServiceAppDefaultSummary : fields with application objects will be resolved to their service default value and summarized in a new column\n  - ResolveApplicationSummary : fields with application objects will be resolved to their category and risk\n  - ResolveScheduleSummary : fields with schedule objects will be resolved to their expire time\n  - ResolveGroupPath : with ResolveAddressSummary \/ ResolveServiceSummary: beside each ..._resolved_nested_name a column ..._resolved_nested_group, line for line the groups the object comes from (G-ALL > G-WEB); empty: named by the rule itself\n  - ResolveZoneSummary : beside from \/ to a column from_resolved_value \/ to_resolved_value, line for line the zone of each entry - for a zone variable ($name) the zone it gets and where from\n  - ReachedDevices : a column reached_devices, line for line the firewalls \/ Prisma Access deployments the rule reaches, and reached_devices_count. SCM: also reached_devices_resolved, the same lines with the host name of a firewall and the name SCM shows for a deployment; the firewalls and deployments in the folder of the rule and below it, for a rule of a snippet those of the places the snippet is attached to; a Prisma Access deployment that is not set up is left out (an export with the Prisma Access areas says it), it is marked '(not known)' when the configuration does not say it. Panorama: the firewalls (serial, with the vsys when not only vsys1) in the device group of the rule and below it, narrowed by the target of the rule. '---' \/ 0: the rule reaches nothing. Empty on a firewall\n  - ApplicationSeen : all App-ID seen on the Device SecurityRule will be listed\n  - HitCount : Rule - 'first-hit' - 'last-hit' - 'hit-count' - 'rule-creation' - 'rule-modification' - 'last-reset' (aggregated over all firewalls)\n               and 'hit-count-per-firewall' (one line per firewall\/vsys) will be listed\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if Visibility is configured\n  - Adoption : show if Adoption is configured\n"
                    }
                }
            },
            "from-add": {
                "name": "from-Add",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument.Zone must be existing already or script will out an error. Use action from-add-force if you want to add a zone that does not not exist."
            },
            "from-add-force": {
                "name": "from-Add-Force",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument."
            },
            "from-calculate-zones": {
                "name": "from-calculate-zones",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "append",
                        "choices": [
                            "replace",
                            "append",
                            "show",
                            "unneeded-tag-add"
                        ],
                        "help": "Will determine what to do with resolved zones : show them, replace them in the rule , only append them (removes none but adds missing ones) or tag-add for unneeded zones"
                    },
                    "virtualRouter": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "Can optionally be provided if script cannot find which virtualRouter it should be using (ie: there are several VR in same VSYS)"
                    },
                    "template": {
                        "type": "string",
                        "default": "*notPanorama*",
                        "help": "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden or if you are not using Templates then you will want load firewall config in lieu of specifying a template. \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then specify file@\/folderXYZ\/config.xml."
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "specify vsys when script cannot autodetermine it or when you when to manually override"
                    }
                },
                "help": "This Action will use routing tables to resolve zones. When the program cannot find all parameters by itself (like vsys or template name you will have ti manually provide them.\n\nUsage examples:\n\n    - xxx-calculate-zones\n    - xxx-calculate-zones:replace\n    - xxx-calculate-zones:append,vr1\n    - xxx-calculate-zones:replace,vr3,api@0011C890C,vsys1\n    - xxx-calculate-zones:show,vr5,Datacenter_template\n    - xxx-calculate-zones:replace,vr3,file@firewall.xml,vsys1\n"
            },
            "from-remove": {
                "name": "from-Remove",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "from-remove-force-any": {
                "name": "from-Remove-Force-Any",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "from-remove-from-file": {
                "name": "from-Remove-from-file",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "fileName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "from-remove-objects-matching-filter": {
                "name": "from-Remove-Objects-Matching-Filter",
                "MainFunction": {},
                "args": {
                    "SubqueryFilterName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the subquery that will be used to filter the objects to be removed: \"actions=from-Remove-Objects-Matching-Filter:subquery1\" \"subquery1=!(interface is.set)\""
                    }
                },
                "help": "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
            },
            "from-replace": {
                "name": "from-Replace",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneToReplaceName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "zoneForReplacementName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "force": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "from-set-any": {
                "name": "from-Set-Any",
                "section": "zone",
                "MainFunction": {}
            },
            "group-tag-remove": {
                "name": "group-tag-Remove",
                "MainFunction": {}
            },
            "group-tag-set": {
                "name": "group-tag-Set",
                "MainFunction": {},
                "args": {
                    "Group-Tag": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "hip-set": {
                "name": "hip-Set",
                "MainFunction": {},
                "args": {
                    "HipProfile": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "invertpreandpost": {
                "name": "invertPreAndPost",
                "MainFunction": {}
            },
            "logend-disable": {
                "name": "logEnd-Disable",
                "section": "log",
                "MainFunction": {},
                "help": "disables 'log at end' in a security rule."
            },
            "logend-disable-fastapi": {
                "name": "logend-Disable-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "help": "disables 'log at end' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
            },
            "logend-enable": {
                "name": "logEnd-Enable",
                "section": "log",
                "MainFunction": {},
                "help": "enables 'log at end' in a security rule."
            },
            "logend-enable-fastapi": {
                "name": "logend-Enable-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "help": "enables 'log at end' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
            },
            "logsetting-disable": {
                "name": "logSetting-disable",
                "section": "log",
                "MainFunction": {},
                "help": "Remove log setting\/forwarding profile of a Security rule if any."
            },
            "logsetting-set": {
                "name": "logSetting-set",
                "section": "log",
                "MainFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Sets log setting\/forwarding profile of a Security rule to the value specified."
            },
            "logsetting-set-fastapi": {
                "name": "logSetting-set-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Sets log setting\/forwarding profile of a Security rule to the value specified."
            },
            "logsetting-set-force": {
                "name": "logSetting-set-force",
                "section": "log",
                "MainFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Sets log setting\/forwarding profile of a Security rule to the value specified."
            },
            "logstart-disable": {
                "name": "logStart-Disable",
                "section": "log",
                "MainFunction": {},
                "help": "enables \"log at start\" in a security rule"
            },
            "logstart-disable-fastapi": {
                "name": "logStart-Disable-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "help": "disables 'log at start' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
            },
            "logstart-enable": {
                "name": "logStart-Enable",
                "section": "log",
                "MainFunction": {},
                "help": "disables \"log at start\" in a security rule"
            },
            "logstart-enable-fastapi": {
                "name": "logStart-Enable-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "help": "enables 'log at start' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "preORpost": {
                        "type": "string",
                        "default": "pre",
                        "choices": [
                            "pre",
                            "post"
                        ]
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "accept63characters": {
                        "type": "bool",
                        "default": "false",
                        "help": "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "accept63characters": {
                        "type": "bool",
                        "default": "false",
                        "help": "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
                    }
                }
            },
            "name-append": {
                "name": "name-Append",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "accept63characters": {
                        "type": "bool",
                        "default": "false",
                        "help": "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
                    }
                },
                "deprecated": "this action \"name-Append\" is deprecated, you should use \"name-addSuffix\" instead!"
            },
            "name-prepend": {
                "name": "name-Prepend",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "accept63characters": {
                        "type": "bool",
                        "default": "false",
                        "help": "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
                    }
                },
                "deprecated": "this action \"name-Prepend\" is deprecated, you should use \"name-addPrefix\" instead!"
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-Rename",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$sequential.number$$ : sequential number - starting with 1\n  - $$uuid$$ : rule uuid\n  - $$location$$ : DeviceGroup \/ vsys name\n"
                    },
                    "accept63characters": {
                        "type": "bool",
                        "default": "false",
                        "help": "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
                    }
                },
                "help": ""
            },
            "name-rename-wrong-characters": {
                "name": "name-Rename-wrong-characters",
                "MainFunction": {},
                "help": ""
            },
            "name-replace-character": {
                "name": "name-Replace-Character",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": ""
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "nat-security-fix": {
                "name": "nat-security-fix",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "report",
                        "choices": [
                            "report",
                            "fix",
                            "clone"
                        ],
                        "help": "report: only show; fix: adapt the security rule in place where it carries only this NAT traffic, else a clone before it; clone: always a clone before it (the rule stays)"
                    },
                    "approvePartial": {
                        "type": "bool",
                        "default": "false",
                        "help": "also adapt rules that cover only a part (the corrected rule would allow more than the rule names) - only after a review"
                    },
                    "suffix": {
                        "type": "string",
                        "default": "-nat",
                        "help": "name of a clone: the name of the rule + suffix"
                    }
                },
                "help": "destination NAT rule: allow security rules written the way of other vendors - the translated (post-NAT) address instead of the original one, the pre-NAT zone instead of the post-NAT zone, the translated port instead of the original one - adapted to PAN-OS (pre-NAT addresses \/ service, post-NAT zones). A full match is adapted (in place or as a clone) so that it allows exactly the NAT traffic the rule names; a partial one only with approvePartial. Panorama: other post-NAT zones on other firewalls = partial."
            },
            "position-move-after": {
                "name": "position-Move-After",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "args": {
                    "rulename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "position-move-before": {
                "name": "position-Move-Before",
                "MainFunction": {},
                "args": {
                    "rulename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "position-move-to-bottom": {
                "name": "position-Move-to-Bottom",
                "MainFunction": {}
            },
            "position-move-to-top": {
                "name": "position-Move-to-Top",
                "MainFunction": {},
                "GlobalInitFunction": {}
            },
            "qosmarking-remove": {
                "name": "qosMarking-Remove",
                "MainFunction": {}
            },
            "qosmarking-set": {
                "name": "qosMarking-Set",
                "MainFunction": {},
                "args": {
                    "arg1": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "ip-dscp, ip-precedence or follow-c2s-flow"
                    },
                    "arg2": {
                        "type": "string",
                        "default": "",
                        "help": "ip-dscp: af11 \u2026 ef, cs0 \u2026 cs7; ip-precedence: cs0 \u2026 cs7; follow-c2s-flow: none"
                    }
                }
            },
            "rule-hit-count-clear": {
                "name": "rule-hit-count-clear",
                "section": "action",
                "MainFunction": {}
            },
            "rule-hit-count-show": {
                "name": "rule-hit-count-show",
                "section": "action",
                "GlobalInitFunction": {},
                "MainFunction": {}
            },
            "ruletype-change": {
                "name": "ruleType-Change",
                "MainFunction": {},
                "args": {
                    "text": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "schedule-remove": {
                "name": "schedule-Remove",
                "MainFunction": {}
            },
            "schedule-set": {
                "name": "schedule-Set",
                "MainFunction": {},
                "args": {
                    "Schedule": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "securityprofile-group-set": {
                "name": "securityProfile-Group-Set",
                "MainFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "securityprofile-group-set-fastapi": {
                "name": "securityProfile-Group-Set-FastAPI",
                "section": "log",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "securityprofile-group-set-force": {
                "name": "securityProfile-Group-Set-Force",
                "MainFunction": {},
                "args": {
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "securityprofile-profile-set": {
                "name": "securityProfile-Profile-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "virus",
                            "vulnerability",
                            "url-filtering",
                            "data-filtering",
                            "file-blocking",
                            "spyware",
                            "wildfire",
                            "virus-and-wildfire",
                            "dns-security"
                        ]
                    },
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "securityprofile-remove": {
                "name": "securityProfile-Remove",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "any",
                        "choices": [
                            "any",
                            "virus",
                            "vulnerability",
                            "url-filtering",
                            "data-filtering",
                            "file-blocking",
                            "spyware",
                            "wildfire",
                            "virus-and-wildfire",
                            "dns-security"
                        ]
                    }
                }
            },
            "securityprofile-remove-fastapi": {
                "name": "securityProfile-Remove-FastAPI",
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "securityprofile-replace-by-group": {
                "name": "securityProfile-replace-by-Group",
                "MainFunction": {}
            },
            "service-add": {
                "name": "service-Add",
                "section": "service",
                "MainFunction": {},
                "args": {
                    "svcName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "service-remove": {
                "name": "service-Remove",
                "section": "service",
                "MainFunction": {},
                "args": {
                    "svcName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "service-remove-force-any": {
                "name": "service-Remove-Force-Any",
                "section": "service",
                "MainFunction": {},
                "args": {
                    "svcName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "service-remove-objects-matching-filter": {
                "name": "service-Remove-Objects-Matching-Filter",
                "MainFunction": {},
                "args": {
                    "filterName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the query that will be used to filter the objects to be removed - \nexample: 'actions=service-remove-objects-matching-filter:subquery1,true' 'subquery1=(value > 600) && (object is.udp) && (value is.single.port)'"
                    },
                    "forceAny": {
                        "type": "bool",
                        "default": "false"
                    }
                },
                "help": "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
            },
            "service-set-any": {
                "name": "service-Set-Any",
                "section": "service",
                "MainFunction": {}
            },
            "service-set-appdefault": {
                "name": "service-Set-AppDefault",
                "section": "service",
                "MainFunction": {}
            },
            "snat-remove": {
                "name": "SNat-remove",
                "MainFunction": {}
            },
            "snat-set": {
                "name": "SNat-set",
                "MainFunction": {},
                "args": {
                    "SNATtype": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "dynamic-ip-and-port, dynamic-ip, static-ip or none"
                    },
                    "addresses": {
                        "type": "string",
                        "default": "-",
                        "help": "the translated address objects, separated by '|' (static-ip: one; dynamic-ip-and-port with an interface: optional, the IP of the interface); - = none"
                    },
                    "interface": {
                        "type": "string",
                        "default": "-",
                        "help": "dynamic-ip-and-port: the interface whose address is used (ethernet1\/\/1 or ethernet1$$1 for ethernet1\/1)"
                    },
                    "bidirectional": {
                        "type": "bool",
                        "default": "no",
                        "help": "static-ip: bi-directional"
                    }
                }
            },
            "snat-set-interface": {
                "name": "SNat-set-interface",
                "MainFunction": {},
                "args": {
                    "SNATInterface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "src-add": {
                "name": "src-Add",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds an object in the 'SOURCE' field of a rule, if that field was set to 'ANY' it will then be replaced by this object."
            },
            "src-add-from-file": {
                "name": "src-Add-from-file",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds all objects to the 'SOURCE' field of a rule, if that field was set to 'ANY' it will then be replaced by these objects defined in file."
            },
            "src-calculate-by-zones": {
                "name": "src-calculate-by-zones",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "append",
                        "choices": [
                            "replace",
                            "append",
                            "show",
                            "unneeded-tag-add"
                        ],
                        "help": "Will determine what to do with resolved zones : show them, replace them in the rule , only append them (removes none but adds missing ones) or tag-add for unneeded zones"
                    },
                    "virtualRouter": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "Can optionally be provided if script cannot find which virtualRouter it should be using (ie: there are several VR in same VSYS)"
                    },
                    "template": {
                        "type": "string",
                        "default": "*notPanorama*",
                        "help": "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden or if you are not using Templates then you will want load firewall config in lieu of specifying a template. \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then specify file@\/folderXYZ\/config.xml."
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "specify vsys when script cannot autodetermine it or when you when to manually override"
                    }
                },
                "help": "This Action will use routing tables to resolve zones. When the program cannot find all parameters by itself (like vsys or template name you will have ti manually provide them.\n\nUsage examples:\n\n    - xxx-calculate-zones\n    - xxx-calculate-zones:replace\n    - xxx-calculate-zones:append,vr1\n    - xxx-calculate-zones:replace,vr3,api@0011C890C,vsys1\n    - xxx-calculate-zones:show,vr5,Datacenter_template\n    - xxx-calculate-zones:replace,vr3,file@firewall.xml,vsys1\n"
            },
            "src-dst-swap": {
                "name": "src-dst-swap",
                "section": "address",
                "MainFunction": {},
                "help": "moves all source objects to destination and reverse."
            },
            "src-negate-set": {
                "name": "src-Negate-Set",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "YESorNO": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "manages Source Negation enablement"
            },
            "src-remove": {
                "name": "src-Remove",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "src-remove-force-any": {
                "name": "src-Remove-Force-Any",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "objName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "src-remove-objects-matching-filter": {
                "name": "src-Remove-Objects-Matching-Filter",
                "MainFunction": {},
                "args": {
                    "SubqueryFilterName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the subquery that will be used to filter the objects to be removed: \"actions=src-Remove-Objects-Matching-Filter:subquery1\" \"subquery1=!(value ip4.included-in 192.168.10.0\/24)\""
                    }
                },
                "help": "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
            },
            "src-set-any": {
                "name": "src-set-Any",
                "section": "address",
                "MainFunction": {}
            },
            "stats-address-destination-fastapi": {
                "name": "stats-address-destination-FastAPI",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "stats-address-fastapi": {
                "name": "stats-address-FastAPI",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "stats-address-source-fastapi": {
                "name": "stats-address-source-FastAPI",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "stats-appid-fastapi": {
                "name": "stats-appid-FastAPI",
                "section": "application",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "stats-service-fastapi": {
                "name": "stats-service-FastAPI",
                "section": "service",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "stats-traffic-fastapi": {
                "name": "stats-traffic-FastAPI",
                "section": "address",
                "MainFunction": {},
                "args": {
                    "logHistory": {
                        "type": "string",
                        "default": "last-15-minutes"
                    }
                },
                "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
            },
            "tag-add": {
                "name": "tag-Add",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-add-force": {
                "name": "tag-Add-Force",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "tagColor": {
                        "type": "string",
                        "default": "none"
                    }
                }
            },
            "tag-remove": {
                "name": "tag-Remove",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-remove-all": {
                "name": "tag-Remove-All",
                "section": "tag",
                "MainFunction": {}
            },
            "tag-remove-regex": {
                "name": "tag-Remove-Regex",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "regex": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "target-add-device": {
                "name": "target-Add-Device",
                "section": "target",
                "MainFunction": {},
                "args": {
                    "serial": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*NULL*",
                        "help": "if target firewall is single VSYS you should ignore this argument, otherwise just input it"
                    }
                }
            },
            "target-negate-set": {
                "name": "target-Negate-Set",
                "section": "target",
                "MainFunction": {},
                "args": {
                    "trueOrFalse": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                }
            },
            "target-remove-device": {
                "name": "target-Remove-Device",
                "section": "target",
                "MainFunction": {},
                "args": {
                    "serial": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*NULL*"
                    }
                }
            },
            "target-set-any": {
                "name": "target-Set-Any",
                "section": "target",
                "MainFunction": {}
            },
            "to-add": {
                "name": "to-Add",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Adds a zone in the 'TO' field of a rule. If TO was set to ANY then it will be replaced by zone in argument.Zone must be existing already or script will out an error. Use action to-add-force if you want to add a zone that does not not exist."
            },
            "to-add-force": {
                "name": "to-Add-Force",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument."
            },
            "to-calculate-zones": {
                "name": "to-calculate-zones",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "append",
                        "choices": [
                            "replace",
                            "append",
                            "show",
                            "unneeded-tag-add"
                        ],
                        "help": "Will determine what to do with resolved zones : show them, replace them in the rule , only append them (removes none but adds missing ones) or tag-add for unneeded zones"
                    },
                    "virtualRouter": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "Can optionally be provided if script cannot find which virtualRouter it should be using (ie: there are several VR in same VSYS)"
                    },
                    "template": {
                        "type": "string",
                        "default": "*notPanorama*",
                        "help": "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden or if you are not using Templates then you will want load firewall config in lieu of specifying a template. \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then specify file@\/folderXYZ\/config.xml."
                    },
                    "vsys": {
                        "type": "string",
                        "default": "*autodetermine*",
                        "help": "specify vsys when script cannot autodetermine it or when you when to manually override"
                    }
                },
                "help": "This Action will use routing tables to resolve zones. When the program cannot find all parameters by itself (like vsys or template name you will have ti manually provide them.\n\nUsage examples:\n\n    - xxx-calculate-zones\n    - xxx-calculate-zones:replace\n    - xxx-calculate-zones:append,vr1\n    - xxx-calculate-zones:replace,vr3,api@0011C890C,vsys1\n    - xxx-calculate-zones:show,vr5,Datacenter_template\n    - xxx-calculate-zones:replace,vr3,file@firewall.xml,vsys1\n"
            },
            "to-remove": {
                "name": "to-Remove",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "to-remove-force-any": {
                "name": "to-Remove-Force-Any",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "to-remove-from-file": {
                "name": "to-Remove-from-file",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "fileName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "to-remove-objects-matching-filter": {
                "name": "to-Remove-Objects-Matching-Filter",
                "MainFunction": {},
                "args": {
                    "SubqueryFilterName": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "specify the subquery that will be used to filter the objects to be removed: \"actions=to-Remove-Objects-Matching-Filter:subquery1\" \"subquery1=!(interface is.set)\""
                    }
                },
                "help": "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
            },
            "to-replace": {
                "name": "to-Replace",
                "section": "zone",
                "MainFunction": {},
                "args": {
                    "zoneToReplaceName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "zoneForReplacementName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "force": {
                        "type": "bool",
                        "default": "no"
                    }
                }
            },
            "to-set-any": {
                "name": "to-Set-Any",
                "section": "zone",
                "MainFunction": {}
            },
            "user-add": {
                "name": "user-Add",
                "MainFunction": {},
                "args": {
                    "userName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "user-check-ldap": {
                "name": "user-check-ldap",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "actionType": {
                        "type": "string",
                        "default": "show",
                        "help": "'show' and 'remove' are supported."
                    },
                    "ldapUser": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "define LDAP user for authentication to server"
                    },
                    "ldapServer": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "LDAP server fqdn \/ IP, or ldaps%fqdn[%port] \/ ldap%fqdn[%port], or auto \/ auto-ldap[%domain]: the domain controllers of the domain (default: the DC= parts of dn) from DNS (LDAPS \/ LDAP), the first that works"
                    },
                    "dn": {
                        "type": "string",
                        "default": "OU=TEST;DC=domain;DC=local",
                        "help": "full OU to an LDAP part, sparated with ';' - this is a specific setting"
                    },
                    "filtercriteria": {
                        "type": "string",
                        "default": "mailNickname",
                        "help": "Domain\\username - specify the search filter criteria where your Security Rule defined user name can be found in LDAP"
                    },
                    "existentUser": {
                        "type": "bool",
                        "default": "false",
                        "help": "users no longer available in LDAP => false | users available in LDAP => true, e.g. if users are disabled and available in a specific LDAP group"
                    }
                }
            },
            "user-check-ldap_new": {
                "name": "user-check-ldap_new",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "actionType": {
                        "type": "string",
                        "default": "show",
                        "help": "'show' and 'remove' are supported."
                    },
                    "ldapUser": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "define LDAP user for authentication to server"
                    },
                    "dn": {
                        "type": "string",
                        "default": "OU=TEST;DC=domain;DC=local",
                        "help": "full OU to an LDAP part, separated with ';' - used to extract domain for auto-discovery"
                    },
                    "ldapServer": {
                        "type": "string",
                        "default": "auto",
                        "help": "LDAP server fqdn \/ IP. Set to 'auto' or leave blank to discover automatically via DNS SRV records."
                    },
                    "useLdaps": {
                        "type": "bool",
                        "default": "true",
                        "help": "Use LDAPS (Port 636) instead of LDAP (Port 389) when auto-discovering servers."
                    },
                    "filtercriteria": {
                        "type": "string",
                        "default": "mailNickname",
                        "help": "Domain\\username - specify the search filter criteria where your Security Rule defined user name can be found in LDAP"
                    },
                    "existentUser": {
                        "type": "bool",
                        "default": "false",
                        "help": "users no longer available in LDAP => false | users available in LDAP => true, e.g. if users are disabled and available in a specific LDAP group"
                    }
                }
            },
            "user-remove": {
                "name": "user-remove",
                "MainFunction": {},
                "args": {
                    "userName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "user-replace": {
                "name": "user-replace",
                "MainFunction": {},
                "args": {
                    "old-userName": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "new-userName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "user-replace-from-file": {
                "name": "user-replace-from-file",
                "MainFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "file syntax: 'old-user-name,newusername' ; each pair on a newline!"
            },
            "user-set-any": {
                "name": "user-set-any",
                "MainFunction": {}
            },
            "xml-extract": {
                "name": "xml-extract",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            }
        },
        "filter": {
            "action": {
                "operators": {
                    "is.deny": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.negative": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.allow": {
                        "Function": {},
                        "arg": false
                    },
                    "is.drop": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "app": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% icmp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test-\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.recursive": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full.or.partial.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full.or.partial.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ssl)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "custom.has.signature": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(app has.from.query subquery1)' 'subquery1=(object is.application-group)'"
                    },
                    "has.seen.fast": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(app has.seen.fast unknown-tcp)'"
                    },
                    "category.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% media)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "subcategory.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% gaming)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "technology.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client-server)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "risk.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client-server)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "risk.recursive.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client-server)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "characteristic.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% evasive)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.missing.dependencies": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "decryption-certificate": {
                "operators": {
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(decryption-certificate has.from.query subquery1)' 'subquery1=(expired >= 30days)'"
                    },
                    "eq": {
                        "Function": {},
                        "arg": true
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "decryption-type": {
                "operators": {
                    "is.ssl-inbound": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "description": {
                "operators": {
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/input a string here\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "description.length": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "device": {
                "operators": {
                    "is.buckbeak": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "dnat": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "dnatdistribution": {
                "operators": {
                    "is.round-robin": {
                        "eval": {},
                        "arg": false
                    },
                    "is.source-ip-hash": {
                        "eval": {},
                        "arg": false
                    },
                    "is.ip-modulo": {
                        "eval": {},
                        "arg": false
                    },
                    "is.ip-hash": {
                        "eval": {},
                        "arg": false
                    },
                    "is.least-sessions": {
                        "eval": {},
                        "arg": false
                    }
                }
            },
            "dnathost": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "included-in.full": {
                        "Function": {},
                        "arg": true,
                        "argDesc": "ie: 192.168.0.0\/24 | 192.168.50.10\/32 | 192.168.50.10 | 10.0.0.0-10.33.0.0",
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "dnatport": {
                "operators": {
                    "eq": {
                        "eval": {},
                        "arg": true,
                        "argDesc": "service port e.g. 80"
                    },
                    "is.set": {
                        "eval": {},
                        "arg": false
                    }
                }
            },
            "dnattype": {
                "operators": {
                    "is.static": {
                        "Function": {},
                        "arg": false
                    },
                    "is.dynamic": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "dst": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.edl": {
                        "eval": {},
                        "arg": false
                    },
                    "has.only": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.recursive": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.recursive.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.negated": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full": {
                        "Function": {},
                        "arg": true,
                        "argDesc": "ie: 192.168.0.0\/24 | 192.168.50.10\/32 | 192.168.50.10 | 10.0.0.0-10.33.0.0",
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(dst has.from.query subquery1)' 'subquery1=(value ip4.includes-full 10.10.0.1)'"
                    },
                    "has.recursive.from.query": {
                        "Function": {},
                        "arg": true
                    },
                    "is.fully.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.partially.or.fully.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.partially.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.fully.included.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "is.partially.or.fully.included.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "is.partially.included.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "dst-interface": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "dst.ip.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "from": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.only": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(from has.from.query subquery1)' 'subquery1=(zpp is.set)'"
                    },
                    "all.has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(from all.has.from.query subquery1)' 'subquery1=(zpp is.set)'"
                    },
                    "all.targets.has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE if subquery matches on ALL Serial\/vsys the rule is deployed to. example: 'filter=(from all.targets.has.from.query subquery1)' 'subquery1=(zpp is.set)'"
                    },
                    "targets.has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE if subquery matches on AT LEAST ONE Serial\/vsys the rule is deployed to. example: 'filter=(from targets.has.from.query subquery1)' 'subquery1=!(zpp is.set)'"
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches one of the names found in text file provided in argument"
                    },
                    "has.same.to.zone": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "from.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "group-tag": {
                "operators": {
                    "is": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {},
                        "ci": {
                            "fString": "(%PROP% test.tag)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test-\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "hit-count.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified hit count value"
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.type.snippet": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object location is Snippet"
                    },
                    "is.type.folder": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object location is Folder"
                    },
                    "is.type.container": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object location is Container"
                    },
                    "is.type.devicecloud": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object location is DeviceCloud"
                    },
                    "is.type.deviceonprem": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if object location is DeviceOnPrem"
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE for a rule whose location reaches no firewall: SCM \/ Prisma Access - a folder with no firewall and no Prisma Access deployment in it or below it, or a snippet attached to no such place (as type=device 'folder is.unused' \/ 'snippet is.unused'); Panorama - a device group with no firewall in it or in the device groups below it ('shared': no firewall in any device group). The target of a rule is not looked at (see exportToExcel \u2026 ReachedDevices). FALSE on a firewall. e.g. 'filter=(location is.unused)'"
                    }
                }
            },
            "log": {
                "operators": {
                    "at.start": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "at.end": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "logprof": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "return true if Log Forwarding Profile is the one specified in argument",
                        "ci": {
                            "fString": "(%PROP%  log_to_panorama)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% new test 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% new test 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.wrong.characters": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% udp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the regular expression provided in argument",
                        "ci": {
                            "fString": "(%PROP%  \/^example\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.csv-report-file": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches one of the names found in text file provided in argument"
                    }
                }
            },
            "nat": {
                "operators": {
                    "find.dnat.sec.pair.beta": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "nat.security": {
                "operators": {
                    "is.full": {
                        "Function": {},
                        "arg": false,
                        "help": "NAT rule: every direction \/ firewall has a security rule that covers the traffic fully (the worst of all directions and firewalls; display-nat-security shows the details)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.partial": {
                        "Function": {},
                        "arg": false,
                        "help": "NAT rule: only security rules that cover a part of the traffic (somewhere) (the worst of all directions and firewalls; display-nat-security shows the details)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.missing": {
                        "Function": {},
                        "arg": false,
                        "help": "NAT rule: no security rule for the traffic (somewhere) (the worst of all directions and firewalls; display-nat-security shows the details)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.blocked": {
                        "Function": {},
                        "arg": false,
                        "help": "NAT rule: the traffic is blocked by a deny \/ drop \/ reset rule before any allow rule (somewhere) (the worst of all directions and firewalls; display-nat-security shows the details)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unknown": {
                        "Function": {},
                        "arg": false,
                        "help": "NAT rule: not determined (zones unknown, IPv6 NAT rule types, \u2026) (the worst of all directions and firewalls; display-nat-security shows the details)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "help": "NAT rule: its traffic meets the security rule (name) - not shadowed by an earlier one",
                        "ci": {
                            "fString": "(%PROP% allow-web)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "nat.security.mismatch": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "help": "destination NAT rule: has allow security rules to adapt (post-NAT address, pre-NAT zone or translated port)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.full": {
                        "Function": {},
                        "arg": false,
                        "help": "destination NAT rule: has allow security rules to adapt that can be corrected exactly (nat-security-fix)",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.partial": {
                        "Function": {},
                        "arg": false,
                        "help": "destination NAT rule: has allow security rules to adapt that cover only a part - a correction would allow more, needs approval",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "help": "destination NAT rule: the allow security rule (name) is written for it the way of another vendor and needs to be adapted",
                        "ci": {
                            "fString": "(%PROP% allow-web)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "natruletype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "supported filter: 'ipv4', 'nat64', 'ptv6'"
                    }
                }
            },
            "rule": {
                "operators": {
                    "is.prerule": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.postrule": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.disabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.enabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.dsri": {
                        "Function": {},
                        "arg": false,
                        "help": "return TRUE if Disable Server Response Inspection has been enabled"
                    },
                    "is.bidir.nat": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.source.nat": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.destination.nat": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.universal": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.intrazone": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.interzone": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.fast": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "schedule": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% demo)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/day\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.expired": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "schedule.expire.in.days": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 5 )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "schedule.expired.at.date": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 5 )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european]"
                    }
                }
            },
            "secprof": {
                "operators": {
                    "not.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "type.is.profile": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "type.is.group": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "group.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% secgroup-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "group.is.undefined": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "av-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% av-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "as-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% as-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "url-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% url-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "wf-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% wf-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "vuln-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "file-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "data-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "av-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "as-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "url-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "wf-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "avwf-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "vuln-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "file-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "data-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "dnssec-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(secprof has.from.query subquery1)' 'subquery1=(av is.best-practice)'"
                    },
                    "has.predefined": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "secprofgroup": {
                "operators": {
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(secprofgroup has.from.query subquery1)' 'subquery1=(nothing is.set)'"
                    }
                }
            },
            "service": {
                "operators": {
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(service has.from.query subquery1)' 'subquery1=(value regex 8443)'"
                    },
                    "has.recursive.from.query": {
                        "Function": {},
                        "arg": true
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.application-default": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "no.app-default.ports": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.only": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/tcp-\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.recursive": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% tcp-80)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tcp.only": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.udp.only": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tcp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.udp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.value.recursive": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.value": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.value.only": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "timeout.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "service.object.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "service.port.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "service.port.tcp.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "service.port.udp.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "snat": {
                "operators": {
                    "is.static": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.dynamic-ip": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.dynamic-ip-and-port": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "snathost": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(snathost has.from.query subquery1)' 'subquery1=(netmask < 32)'"
                    }
                }
            },
            "snathost.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "snatinterface": {
                "operators": {
                    "has.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "src": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.edl": {
                        "eval": {},
                        "arg": false
                    },
                    "has.only": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.recursive": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.recursive.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.negated": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "included-in.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "includes.full.or.partial": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.fully.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.partially.or.fully.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.partially.included.in.list": {
                        "Function": {},
                        "arg": true,
                        "argType": "commaSeparatedList"
                    },
                    "is.fully.included.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "is.partially.or.fully.included.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "is.partially.included.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(src has.from.query subquery1)' 'subquery1=(value ip4.includes-full 10.10.0.1)'"
                    },
                    "has.recursive.from.query": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "src.ip.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "tag": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {},
                        "ci": {
                            "fString": "(%PROP% test.tag)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% test.tag)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test-\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tag.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "target": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP%  00YC25C)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if one of the target serial numbers matches the regular expression. Negated targets are taken into account. Ie: \"(target has.regex \/00YC25C\/)\"",
                        "ci": {
                            "fString": "(%PROP%  \/00YC25C\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.negated": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "threat-log.occurrence.date.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if threat logs (severity >= medium) exist for this rule before (<) \/ since (>) the date: MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ YYYY\/MM\/DD \/ -7 [days]; on Panorama only logs of the firewalls of the rule's DeviceGroup are used"
                    }
                }
            },
            "threat-log.occurrence.per-rule.date.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "same as threat-log.occurrence.date.fast, but with one log query per rule (slower, for rules with many logs)"
                    }
                }
            },
            "timestamp-first-hit.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
                    }
                }
            },
            "timestamp-last-hit.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
                    }
                }
            },
            "timestamp-rule-creation.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
                    }
                }
            },
            "timestamp-rule-modification.fast": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european] \/ 21 September 2021 \/ -90 days"
                    }
                }
            },
            "to": {
                "operators": {
                    "has": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {},
                        "help": "returns TRUE if field TO is using zone mentionned in argument. Ie: \"(to has Untrust)\""
                    },
                    "has.only": {
                        "eval": {},
                        "arg": true,
                        "argObjectFinder": {}
                    },
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(to has.from.query subquery1)' 'subquery1=(zpp is.set)'"
                    },
                    "all.has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "example: 'filter=(to all.has.from.query subquery1)' 'subquery1=(zpp is.set)'"
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches one of the names found in text file provided in argument"
                    },
                    "has.same.from.zone": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "to.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "url.category": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% adult)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "url.category.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "user": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.known": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unknown": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.prelogon": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% CN=xyz,OU=Network)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/^test\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches one of the names found in text file provided in argument"
                    }
                }
            },
            "user.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "uuid": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule uuid matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP%  1234567890)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "rule-compare": {
        "name": "rule-compare",
        "action": [],
        "filter": []
    },
    "rule-merger": {
        "name": "rule-merger",
        "action": [],
        "filter": []
    },
    "schedule": {
        "name": "schedule",
        "action": {
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames the schedule and every rule that uses it"
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "range-add": {
                "name": "range-add",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "daily",
                            "weekly",
                            "non-recurring"
                        ]
                    },
                    "day": {
                        "type": "string",
                        "default": "-",
                        "help": "weekly: monday \u2026 sunday, else - (or empty)"
                    },
                    "range": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "a range more, same type as the schedule. Example: 'actions=range-add:weekly,monday,0800-1200'"
            },
            "range-remove": {
                "name": "range-remove",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "daily",
                            "weekly",
                            "non-recurring"
                        ]
                    },
                    "day": {
                        "type": "string",
                        "default": "-",
                        "help": "weekly: monday \u2026 sunday, else - (or empty)"
                    },
                    "range": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes a range (the last one stays). Example: 'actions=range-remove:daily,-,0800-1700'"
            },
            "replacewithobject": {
                "name": "replaceWithObject",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "type-set": {
                "name": "type-set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "daily",
                            "weekly",
                            "non-recurring"
                        ]
                    },
                    "day": {
                        "type": "string",
                        "default": "-",
                        "help": "weekly: monday \u2026 sunday, else - (or empty)"
                    },
                    "range": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "the type of the schedule with one range - every other range goes. Example: 'actions=type-set:non-recurring,-,20260101@0000-20260131@2359'"
            }
        },
        "filter": {
            "expire.in.days": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "expired.at.date": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if rule name matches the specified timestamp MM\/DD\/YYYY [american] \/ DD-MM-YYYY [european]"
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.expired": {
                        "Function": {},
                        "arg": false
                    },
                    "expire.in.days": {
                        "Function": {},
                        "arg": true
                    },
                    "expired.at.date": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "scm-apply": {
        "name": "scm-apply",
        "action": [],
        "filter": []
    },
    "scm-change": {
        "name": "scm-change",
        "action": [],
        "filter": []
    },
    "scm-changes": {
        "name": "scm-changes",
        "action": [],
        "filter": []
    },
    "scm-compare": {
        "name": "scm-compare",
        "action": [],
        "filter": []
    },
    "scm-device-probe": {
        "name": "scm-device-probe",
        "action": [],
        "filter": []
    },
    "scm-egress-ip": {
        "name": "scm-egress-ip",
        "action": [],
        "filter": []
    },
    "scm-export": {
        "name": "scm-export",
        "action": [],
        "filter": []
    },
    "scm-export-xml": {
        "name": "scm-export-xml",
        "action": [],
        "filter": []
    },
    "scm-import": {
        "name": "scm-import",
        "action": [],
        "filter": []
    },
    "scm-local-config-probe": {
        "name": "scm-local-config-probe",
        "action": [],
        "filter": []
    },
    "scm-ngfw-psk-list": {
        "name": "scm-ngfw-psk-list",
        "action": [],
        "filter": []
    },
    "scm-panorama-to-change": {
        "name": "scm-panorama-to-change",
        "action": [],
        "filter": []
    },
    "scm-report": {
        "name": "scm-report",
        "action": [],
        "filter": []
    },
    "scm-sync": {
        "name": "scm-sync",
        "action": [],
        "filter": []
    },
    "scm-tenants": {
        "name": "scm-tenants",
        "action": [],
        "filter": []
    },
    "scm-xml-to-change": {
        "name": "scm-xml-to-change",
        "action": [],
        "filter": []
    },
    "securityprofile": {
        "name": "securityprofile",
        "action": {
            "alert-only-set": {
                "name": "alert-only-set",
                "MainFunction": {},
                "help": "runs the alert-only-set action of the profile's type for every profile selected with securityprofiletype= (any: all types): virus, spyware, vulnerability, url, file-blocking, wildfire, virus-and-wildfire, dns-security. Predefined profiles and types without alert-only-set are skipped."
            },
            "best-practice-set": {
                "name": "best-practice-set",
                "MainFunction": {},
                "help": "runs the best-practice-set action of the profile's type for every profile selected with securityprofiletype= (any: all types): virus, spyware, vulnerability, url, wildfire, virus-and-wildfire, dns-security. Predefined profiles and types without best-practice-set (e.g. file-blocking) are skipped."
            },
            "clone-predefined-and-change-references": {
                "name": "clone-predefined-and-change-references",
                "MainFunction": {}
            },
            "custom-url-category-add-ending-token": {
                "name": "custom-url-category-add-ending-token",
                "MainFunction": {},
                "args": {
                    "endingtoken": {
                        "type": "string",
                        "default": "\/",
                        "help": "supported ending token: '.', '\/', '?', '&', '=', ';', '+', '*', '\/*' - please be aware for '\/*' please use '$$*'\n\n'actions=custom-url-category-add-ending-token:\/' is the default value, it can NOT be run directly\nplease use: 'actions=custom-url-category-add-ending-token' to avoid problems like: '**ERROR** unsupported Action:\"\"'"
                    }
                }
            },
            "custom-url-category-add-member": {
                "name": "custom-url-category-add-member",
                "MainFunction": {},
                "args": {
                    "members": {
                        "type": "string",
                        "default": "*none*",
                        "help": "entries separated by '|', e.g. 'www.example.com|*.example.org\/\/path' - in an action argument '\/' is written '\/\/' and ':' is not possible (no http:\/\/; in the file both are fine)"
                    },
                    "file": {
                        "type": "string",
                        "default": "*none*",
                        "help": "file with one entry per line ('#' comments; http:\/\/ \/ https:\/\/ are removed, the host in lower case) - relative to the working folder, or '\/' written as '\/\/'"
                    }
                },
                "help": "adds entries to custom URL categories of type URL List (offline XML, api:\/\/ firewall \/ Panorama, scm-api:\/\/ SCM directly: PUT of the category; or in=scm-export:\/\/ then type=scm-xml-to-change \/ scm-change with dry-run)\ne.g. 'actions=custom-url-category-add-member:www.example.com|*.example.org' or 'actions=custom-url-category-add-member:*none*,urls.txt' with 'filter=(name eq My-Category)';\nonly categories of type URL List (Category Match: skipped); api:\/\/ sends the changed category (commit separately)"
            },
            "custom-url-category-fix-leading-dot": {
                "name": "custom-url-category-fix-leading-dot",
                "MainFunction": {}
            },
            "custom-url-category-remove-ending-token": {
                "name": "custom-url-category-remove-ending-token",
                "MainFunction": {},
                "args": {
                    "endingtoken": {
                        "type": "string",
                        "default": "\/",
                        "help": "supported ending token: '.', '\/', '?', '&', '=', ';', '+', '*', '\/*' - please be aware for '\/*' please use '$$*'\n\n'actions=custom-url-category-add-ending-token:\/' is the default value, it can NOT be run directly\nplease use: 'actions=custom-url-category-add-ending-token' to avoid problems like: '**ERROR** unsupported Action:\"\"'"
                    }
                }
            },
            "custom-url-category-remove-member": {
                "name": "custom-url-category-remove-member",
                "MainFunction": {},
                "args": {
                    "members": {
                        "type": "string",
                        "default": "*none*",
                        "help": "entries separated by '|' (normalized like custom-url-category-add-member)"
                    },
                    "file": {
                        "type": "string",
                        "default": "*none*",
                        "help": "file with one entry per line ('#' comments)"
                    }
                },
                "help": "removes entries from custom URL categories (offline XML, api:\/\/ firewall \/ Panorama, scm-api:\/\/ SCM directly; or in=scm-export:\/\/ then type=scm-xml-to-change \/ scm-change)"
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": "",
                        "help": "the new description (empty: removed); , : \/ | written as $$comma$$ $$colon$$ $$forwardslash$$ $$pipe$$"
                    }
                },
                "help": "sets (replaces) the description of an address, service, rule or security profile; empty: removed.\nExample: 'actions=description-set:web servers$$comma$$ DMZ'"
            },
            "detail-entry-add": {
                "name": "detail-entry-add",
                "MainFunction": {},
                "args": {
                    "list": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "rule, threat-exception, application-exception, dns-category (per profile type)"
                    },
                    "name": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "rule name, threat ID, application"
                    }
                },
                "help": "an entry of a list of the profile with the PAN-OS defaults (rules: at the end) - detail-entry-set for its fields. Example: 'actions=detail-entry-add:rule,block-critical\/detail-entry-set:rule,block-critical,severity,critical+high\/detail-entry-set:rule,block-critical,action,reset-both'"
            },
            "detail-entry-remove": {
                "name": "detail-entry-remove",
                "MainFunction": {},
                "args": {
                    "list": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an entry of a list of the profile (not the fixed ones: decoders)"
            },
            "detail-entry-set": {
                "name": "detail-entry-set",
                "MainFunction": {},
                "args": {
                    "list": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "field": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "e.g. action, severity, packet-capture, host, file-type, direction, analysis, wildfire-action, mlav-action, log-level, exempt-ip"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "several values joined with +"
                    }
                },
                "help": "one field of an entry of a list of the profile. Examples: 'actions=detail-entry-set:decoder,smtp,action,reset-both', 'actions=detail-entry-set:dns-category,pan-dns-sec-malware,action,sinkhole', 'actions=detail-entry-set:threat-exception,30003,exempt-ip,192.0.2.10+192.0.2.11'"
            },
            "detail-option-set": {
                "name": "detail-option-set",
                "MainFunction": {},
                "args": {
                    "option": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "virus: packet-capture; spyware: sinkhole-ipv4, sinkhole-ipv6; url-filtering: log-container-page-only, safe-search-enforcement, log-http-hdr-xff, log-http-hdr-user-agent, log-http-hdr-referer, local-inline-cat, cloud-inline-cat"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "an option of the profile. Example: 'actions=detail-option-set:log-http-hdr-xff,yes'"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-xml": {
                "name": "display-xml",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "dns-security.alert-only-set": {
                "name": "dns-security.alert-only-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'dns-security.alert-only-set:FALSE' - define correct DNSSecurity Profile setting if License is NOT available"
                    }
                }
            },
            "dns-security.best-practice-set": {
                "name": "dns-security.best-practice-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'dns-security.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "exportsptohtml": {
                "name": "exportSPtoHTML",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse",
                            "BestPractice",
                            "Visibility",
                            "Adoption",
                            "URLmembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - TotalUse : list a counter how often this object is used\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if SP log is configured\n  - Adoption : show if SP log is used\n  - URLmembers : add URL members also if bestpractice or visibility is added\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse",
                            "BestPractice",
                            "Visibility",
                            "Adoption",
                            "URLmembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - TotalUse : list a counter how often this object is used\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if SP log is configured\n  - Adoption : show if SP log is used\n  - URLmembers : add URL members also if bestpractice or visibility is added\n"
                    }
                }
            },
            "file-blocking.alert-only-set": {
                "name": "file-blocking.alert-only-set",
                "MainFunction": {}
            },
            "file-blocking.rules.alert-only-set": {
                "name": "file-blocking.rules.alert-only-set",
                "MainFunction": {}
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch"
                        ]
                    }
                }
            },
            "move_from-shared_to_lowest_possible_dg": {
                "name": "move_from-shared_to_lowest_possible_DG",
                "MainFunction": {}
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "spyware.alert-only-set": {
                "name": "spyware.alert-only-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.alert-only-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.best-practice-set": {
                "name": "spyware.best-practice-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.botnet.alert-only-set": {
                "name": "spyware.botnet.alert-only-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.botnet.best-practice-set": {
                "name": "spyware.botnet.best-practice-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.dns.alert-only-set": {
                "name": "spyware.dns.alert-only-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.dns.best-practice-set": {
                "name": "spyware.dns.best-practice-set",
                "MainFunction": {},
                "args": {
                    "has-DNS-license": {
                        "type": "bool",
                        "default": "true",
                        "help": "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
                    }
                }
            },
            "spyware.inline-ml.alert-only-set": {
                "name": "spyware.inline-ml.alert-only-set",
                "MainFunction": {}
            },
            "spyware.inline-ml.best-practice-set": {
                "name": "spyware.inline-ml.best-practice-set",
                "MainFunction": {}
            },
            "spyware.rules.alert-only-set": {
                "name": "spyware.rules.alert-only-set",
                "MainFunction": {}
            },
            "spyware.rules.best-practice-set": {
                "name": "spyware.rules.best-practice-set",
                "MainFunction": {}
            },
            "url-category-table": {
                "name": "url-category-table",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "the HTML file of the table ('\/' in a path written as '\/\/')"
                    }
                },
                "help": "url-filtering: a table of all URL categories (every predefined category, then the custom categories) and the selected URL filtering profiles - the action of each profile per category, the first row: where the profile is used (profile groups \/ rules), the last column: SSL decryption ('not decrypted' where an enabled no-decrypt decryption rule lists the category). Example: 'type=securityprofile securityprofiletype=url-filtering location=any actions=url-category-table:urls.html'"
            },
            "url-filtering-action-set": {
                "name": "url-filtering-action-set",
                "MainFunction": {},
                "args": {
                    "action": {
                        "type": "string",
                        "default": "false"
                    },
                    "url-category": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "url.action-set": {
                "name": "url.action-set",
                "MainFunction": {},
                "args": {
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "allow, alert, block, continue, override"
                    },
                    "filter": {
                        "type": "string",
                        "default": "all",
                        "help": "all \/ all-[action] \/ category"
                    }
                }
            },
            "url.alert-only-set": {
                "name": "url.alert-only-set",
                "MainFunction": {}
            },
            "url.best-practice-set": {
                "name": "url.best-practice-set",
                "MainFunction": {}
            },
            "url.category-action-set": {
                "name": "url.category-action-set",
                "MainFunction": {},
                "args": {
                    "category": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "alert",
                            "allow",
                            "block",
                            "continue",
                            "override"
                        ]
                    }
                },
                "help": "url-filtering: the site access action of one URL category (the credential detection: url.credential-action-set). Example: 'actions=url.category-action-set:gambling,block'"
            },
            "url.credential-action-set": {
                "name": "url.credential-action-set",
                "MainFunction": {},
                "args": {
                    "category": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "alert",
                            "allow",
                            "block",
                            "continue"
                        ]
                    }
                },
                "help": "url-filtering: the action of a URL category for the user credential detection. Example: 'actions=url.credential-action-set:financial-services,block'"
            },
            "url.credential-enforcement.alert-only-set": {
                "name": "url.credential-enforcement.alert-only-set",
                "MainFunction": {}
            },
            "url.credential-enforcement.log-severity": {
                "name": "url.credential-enforcement.log-severity",
                "MainFunction": {},
                "args": {
                    "severity": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "\"critical\", \"high\",\"medium\",\"low\",\"informational\""
                    }
                }
            },
            "url.credential-enforcement.mode": {
                "name": "url.credential-enforcement.mode",
                "MainFunction": {},
                "args": {
                    "mode": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "\"disabled\", \"ip-user\",\"domain-credentials\",\"group-mapping\""
                    }
                }
            },
            "url.credential-enforcement.mode.alert-only-set": {
                "name": "url.credential-enforcement.mode.alert-only-set",
                "MainFunction": {}
            },
            "url.inline-ml.alert-only-set": {
                "name": "url.inline-ml.alert-only-set",
                "MainFunction": {}
            },
            "url.siteaccess.alert-only-set": {
                "name": "url.siteaccess.alert-only-set",
                "MainFunction": {}
            },
            "url.user-credential-detection.action-set": {
                "name": "url.user-credential-detection.action-set",
                "MainFunction": {},
                "args": {
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "allow, alert, block, continue, override"
                    },
                    "filter": {
                        "type": "string",
                        "default": "all",
                        "help": "all \/ all-[action] \/ category"
                    }
                }
            },
            "virus-and-wildfire.alert-only-set": {
                "name": "virus-and-wildfire.alert-only-set",
                "MainFunction": {}
            },
            "virus-and-wildfire.best-practice-set": {
                "name": "virus-and-wildfire.best-practice-set",
                "MainFunction": {}
            },
            "virus.alert-only-set": {
                "name": "virus.alert-only-set",
                "MainFunction": {}
            },
            "virus.best-practice-set": {
                "name": "virus.best-practice-set",
                "MainFunction": {}
            },
            "virus.decoder.alert-only-set": {
                "name": "virus.decoder.alert-only-set",
                "MainFunction": {}
            },
            "virus.decoder.best-practice-set": {
                "name": "virus.decoder.best-practice-set",
                "MainFunction": {}
            },
            "virus.inline-ml.alert-only-set": {
                "name": "virus.inline-ml.alert-only-set",
                "MainFunction": {}
            },
            "virus.inline-ml.best-practice-set": {
                "name": "virus.inline-ml.best-practice-set",
                "MainFunction": {}
            },
            "vulnerability.alert-only-set": {
                "name": "vulnerability.alert-only-set",
                "MainFunction": {}
            },
            "vulnerability.best-practice-set": {
                "name": "vulnerability.best-practice-set",
                "MainFunction": {}
            },
            "vulnerability.inline-ml.alert-only-set": {
                "name": "vulnerability.inline-ml.alert-only-set",
                "MainFunction": {}
            },
            "vulnerability.inline-ml.best-practice-set": {
                "name": "vulnerability.inline-ml.best-practice-set",
                "MainFunction": {}
            },
            "vulnerability.rules.alert-only-set": {
                "name": "vulnerability.rules.alert-only-set",
                "MainFunction": {}
            },
            "vulnerability.rules.best-practice-set": {
                "name": "vulnerability.rules.best-practice-set",
                "MainFunction": {}
            },
            "wildfire.alert-only-set": {
                "name": "wildfire.alert-only-set",
                "MainFunction": {}
            },
            "wildfire.best-practice-set": {
                "name": "wildfire.best-practice-set",
                "MainFunction": {}
            },
            "wildfire.inline-ml.alert-only-set": {
                "name": "wildfire.inline-ml.alert-only-set",
                "MainFunction": {}
            },
            "wildfire.inline-ml.best-practice-set": {
                "name": "wildfire.inline-ml.best-practice-set",
                "MainFunction": {}
            },
            "wildfire.rules.alert-only-set": {
                "name": "wildfire.rules.alert-only-set",
                "MainFunction": {}
            }
        },
        "filter": {
            "as": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware"
                    }
                }
            },
            "as.mica-engine": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as.mica-engine is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as.mica-engine is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware"
                    }
                }
            },
            "as.rules": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as.rules is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(as.rules is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware"
                    }
                }
            },
            "av": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av is.vis)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "av.action": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "av.actions": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "av.mica-engine": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av.mica-engine is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av.mica-engine is.best-practice)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "av.mlav-action": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "av.wildfire-action": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus,virus-and-wildfire-analysis"
                    }
                }
            },
            "avwf": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=virus-and-wildfire-analysis"
                    }
                }
            },
            "cloud-inline-analysis": {
                "operators": {
                    "is.enabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware,vulnerability,wildfire'"
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware,vulnerability,wildfire'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware,vulnerability,wildfire'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware,vulnerability,virus,wildfire"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware,vulnerability,virus,wildfire"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware,vulnerability,virus,wildfire"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware,vulnerability,virus,wildfire"
                    }
                }
            },
            "cloud-inline-analysis.action": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware,vulnerability,wildfire'"
                    }
                }
            },
            "device": {
                "operators": {
                    "is.buckbeak": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "df": {
                "operators": {
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=data-filtering' e.g. 'filter=(df is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=data-filtering' e.g. 'filter=(df is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=data-filtering"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=data-filtering"
                    }
                }
            },
            "dns-list": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware,dns-security"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware,dns-security"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware,dns-security"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware,dns-security"
                    }
                }
            },
            "dns-list.action": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% sinkhole)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-list.action has sinkhole)' possible values: alert\/allow\/block\/sinkhole"
                    }
                }
            },
            "dns-list.packet-capture": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% disable)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-list.packet-capture has disable)' possible values: disable\/single-packet\/extended-capture"
                    }
                }
            },
            "dns-rule": {
                "operators": {
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "'securityprofiletype=spyware' example: 'filter=(dns-rule has.from.query subquery1)' 'subquery1=(action eq alert)'"
                    }
                }
            },
            "dns-security": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=spyware,dns-security"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=spyware,dns-security"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=spyware,dns-security"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=spyware,dns-security"
                    }
                }
            },
            "dns-security.action": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% sinkhole)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-security.action has sinkhole)' possible values: default\/allow\/block\/sinkhole"
                    }
                }
            },
            "dns-security.packet-capture": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% disable)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware' e.g. 'filter=(dns-security.packet-capture has disable)' possible values: disable\/single-packet\/extended-capture"
                    }
                }
            },
            "dnssec": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=dns-security' e.g. 'filter=(dnssec is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=dns-security' e.g. 'filter=(dnssec is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=virus' e.g. 'filter=(av is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=dns-security"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=dns-security"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=dns-security"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=dns-security"
                    }
                }
            },
            "exception": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware,vulnerability'"
                    },
                    "is.set": {
                        "Function": {},
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware,vulnerability'"
                    }
                }
            },
            "exempt-ip.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=spyware,vulnerability'"
                    }
                }
            },
            "fb": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=file-blocking"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=file-blocking"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=file-blocking"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=file-blocking"
                    }
                }
            },
            "fb.rules": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=file-blocking' e.g. 'filter=(fb.rules is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=file-blocking' e.g. 'filter=(fb.rules is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=file-blocking"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=file-blocking"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=file-blocking"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=file-blocking"
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name.length": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 63)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "threat-rule": {
                "operators": {
                    "has.from.query": {
                        "Function": {},
                        "arg": true,
                        "help": "'securityprofiletype=spyware,vulnerability,file-blocking,wildfire-analysis' example: 'filter=(threat-rule has.from.query subquery1)' 'subquery1=(action eq alert)'"
                    }
                }
            },
            "url": {
                "operators": {
                    "alert.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "alert-credential.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "block.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "block-credential.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "allow.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "allow-credential.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "continue.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "override.has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url is.adoption)'"
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url is.best-practice)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=url-filtering"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    }
                }
            },
            "url.mica-engine": {
                "operators": {
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.visibility)'"
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.best-practice)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.best-practice)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=url-filtering"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    }
                }
            },
            "url.site-access": {
                "operators": {
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.adoption)'"
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.best-practice)'"
                    },
                    "allow.is.set": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access allow.is.set)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=url-filtering"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    }
                }
            },
            "url.user-credential-detection": {
                "operators": {
                    "is.disabled": {
                        "Function": {},
                        "ci": {
                            "fString": "(%PROP% )",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "is.ip-user-mapping": {
                        "Function": {},
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        },
                        "help": "'securityprofiletype=url'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.adoption)'"
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.best-practice)'"
                    },
                    "allow.is.set": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=url-filtering' e.g. 'filter=(user-credential-detection allow.is.set)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=url-filtering"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=url-filtering"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=url-filtering"
                    }
                }
            },
            "vp": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=vulnerability"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    }
                }
            },
            "vp.mica-engine": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vp.mica-engine is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vp.mica-engine is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=vulnerability"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    }
                }
            },
            "vp.rules": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vp.rules is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=vulnerability' e.g. 'filter=(vp.rules is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=vulnerability"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=vulnerability"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=vulnerability"
                    }
                }
            },
            "wf": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.visibility)'"
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.adoption)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    }
                }
            },
            "wf.mica-engine": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.mica-engine is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.mica-engine is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    }
                }
            },
            "wf.rules": {
                "operators": {
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.best-practice)'"
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "help": "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.visibility)'"
                    },
                    "is.visibility.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.visibility' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.visibility.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.visibility' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.na": {
                        "Function": {},
                        "arg": false,
                        "help": "N\/A: the BP JSON lists nothing to check for this profile ('is.best-practice' returns null); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    },
                    "is.best-practice.checked": {
                        "Function": {},
                        "arg": false,
                        "help": "checked: the BP JSON lists something to check for this profile ('is.best-practice' returns TRUE or FALSE); securityprofiletype=wildfire,virus-and-wildfire-analysis"
                    }
                }
            }
        }
    },
    "securityprofile-merger": {
        "name": "securityprofile-merger",
        "action": [],
        "filter": []
    },
    "securityprofilegroup": {
        "name": "securityprofilegroup",
        "action": {
            "create": {
                "name": "create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "spg-name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse",
                            "BestPractice",
                            "Visibility",
                            "Adoption"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - TotalUse : list a counter how often this object is used\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if SP log is configured\n  - Adoption : show if SP log is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse",
                            "BestPractice",
                            "Visibility",
                            "Adoption"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - TotalUse : list a counter how often this object is used\n  - BestPractice : show if BestPractice is configured\n  - Visibility : show if SP log is configured\n  - Adoption : show if SP log is used\n"
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames the profile group and every rule that uses it"
            },
            "securityprofile-remove": {
                "name": "securityProfile-Remove",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "any",
                        "choices": [
                            "any",
                            "virus",
                            "vulnerability",
                            "url-filtering",
                            "data-filtering",
                            "file-blocking",
                            "spyware",
                            "wildfire",
                            "virus-and-wildfire",
                            "dns-security",
                            "saas-security"
                        ]
                    }
                },
                "help": "removes the profile of a type, any: every profile of the group"
            },
            "securityprofile-set": {
                "name": "securityProfile-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "virus",
                            "vulnerability",
                            "url-filtering",
                            "data-filtering",
                            "file-blocking",
                            "spyware",
                            "wildfire",
                            "virus-and-wildfire",
                            "dns-security",
                            "saas-security"
                        ]
                    },
                    "profName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "sets the profile of a type - a profile of the location of the group, above it or a predefined one (default, strict, \u2026). SCM: virus \/ wildfire set the virus-and-wildfire-analysis profile. Example: 'actions=securityProfile-Set:spyware,strict'"
            }
        },
        "filter": {
            "device": {
                "operators": {
                    "is.buckbeak": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.best-practice": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.adoption": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.predefined.secprof": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject": {
                "operators": {
                    "rule.is.enabled": {
                        "Function": {},
                        "arg": false,
                        "help": "returns TRUE if refobject is SecurityRule and disabled",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "secprof": {
                "operators": {
                    "av-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% av-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "as-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% as-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "url-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% url-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "wf-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% wf-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "vuln-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "file-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "data-profile.is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% vuln-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% av-production)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "av-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "as-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "url-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "wf-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "avwf-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "dnssec-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "vuln-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "file-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "data-profile.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "nothing.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "securityprofilegroup-merger": {
        "name": "securityprofilegroup-merger",
        "action": [],
        "filter": []
    },
    "service": {
        "name": "service",
        "action": {
            "add-member": {
                "name": "add-member",
                "MainFunction": {},
                "args": {
                    "membername": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "adds an object \/ group of the location of the group or above it to a static address \/ service group.\nExample: 'actions=add-member:h-10.0.0.1'"
            },
            "addobjectwhereused": {
                "name": "addObjectWhereUsed",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "create-service": {
                "name": "create-service",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "protocol": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "port": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "sport": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "description": {
                        "type": "string",
                        "default": "---"
                    }
                }
            },
            "create-servicegroup": {
                "name": "create-servicegroup",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "decommission": {
                "name": "decommission",
                "MainFunction": {},
                "args": {
                    "file": {
                        "type": "string",
                        "default": "false"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "description-append": {
                "name": "description-Append",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ ; example 'actions=description-append:$$comma$$word1'\n"
                    }
                },
                "help": ""
            },
            "description-delete": {
                "name": "description-Delete",
                "MainFunction": {}
            },
            "description-set": {
                "name": "description-set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": "",
                        "help": "the new description (empty: removed); , : \/ | written as $$comma$$ $$colon$$ $$forwardslash$$ $$pipe$$"
                    }
                },
                "help": "sets (replaces) the description of an address, service, rule or security profile; empty: removed.\nExample: 'actions=description-set:web servers$$comma$$ DMZ'"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "dstport-set": {
                "name": "dstport-set",
                "MainFunction": {},
                "args": {
                    "ports": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "ports \/ ranges, separated by | (or ; or $$comma$$), e.g. 80|443|8000-8080"
                    }
                },
                "help": "sets the destination port(s) of a service. Example: 'actions=dstport-set:80|443|8000-8080'"
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveSRV",
                            "NestedMembers",
                            "ResolveGroupPath",
                            "ReachedDevices"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ReachedDevices : columns reached_devices (line for line), SCM: reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment), and reached_devices_count: the firewalls \/ Prisma Access deployments reached by the rules that use the object, directly or through a group that holds it - every rule, also a disabled one. As ReachedDevices of type=rule: SCM a Prisma Access deployment is marked '(not known)' when the configuration does not say whether it is set up, Panorama with the target of the rule. '---' \/ 0: the object reaches nothing. Empty on a firewall\n  - ResolveGroupPath : beside the members a column 'member type' (service \/ service-group); with NestedMembers beside the nested members a column 'parent of nested member' (the group that holds the object)\n  - ResolveSRV\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveSRV",
                            "NestedMembers",
                            "ResolveGroupPath",
                            "ReachedDevices"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ReachedDevices : columns reached_devices (line for line), SCM: reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment), and reached_devices_count: the firewalls \/ Prisma Access deployments reached by the rules that use the object, directly or through a group that holds it - every rule, also a disabled one. As ReachedDevices of type=rule: SCM a Prisma Access deployment is marked '(not known)' when the configuration does not say whether it is set up, Panorama with the target of the rule. '---' \/ 0: the object reaches nothing. Empty on a firewall\n  - ResolveGroupPath : beside the members a column 'member type' (service \/ service-group); with NestedMembers beside the nested members a column 'parent of nested member' (the group that holds the object)\n  - ResolveSRV\n"
                    }
                }
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch",
                            "removeIfNumericalMatch"
                        ]
                    },
                    "recursive": {
                        "type": "bool",
                        "default": false
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-Rename",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$destinationport$$ : destination Port\n  - $$protocol$$ : service protocol\n  - $$sourceport$$ : source Port\n  - $$timeout$$ : timeout value of the object\n  - $$location$$ : name of the location where this object is based\n"
                    }
                },
                "help": ""
            },
            "name-rename-location": {
                "name": "name-Rename-location",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$location$$ : name of the location where this object is based\n"
                    }
                },
                "help": ""
            },
            "name-rename-wrong-characters": {
                "name": "name-Rename-wrong-characters",
                "MainFunction": {},
                "help": ""
            },
            "name-replace-character": {
                "name": "name-Replace-Character",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": ""
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "protocol-set": {
                "name": "protocol-set",
                "MainFunction": {},
                "args": {
                    "protocol": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "tcp",
                            "udp"
                        ]
                    }
                },
                "help": "sets the protocol of a service (tcp \/ udp); ports and timeout stay. Example: 'actions=protocol-set:udp'"
            },
            "remove-member": {
                "name": "remove-member",
                "MainFunction": {},
                "args": {
                    "membername": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes a member of a static address \/ service group (not the last one).\nExample: 'actions=remove-member:h-10.0.0.1'"
            },
            "removewhereused": {
                "name": "removeWhereUsed",
                "MainFunction": {},
                "args": {
                    "actionIfLastMemberInRule": {
                        "type": "string",
                        "default": "delete",
                        "choices": [
                            "delete",
                            "disable",
                            "setAny"
                        ]
                    },
                    "actionIfLastMemberInGroup": {
                        "type": "string",
                        "default": "delete",
                        "choices": [
                            "delete",
                            "skip"
                        ]
                    }
                },
                "help": "removes the object from every rule and group it is used in.\n  - actionIfLastMemberInRule: what to do with a rule if the object is the last member of its source\/destination\/service: delete | disable | setAny\n  - actionIfLastMemberInGroup: what to do with a group if the object is its last member:\n     - delete: remove the group where it is used (using actionIfLastMemberInRule, also for nested groups) and delete it\n     - skip: keep the object in this group\n  example: 'actions=removeWhereUsed:disable,skip'"
            },
            "replacebymembers": {
                "name": "replaceByMembers",
                "MainFunction": {}
            },
            "replacebymembersanddelete": {
                "name": "replaceByMembersAndDelete",
                "MainFunction": {}
            },
            "replacegroupbyservice": {
                "name": "replaceGroupByService",
                "MainFunction": {}
            },
            "replacewithobject": {
                "name": "replaceWithObject",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "show-dstportmapping": {
                "name": "show-dstportmapping",
                "MainFunction": {}
            },
            "sourceport-delete": {
                "name": "sourceport-delete",
                "MainFunction": {}
            },
            "sourceport-set": {
                "name": "sourceport-set",
                "MainFunction": {},
                "args": {
                    "sourceportValue": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "split-large-service-groups": {
                "name": "split-large-service-groups",
                "MainFunction": {},
                "args": {
                    "largeGroupsCount": {
                        "type": "string",
                        "default": "2490"
                    }
                }
            },
            "tag-add": {
                "name": "tag-Add",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-add-force": {
                "name": "tag-Add-Force",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-remove": {
                "name": "tag-Remove",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "tagName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "tag-remove-all": {
                "name": "tag-Remove-All",
                "section": "tag",
                "MainFunction": {}
            },
            "tag-remove-regex": {
                "name": "tag-Remove-Regex",
                "section": "tag",
                "MainFunction": {},
                "args": {
                    "regex": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "timeout-halfclose-set": {
                "name": "timeout-halfclose-set",
                "MainFunction": {},
                "args": {
                    "timeoutValue": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "timeout-inherit": {
                "name": "timeout-inherit",
                "MainFunction": {}
            },
            "timeout-set": {
                "name": "timeout-set",
                "MainFunction": {},
                "args": {
                    "timeoutValue": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "timeout-timewait-set": {
                "name": "timeout-timewait-set",
                "MainFunction": {},
                "args": {
                    "timeoutValue": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "description": {
                "operators": {
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "member.name": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "members.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% new test 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% new test 2)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.wrong.characters": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% udp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "possible variables to bring in as argument: $$current.name$$ \/ $$protocol$$ \/ $$destinationport$$ \/ $$soruceport$$ \/ $$timeout$$",
                        "ci": {
                            "fString": "(%PROP% \/tcp\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.group.as.member": {
                        "Function": {},
                        "arg": false
                    },
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.member.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is a direct member of the group specified in argument (members of sub-groups: is.recursive.member.of)",
                        "ci": {
                            "fString": "(%PROP% shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.group": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.recursive.member.of": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% grp-in-grp-srv)",
                            "input": "input\/panorama-8.0-merger.xml"
                        }
                    },
                    "is.tcp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.udp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.misconfigured": {
                        "Function": {},
                        "arg": false,
                        "help": "the name says another protocol: \/udp\/i in the name but protocol tcp, \/tcp\/i but protocol udp",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.missconfigured": {
                        "deprecated": "this filter \"object is.missconfigured\" is deprecated, you should use \"object is.misconfigured\" instead!",
                        "help": "deprecated, use is.misconfigured",
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.srcport": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "srcport.is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.variable": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable ($name) - the placeholder of a rule \/ group, or an address object with a variable as value"
                    },
                    "is.variable.undefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable no definition serves where it is used (no folder \/ device of its place defines it)"
                    },
                    "is.variable.missing.on.device": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable that at least one firewall \/ deployment of its place gets no value for"
                    },
                    "is.variable.unattached": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable used in a snippet attached to no folder \/ device (no firewall gets a value)"
                    }
                }
            },
            "port.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "port.tcp.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "port.udp.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 443)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocationcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject": {
                "operators": {
                    "tag.has": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.rulestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "sourceport.value": {
                "operators": {
                    "string.eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 80)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.single.port": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.port.range": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.comma.separated": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/tcp\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tag": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "argObjectFinder": {},
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.nocase": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% test)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/grp\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "tag.count": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "timeout": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "timeout-halfclose": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "timeout-halfclose.value": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "timeout-timewait": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "timeout-timewait.value": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "timeout.value": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "value": {
                "operators": {
                    "string.eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 80)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.single.port": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.port.range": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.comma.separated": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/tcp\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "value.length": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "service-merger": {
        "name": "service-merger",
        "action": [],
        "filter": []
    },
    "servicegroup-merger": {
        "name": "servicegroup-merger",
        "action": [],
        "filter": []
    },
    "session-browser": {
        "name": "session-browser",
        "action": [],
        "filter": []
    },
    "software-download": {
        "name": "software-download",
        "action": [],
        "filter": []
    },
    "software-preparation": {
        "name": "software-preparation",
        "action": [],
        "filter": []
    },
    "software-remove": {
        "name": "software-remove",
        "action": [],
        "filter": []
    },
    "spiffy": {
        "name": "spiffy",
        "action": [],
        "filter": []
    },
    "ssh-connector": {
        "name": "ssh-connector",
        "action": [],
        "filter": []
    },
    "ssl-tls-service-profile": {
        "name": "ssl-tls-service-profile",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": []
    },
    "static-route": {
        "name": "static-route",
        "action": {
            "admin-distance-set": {
                "name": "admin-distance-Set",
                "MainFunction": {},
                "args": {
                    "value": {
                        "type": "string",
                        "default": "",
                        "help": "10-240; empty: default of the router"
                    }
                },
                "help": "administrative distance"
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "destination-set": {
                "name": "destination-Set",
                "MainFunction": {},
                "args": {
                    "destination": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "IPv4 network (e.g. 10.0.0.0\/\/8 - \/\/ is a \/) or address object"
                    }
                },
                "help": "destination"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-nexthop-ips": {
                "name": "display-nexthop-ips",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP",
                            "NestedMembers"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - NestedMembers: lists all members, even the ones that may be included in nested groups\n  - ResolveIP\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "interface-set": {
                "name": "interface-Set",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "interface; empty: removed"
            },
            "metric-set": {
                "name": "metric-Set",
                "MainFunction": {},
                "args": {
                    "metric": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "1-65535"
                    }
                },
                "help": "metric"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "nexthop-set": {
                "name": "nexthop-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "ip-address",
                            "next-vr",
                            "discard",
                            "none"
                        ]
                    },
                    "value": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "next hop"
            },
            "route-table-set": {
                "name": "route-table-Set",
                "MainFunction": {},
                "args": {
                    "table": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "unicast",
                            "multicast",
                            "both",
                            "no-install"
                        ]
                    }
                },
                "help": "route table"
            }
        },
        "filter": {
            "destination": {
                "operators": {
                    "ip4.includes-full": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1.1.1.1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "nexthop-interface": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "nexthop-ip": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "nexthop-vr": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "virtualrouter-name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "stats": {
        "name": "stats",
        "action": [],
        "filter": []
    },
    "support-file": {
        "name": "support-file",
        "action": [],
        "filter": []
    },
    "support-file-read": {
        "name": "support-file-read",
        "action": [],
        "filter": []
    },
    "system-log": {
        "name": "system-log",
        "action": [],
        "filter": []
    },
    "tag": {
        "name": "tag",
        "action": {
            "color-set": {
                "name": "Color-set",
                "MainFunction": {},
                "args": {
                    "color": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "none",
                            "red",
                            "green",
                            "blue",
                            "yellow",
                            "copper",
                            "orange",
                            "purple",
                            "gray",
                            "light green",
                            "cyan",
                            "light gray",
                            "blue gray",
                            "lime",
                            "black",
                            "gold",
                            "brown",
                            "dark green"
                        ]
                    }
                }
            },
            "comments-add": {
                "name": "Comments-add",
                "MainFunction": {},
                "args": {
                    "comments": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "possible aliases: $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ ; example 'actions=comments-add:a$$comma$$b'"
                    }
                }
            },
            "comments-delete": {
                "name": "Comments-delete",
                "MainFunction": {}
            },
            "create": {
                "name": "create",
                "MainFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "move": {
                "name": "move",
                "MainFunction": {},
                "args": {
                    "location": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "mode": {
                        "type": "string",
                        "default": "skipIfConflict",
                        "choices": [
                            "skipIfConflict",
                            "removeIfMatch"
                        ]
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-Rename",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n  - $$location$$ : name of the location where this object is based\n  - $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$space$$\n"
                    }
                }
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "replace-with-object": {
                "name": "replace-With-Object",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "color": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% none)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "comments": {
                "operators": {
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/test\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "has.same-name.other.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when a firewall of the location in the argument (device group \/ vsys \/ SCM folder, or shared) gets another object of this name - the object is on a level of the location (its parents, shared) and is hidden by a nearer copy (or a higher one with ancestor-objects-take-precedence; an EDL before an address of the same name). ie: (object is.overriden.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding.for": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when this object is the one a firewall of the location in the argument gets and another object of the same name is on a level of that location (it hides it). ie: (object is.overriding.for DG-Berlin)",
                        "ci": {
                            "fString": "(%PROP% shared)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriden": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.overriding": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overriden.at.lower.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "overrides.upper.level": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject": {
                "operators": {
                    "tag.has": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches refobjectname",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.rulestore": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "tag-merger": {
        "name": "tag-merger",
        "action": [],
        "filter": []
    },
    "threat": {
        "name": "threat",
        "action": {
            "display": {
                "name": "display",
                "GlobalInitFunction": {},
                "MainFunction": {},
                "GlobalFinishFunction": {}
            },
            "display-xml": {
                "name": "display-xml",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            }
        },
        "filter": {
            "category": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "cve": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% -)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "default-action": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "max-engine-version": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.empty": {
                        "eval": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "min-engine-version": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% -)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.disabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has.exception": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject.ip_exemption.count": {
                "operators": {
                    ">,<,=,!": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refobject.time_attribute": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "severity": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "threatname": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ftp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "type": {
                "operators": {
                    "is.vulnerability": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.spyware": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "threat-log": {
        "name": "threat-log",
        "action": [],
        "filter": []
    },
    "threat-rule": {
        "name": "threat-rule",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "display-xml": {
                "name": "display-xml",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n"
                    }
                }
            }
        },
        "filter": {
            "action": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% reset-both )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "application": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "category": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% brute-force )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "direction": {
                "operators": {
                    "is.both": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "filetype": {
                "operators": {
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "host": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% client )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.predefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a predefined object (PAN-OS \/ SCM: predefined store, threat database, predefined snippet), read only",
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "packet-capture": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% single-packet )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "severity": {
                "operators": {
                    "has": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% critical )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "threatname": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% any )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.any": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "traffic-log": {
        "name": "traffic-log",
        "action": [],
        "filter": []
    },
    "tsf": {
        "name": "tsf",
        "action": [],
        "filter": []
    },
    "upload": {
        "name": "upload",
        "action": [],
        "filter": []
    },
    "url-check": {
        "name": "url-check",
        "action": [],
        "filter": []
    },
    "userid-mgr": {
        "name": "userid-mgr",
        "action": [],
        "filter": []
    },
    "util_get-action-filter": {
        "name": "util_get-action-filter",
        "action": [],
        "filter": []
    },
    "variable": {
        "name": "variable",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "the folder \/ snippet \/ device (template \/ template stack) of the definition"
                    }
                }
            },
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the name of the variable is the argument (with the $: (name eq $srv-web))"
                    },
                    "contains": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case"
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case"
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "object": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "help": "defined, but nothing that this definition serves uses the name (rules, groups, address objects, NAT, network, \u2026)"
                    },
                    "is.serving.no.device": {
                        "Function": {},
                        "arg": false,
                        "help": "no firewall \/ deployment takes its value from this definition (another one is nearer, or no device below; a Prisma Access deployment that is not set up does not count)"
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true
                    }
                }
            },
            "type": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "ip-netmask, ip-range, ip-wildcard, fqdn, zone, port, as-number, \u2026"
                    }
                }
            },
            "value": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true
                    },
                    "contains": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "vendor-migration": {
        "name": "vendor-migration",
        "action": [],
        "filter": []
    },
    "virtualwire": {
        "name": "virtualwire",
        "action": {
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "interface-set": {
                "name": "interface-Set",
                "MainFunction": {},
                "args": {
                    "number": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "1",
                            "2"
                        ]
                    },
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "interface 1 \/ 2 (of type virtual-wire)"
            },
            "link-state-pass-through-set": {
                "name": "link-state-pass-through-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "link state pass through"
            },
            "multicast-firewalling-set": {
                "name": "multicast-firewalling-Set",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                },
                "help": "multicast firewalling"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "tag-allowed-set": {
                "name": "tag-allowed-Set",
                "MainFunction": {},
                "args": {
                    "tags": {
                        "type": "string",
                        "default": "",
                        "help": "tags \/ ranges, separated by | (e.g. 0|10-20); empty: removed"
                    }
                },
                "help": "allowed VLAN tags"
            }
        },
        "filter": {
            "name": {
                "operators": {
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% ethernet1\/1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% DOES-NOT-EXIST)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% e)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% E)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/.\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    }
                }
            }
        }
    },
    "xml-issue": {
        "name": "xml-issue",
        "action": [],
        "filter": []
    },
    "xml-op-json": {
        "name": "xml-op-json",
        "action": [],
        "filter": []
    },
    "xpath": {
        "name": "xpath",
        "action": [],
        "filter": []
    },
    "zone": {
        "name": "zone",
        "action": {
            "delete": {
                "name": "delete",
                "MainFunction": {}
            },
            "delete-force": {
                "name": "delete-Force",
                "MainFunction": {}
            },
            "deleteforce": {
                "name": "deleteForce",
                "MainFunction": {},
                "deprecated": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!",
                "help": "this action \"deleteForce\" is deprecated, you should use \"delete-Fore\" instead!"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - ResolveIP : list the IP addresses of the interfaces of the zone\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "ResolveIP"
                        ],
                        "help": "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n  - ResolveIP : list the IP addresses of the interfaces of the zone\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - WhereUsed : list places where object is used (rules, groups ...)\n"
                    }
                }
            },
            "interface-add": {
                "name": "interface-add",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "an interface of the location or above it ('\/' written as '\/\/'); a zone: of its type, imported into its vsys, in no other zone; a router: in no other router"
                    }
                },
                "help": "adds an interface to a virtual \/ logical router or a zone. Example: 'actions=interface-add:ethernet1\/\/2'"
            },
            "interface-remove": {
                "name": "interface-remove",
                "MainFunction": {},
                "args": {
                    "interface": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "removes an interface from a virtual \/ logical router or a zone. Example: 'actions=interface-remove:ethernet1\/\/2'"
            },
            "logsetting-set": {
                "name": "logsetting-Set",
                "MainFunction": {},
                "args": {
                    "logforwardingprofile-name": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "this argument can be also 'none' to remove the Log Setting back to PAN-OS default."
                    }
                }
            },
            "name-addprefix": {
                "name": "name-addPrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-addsuffix": {
                "name": "name-addSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removeprefix": {
                "name": "name-removePrefix",
                "MainFunction": {},
                "args": {
                    "prefix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-removesuffix": {
                "name": "name-removeSuffix",
                "MainFunction": {},
                "args": {
                    "suffix": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "name-rename": {
                "name": "name-Rename",
                "MainFunction": {},
                "args": {
                    "stringFormula": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "This string is used to compose a name. You can use the following aliases :\n  - $$current.name$$ : current name of the object\n"
                    }
                },
                "help": ""
            },
            "name-replace-character": {
                "name": "name-Replace-Character",
                "MainFunction": {},
                "args": {
                    "search": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "replace": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": ""
            },
            "name-tolowercase": {
                "name": "name-toLowerCase",
                "MainFunction": {}
            },
            "name-toucwords": {
                "name": "name-toUCWords",
                "MainFunction": {}
            },
            "name-touppercase": {
                "name": "name-toUpperCase",
                "MainFunction": {}
            },
            "packetbufferprotection-set": {
                "name": "PacketBufferProtection-Set",
                "MainFunction": {},
                "args": {
                    "PacketBufferProtection": {
                        "type": "bool",
                        "default": "*nodefault*"
                    }
                }
            },
            "replacewithobject": {
                "name": "replaceWithObject",
                "MainFunction": {},
                "args": {
                    "objectName": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            },
            "userid-enable": {
                "name": "UserID-enable",
                "MainFunction": {},
                "args": {
                    "enable": {
                        "type": "bool",
                        "default": "TRUE"
                    }
                }
            },
            "zpp-set": {
                "name": "zpp-Set",
                "MainFunction": {},
                "args": {
                    "ZPP-name": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                }
            }
        },
        "filter": {
            "interface": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "logprof": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "return true if Log Forwarding Profile is the one specified in argument",
                        "ci": {
                            "fString": "(%PROP%  log_to_panorama)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "manageddevice": {
                "operators": {
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice is.in.file FILENAME)'"
                    },
                    "is.in.list": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice is.in.list serial1,serial2)'"
                    },
                    "with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is not assigned to a device group, e.g. 'filter=(manageddevice with-no-dg)'"
                    }
                }
            },
            "manageddevice.all": {
                "operators": {
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice.all is.in.file FILENAME)'"
                    },
                    "is.in.list": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice.all is.in.list serial1,serial2)'"
                    },
                    "with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when the owning template (through any template stack) reaches at least one firewall and none of these firewalls is assigned to a device group, e.g. 'filter=(manageddevice.all with-no-dg)'"
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.visible": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.variable": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable ($name) - the placeholder of a rule \/ group, or an address object with a variable as value"
                    },
                    "is.variable.undefined": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable no definition serves where it is used (no folder \/ device of its place defines it)"
                    },
                    "is.variable.missing.on.device": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable that at least one firewall \/ deployment of its place gets no value for"
                    },
                    "is.variable.unattached": {
                        "Function": {},
                        "arg": false,
                        "help": "a variable used in a snippet attached to no folder \/ device (no firewall gets a value)"
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "template.owner": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when no template stack holding the owning template (or the owning template stack itself) carries a firewall"
                    }
                }
            },
            "type": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true
                    }
                }
            },
            "userid": {
                "operators": {
                    "is.enabled": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "zpp": {
                "operators": {
                    "is.set": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "return true if Zone Protection Profile is the one specified in argument",
                        "ci": {
                            "fString": "(%PROP%  log_to_panorama)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            }
        }
    },
    "zone-protection-profile": {
        "name": "zone-protection-profile",
        "action": {
            "alert-only-set": {
                "name": "alert-only-set",
                "MainFunction": {}
            },
            "description-set": {
                "name": "description-Set",
                "MainFunction": {},
                "args": {
                    "description": {
                        "type": "string",
                        "default": ""
                    }
                },
                "help": "description; empty: removed"
            },
            "display": {
                "name": "display",
                "MainFunction": {}
            },
            "displayreferences": {
                "name": "displayReferences",
                "MainFunction": {}
            },
            "exporttoexcel": {
                "name": "exportToExcel",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "exporttohtml": {
                "name": "exportToHtml",
                "MainFunction": {},
                "GlobalInitFunction": {},
                "GlobalFinishFunction": {},
                "args": {
                    "filename": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "additionalFields": {
                        "type": "pipeSeparatedList",
                        "subtype": "string",
                        "default": "*NONE*",
                        "choices": [
                            "WhereUsed",
                            "UsedInLocation",
                            "TotalUse"
                        ],
                        "help": "pipe(|) separated list of additional field to include in the report. The following is available:\n  - WhereUsed : list places where object is used (rules, groups ...)\n  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n  - TotalUse : list a counter how often this object is used\n"
                    }
                }
            },
            "flood-set": {
                "name": "flood-Set",
                "MainFunction": {},
                "args": {
                    "type": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "tcp-syn",
                            "udp",
                            "icmp",
                            "icmpv6",
                            "other-ip"
                        ]
                    },
                    "enable": {
                        "type": "bool",
                        "default": "*nodefault*"
                    },
                    "alarm-rate": {
                        "type": "string",
                        "default": "",
                        "help": "connections \/ s; empty: kept"
                    },
                    "activate-rate": {
                        "type": "string",
                        "default": "",
                        "help": "connections \/ s; empty: kept"
                    },
                    "maximal-rate": {
                        "type": "string",
                        "default": "",
                        "help": "connections \/ s; empty: kept"
                    },
                    "syn-action": {
                        "type": "string",
                        "default": "",
                        "choices": [
                            "",
                            "red",
                            "syn-cookies"
                        ]
                    }
                },
                "help": "flood protection of a type"
            },
            "name-rename": {
                "name": "name-rename",
                "MainFunction": {},
                "args": {
                    "newname": {
                        "type": "string",
                        "default": "*nodefault*"
                    }
                },
                "help": "renames a network object and updates every object that names it. Example: 'actions=name-rename:ike-aes256'"
            },
            "packet-set": {
                "name": "packet-Set",
                "MainFunction": {},
                "args": {
                    "option": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "a packet based protection, e.g. discard-ip-spoof, strict-ip-check, discard-tcp-split-handshake, routing-header-0"
                    },
                    "value": {
                        "type": "string",
                        "default": "*nodefault*",
                        "help": "yes \/ no (tcp-reject-non-syn: global \/ yes \/ no; asymmetric-path: global \/ drop \/ bypass)"
                    }
                },
                "help": "packet based attack protection"
            },
            "scan-set": {
                "name": "scan-Set",
                "MainFunction": {},
                "args": {
                    "scan": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "tcp-port-scan",
                            "host-sweep",
                            "udp-port-scan"
                        ]
                    },
                    "action": {
                        "type": "string",
                        "default": "*nodefault*",
                        "choices": [
                            "allow",
                            "alert",
                            "block",
                            "block-ip"
                        ]
                    },
                    "interval": {
                        "type": "string",
                        "default": "",
                        "help": "seconds 2-65535; empty: kept"
                    },
                    "threshold": {
                        "type": "string",
                        "default": "",
                        "help": "events 2-65535; empty: kept"
                    },
                    "track-by": {
                        "type": "string",
                        "default": "",
                        "choices": [
                            "",
                            "source",
                            "source-and-destination"
                        ]
                    },
                    "duration": {
                        "type": "string",
                        "default": "",
                        "help": "block-ip: seconds 1-3600"
                    }
                },
                "help": "reconnaissance protection of a scan"
            },
            "scan.alert-only-set": {
                "name": "scan.alert-only-set",
                "MainFunction": {}
            },
            "scan.whitelist.add": {
                "name": "scan.whitelist.add",
                "MainFunction": {},
                "args": {
                    "name": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "ip_value_objname": {
                        "type": "string",
                        "default": "*nodefault*"
                    },
                    "ip_type": {
                        "type": "string",
                        "default": "ipv4"
                    }
                }
            }
        },
        "filter": {
            "location": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) matches the regular expression specified in argument",
                        "ci": {
                            "fString": "(%PROP% \/shared\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.child.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its descendants (shared: every object). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.parent.of": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object location (shared\/device-group\/vsys name) is the one specified in argument or one of its ancestors (shared: only objects in shared). Objects in a template are not listed.",
                        "ci": {
                            "fString": "(%PROP%  Datacenter-Firewalls)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "manageddevice": {
                "operators": {
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice is.in.file FILENAME)'"
                    },
                    "is.in.list": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice is.in.list serial1,serial2)'"
                    },
                    "with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when at least one firewall that receives the owning template (through any template stack) is not assigned to a device group, e.g. 'filter=(manageddevice with-no-dg)'"
                    }
                }
            },
            "manageddevice.all": {
                "operators": {
                    "is.in.file": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice.all is.in.file FILENAME)'"
                    },
                    "is.in.list": {
                        "Function": {},
                        "arg": true,
                        "help": "TRUE when every firewall that receives the owning template (through any template stack) is listed, e.g. 'filter=(manageddevice.all is.in.list serial1,serial2)'"
                    },
                    "with-no-dg": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when the owning template (through any template stack) reaches at least one firewall and none of these firewalls is assigned to a device group, e.g. 'filter=(manageddevice.all with-no-dg)'"
                    }
                }
            },
            "name": {
                "operators": {
                    "contains": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument (case-sensitive; see contains.nocase)",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "eq.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name matches the one specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp.shared-group1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.in.file": {
                        "Function": {},
                        "arg": true
                    },
                    "regex": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% \/-group\/)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "contains.nocase": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if object name contains the string specified in argument, ignoring upper \/ lower case",
                        "ci": {
                            "fString": "(%PROP% grp)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "object": {
                "operators": {
                    "is.tmp": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.unused": {
                        "Function": {},
                        "arg": false,
                        "ci": {
                            "fString": "(%PROP%)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.visibility": {
                        "Function": {},
                        "arg": false
                    }
                }
            },
            "refcount": {
                "operators": {
                    ">,<,=,!": {
                        "eval": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% 1)",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reflocation": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    },
                    "is.only": {
                        "Function": {},
                        "arg": true,
                        "help": "returns TRUE if the object is referenced, and only from the location (shared\/device-group\/vsys name) specified in argument",
                        "ci": {
                            "fString": "(%PROP% shared )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "refstore": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% rulestore )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "reftype": {
                "operators": {
                    "is": {
                        "Function": {},
                        "arg": true,
                        "ci": {
                            "fString": "(%PROP% securityrule )",
                            "input": "input\/panorama-8.0.xml"
                        }
                    }
                }
            },
            "template.owner": {
                "operators": {
                    "is.unused": {
                        "Function": {},
                        "arg": false
                    },
                    "is.unused.recursive": {
                        "Function": {},
                        "arg": false,
                        "help": "TRUE when no template stack holding the owning template (or the owning template stack itself) carries a firewall"
                    }
                }
            }
        }
    }
}

var additionalArguments = {
    "location": {
        "arg": {},
        "help": {}
    },
    "stats": {
        "help": {}
    },
    "shadow-reduceXML": {
        "help": {}
    },
    "shadow-json": {
        "help": {}
    },
    "shadow-ignoreinvalidaddressobjects": {
        "help": {}
    },
    "shadow-enablexmlduplicatedeletion": {
        "help": {}
    },
}

var migrationVendors = {
    "ciscoasa": {
        "help": {}
    },
    "ciscoswitch": {
        "help": {}
    },
    "ciscoisr": {
        "help": {}
    },
    "netscreen": {
        "help": {}
    },
    "srx": {
        "help": {}
    },
    "stonesoft": {
        "help": {}
    },
    "cp": {
        "help": {}
    },
    "cp-r80": {
        "help": {}
    },
    "fortinet": {
        "help": {}
    },
    "huawei": {
        "help": {}
    },
    "sidewinder": {
        "help": {}
    },
    "sonicwall": {
        "help": {}
    },
    "sophos": {
        "help": {}
    }
}