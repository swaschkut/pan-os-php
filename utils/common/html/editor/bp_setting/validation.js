// validation.js
const BP_VALIDATION = {
    "virus": {
        "rule": {
            "bp": {
                "action": {
                    "type": { "multi": true, "options": ["ftp", "http", "http2", "smb", "any"] },
                    "action": { "multi": true, "options": ["reset-both", "default", "alert", "drop", "allow"] },
                    "action-not-matching-type": { "multi": true, "options": ["reset-both", "none"] }
                },
                "wildfire-action": {
                    "type": { "multi": true, "options": ["ftp", "http", "http2", "smb", "any"] },
                    "action": { "multi": true, "options": ["reset-both", "default", "alert", "drop", "allow"] },
                    "action-not-matching-type": { "multi": true, "options": ["reset-both", "none"] }
                },
                "mlav-action": {
                    "type": { "multi": true, "options": ["ftp", "http", "http2", "smb", "any"] },
                    "action": { "multi": true, "options": ["reset-both", "default", "alert", "drop", "allow"] },
                    "action-not-matching-type": { "multi": true, "options": ["reset-both", "none"] }
                }
            },
            "visibility": {
                "action": { "multi": false, "options": ["!allow"] },
                "wildfire-action": { "multi": false, "options": ["!allow"] },
                "mlav-action": { "multi": false, "options": ["!allow"] }
            }
        },
        "cloud-inline": {
            "bp": {
                "inline-policy-action": {
                    "type": { "multi": true, "options": ["Windows Executables", "PowerShell Script 1", "PowerShell Script 2", "Executable Linked Format", "MSOffice", "Shell", "OOXML", "MachO", "any"] },
                    "action": { "multi": false, "options": ["enable", "disable"] }
                }
            },
            "visibility": {
                "inline-policy-action": {
                    "type": { "multi": true, "options": ["Windows Executables", "PowerShell Script 1", "PowerShell Script 2", "Executable Linked Format", "MSOffice", "Shell", "OOXML", "MachO", "any"] },
                    "action": { "multi": false, "options": ["!disable"] }
                }
            }
        }
    },
    "spyware": {
        "rule": {
            "bp": {
                "severity": { "multi": true, "behavior": "inclusive", "options": ["any", "critical", "high", "medium", "low", "informational"] },
                "action": { "multi": true, "options": ["reset-both", "drop", "block-ip", "default", "alert", "allow"] },
                "packet-capture": { "multi": true, "options": ["disable", "single-packet", "extended-capture"] }
            },
            "visibility": {
                "severity": { "multi": true, "behavior": "inclusive", "options": ["any", "critical", "high", "medium", "low", "informational"] },
                "action": { "multi": false, "options": ["!allow"] }
            }
        },
        "dns": {
            "bp": {
                "action": {
                    "type": { "multi": true, "options": ["pan-dns-sec-adtracking", "pan-dns-sec-ddns", "pan-dns-sec-grayware", "pan-dns-sec-malware", "pan-dns-sec-phishing", "pan-dns-sec-proxy", "pan-dns-sec-recent", "pan-dns-sec-cc", "pan-dns-sec-parked", "pan-dns-sec-benign"], "allowCustom": true },
                    "action": { "multi": true, "options": ["sinkhole", "alert", "block"] },
                    "packet-capture": { "multi": true, "options": ["disable", "single-packet", "extended-capture"] },
                    "log-level": { "multi": false, "options": ["!none"] }
                }
            },
            "visibility": {
                "action": {
                    "type": { "multi": true, "options": ["pan-dns-sec-adtracking", "pan-dns-sec-ddns", "pan-dns-sec-grayware", "pan-dns-sec-malware", "pan-dns-sec-phishing", "pan-dns-sec-proxy", "pan-dns-sec-recent", "pan-dns-sec-cc", "pan-dns-sec-parked", "pan-dns-sec-benign"], "allowCustom": true },
                    "log-level": { "multi": false, "options": ["!none"] }
                }
            }
        },
        "advanced-dns": {
            "bp": {
                "action": {
                    "type": { "multi": true, "options": ["pan-adns-sec-dnsmisconfig", "pan-adns-sec-hijacking"], "allowCustom": true },
                    "action": { "multi": true, "options": ["sinkhole"] },
                    "log-level": { "multi": false, "options": ["!none"] }
                }
            },
            "visibility": {
                "action": {
                    "type": { "multi": true, "options": ["pan-adns-sec-dnsmisconfig", "pan-adns-sec-hijacking"], "allowCustom": true },
                    "log-level": { "multi": false, "options": ["!none"] }
                }
            }
        },
        "lists": {
            "bp": {
                "action": {
                    "type": { "multi": true, "options": ["default-paloalto-dns"], "allowCustom": true },
                    "action": { "multi": true, "options": ["sinkhole"] },
                    "packet-capture": { "multi": false, "options": ["extended-capture"] }
                }
            },
            "visibility": {
                "action": {
                    "type": { "multi": true, "options": ["default-paloalto-dns"], "allowCustom": true },
                    "action": { "multi": false, "options": ["!allow"] }
                }
            }
        },
        "cloud-inline": {
            "bp": {
                "inline-policy-action": {
                    "type": { "multi": true, "options": ["any", "HTTP Command and Control detector", "HTTP2 Command and Control detector", "SSL Command and Control detector", "Unknown-TCP Command and Control detector", "Unknown-UDP Command and Control detector"] },
                    "action": { "multi": false, "options": ["alert", "allow", "drop", "reset-both", "reset-client", "reset-server", "block-ip"] },
                    "local-deep-learning": { "multi": false, "options": ["enable", "disable"] }
                }
            },
            "visibility": {
                "inline-policy-action": {
                    "type": { "multi": true, "options": ["any", "HTTP Command and Control detector", "HTTP2 Command and Control detector", "SSL Command and Control detector", "Unknown-TCP Command and Control detector", "Unknown-UDP Command and Control detector"] },
                    "action": { "multi": false, "options": ["!allow"] },
                    "local-deep-learning": { "multi": false, "options": ["enable", "disable"] }
                }
            }
        }
    },
    "vulnerability": {
        "rule": {
            "bp": {
                "severity": { "multi": true, "behavior": "inclusive", "options": ["any", "critical", "high", "medium", "low", "informational"] },
                "action": { "multi": true, "options": ["reset-both", "drop", "block-ip", "default", "alert", "allow"] },
                "packet-capture": { "multi": true, "options": ["disable", "single-packet", "extended-capture"] },
                "category-exclude": { "multi": true, "options": ["brute-force", "app-id-change", "data-theft"] }
            },
            "visibility": {
                "severity": { "multi": true, "behavior": "inclusive", "options": ["any", "critical", "high", "medium", "low", "informational"] },
                "action": { "multi": false, "options": ["!allow"] }
            }
        },
        "cloud-inline": {
            "bp": {
                "inline-policy-action": {
                    "type": { "multi": false, "options": ["any"] },
                    "action": { "multi": false, "options": ["alert", "allow", "reset-both", "reset-client", "reset-server"] },
                    "local-deep-learning": { "multi": false, "options": ["enable", "disable"] }
                }
            },
            "visibility": {
                "inline-policy-action": {
                    "type": { "multi": false, "options": ["any"] },
                    "action": { "multi": false, "options": ["!allow"] },
                    "local-deep-learning": { "multi": false, "options": ["enable", "disable"] }
                }
            }
        }
    },
    "url": {
        "site_access": {
            "bp": {
                "type": { "multi": true, "options": ["command-and-control", "compromised-website", "grayware", "malware", "phishing", "ransomware", "scanning-activity", "dynamic-dns", "hacking", "insufficient-content", "newly-registered-domain", "not-resolved", "parked", "proxy-avoidance-and-anonymizers", "unknown", "abused-drugs", "adult", "copyright-infringement", "extremism", "gambling", "peer-to-peer", "questionable", "weapons"], "allowCustom": true },
                "action": { "multi": false, "options": ["block", "alert", "allow", "continue", "override"] }
            },
            "visibility": { "multi": false, "options": ["!allow"] }
        },
        "user_credential_submission": {
            "bp": {
                "category": {
                    "type": { "multi": true, "options": ["command-and-control", "compromised-website", "grayware", "malware", "phishing", "ransomware", "scanning-activity"], "allowCustom": true },
                    "action": { "multi": false, "options": ["block", "alert", "allow", "continue"] }
                },
                "tab": {
                    "mode": { "multi": false, "options": ["disabled", "ip-user", "domain-user"] },
                    "log-severity": { "multi": true, "options": ["!informational, !low"] }
                }
            },
            "visibility": {
                "category": { "multi": false, "options": ["!allow"] },
                "tab": {
                    "mode": { "multi": false, "options": ["!disabled"] },
                    "log-severity": { "multi": true, "options": ["!informational, !low"] }
                }
            }
        },
        "mica-engine": {
            "visibility": {
                "local-inline-cat": { "multi": false, "options": ["yes", "no"] },
                "cloud-inline-cat": { "multi": false, "options": ["yes", "no"] }
            }
        }
    },
    "file-blocking": {
        "rule": {
            "bp": {
                "block": {
                    "filetype": { "multi": true, "behavior": "exclusive", "options": ["any", "7z", "bat", "chm", "class", "cpl", "dll", "hlp", "hta", "jar", "ocx", "pif", "scr", "torrent", "vbe", "wsf", "cab", "exe", "flash", "msi", "Multi-Level-Encoding", "PE", "rar", "tar", "encrypted-rar", "encrypted-zip"], "allowCustom": true },
                    "action": { "multi": false, "options": ["block", "alert", "continue"] },
                    "direction": { "multi": false, "options": ["both", "upload", "download"] },
                    "application": { "multi": true, "behavior": "exclusive", "options": ["any"], "allowCustom": true },
                    "all_other_filetypes": { "multi": false, "options": ["alert", "block", "continue"] }
                }
            },
            "visibility": {
                "alert": {
                    "filetype": { "multi": true, "behavior": "exclusive", "options": ["any"], "allowCustom": true },
                    "action": { "multi": false, "options": ["alert"] },
                    "direction": { "multi": false, "options": ["both"] },
                    "application": { "multi": true, "behavior": "exclusive", "options": ["any"], "allowCustom": true  }
                }
            }
        }
    },
    "wildfire": {
        "rule": {
            "bp": {
                "application": { "multi": true, "options": ["any"], "allowCustom": true },
                "filetype": { "multi": true, "options": ["any", "pe", "apk", "pdf", "ms-office"], "allowCustom": true },
                "direction": { "multi": false, "options": ["both", "upload", "download"] },
                "analysis": { "multi": true, "options": ["public-cloud", "private-cloud"] }
            },
            "visibility": {
                "application": { "multi": true, "options": ["any"], "allowCustom": true },
                "filetype": { "multi": true, "options": ["any"], "allowCustom": true },
                "direction": { "multi": false, "options": ["both"] },
                "analysis": { "multi": true, "options": ["public-cloud", "private-cloud"] }
            }
        },
        "cloud-inline": {
            "bp": {
                "inline-policy-action": {
                    "application": {"multi": true, "options": ["any"], "allowCustom": true},
                    "type": {"multi": true, "options": ["any", "pe", "apk", "pdf", "ms-office"], "allowCustom": true},
                    "direction": {"multi": false, "options": ["both", "upload", "download"]},
                    "action": {"multi": false, "options": ["block", "allow", "alert"]}
                }
            },
            "visibility": {
                "inline-policy-action": {
                    "application": {"multi": true, "options": ["any"], "allowCustom": true},
                    "type": {"multi": true, "options": ["any"], "allowCustom": true},
                    "direction": {"multi": false, "options": ["both"]},
                    "action": {"multi": false, "options": ["!allow"]}
                }
            }
        }
    }
};