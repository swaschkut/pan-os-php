# Playbooks (`type=playbook`)

A playbook is a JSON file with a list of pan-os-php commands (`command`: one step per entry). `type=playbook` runs the
steps one after the other; every step reads the configuration the step before wrote (stage files
`<stagename><N>.xml`), the last one is copied to `out=`.

The playbooks in this folder are shipped with pan-os-php. On the command line `$$playbook$$` stands for this folder:

```bash
pan-os-php type=playbook in=panorama.xml out=result.xml json='$$playbook$$/visibility.json' stagename=stage/step- outputformatset=set-commands.txt
```

## Arguments

| Argument | What it does |
|---|---|
| `in=` | input: configuration file, or `api://<ip>` / `api://<serial>@<panorama>` |
| `out=` | output file (needed when `in=` is a file) |
| `json=` | the playbook: a file, or `$$playbook$$/<name>.json` for one of this folder |
| `stagename=` | path and prefix of the stage files (instead of `stagename` in the JSON) |
| `projectfolder=` | folder for the stage files and the output files |
| `outputformatset=` | set commands of all steps into this file |
| `outputformatscmjson=` | SCM only: one SCM API request per changed object into this file |
| `location=` | limit to VSYS / device groups (`location=any`, `location=vsys1,vsys2`) |
| `debugapi` | print the API calls |
| **`subprocess`** | **every step as its own PHP process** - the memory of a step is free again when it ends; slower, needs the least memory |
| **`memorythreshold=<MB>`** | **only a step that starts while more than `<MB>` MB are in use runs as its own process**; the others run in the same process |
| **`debugmemory`** | **memory use after every step** (script memory and, in a container, the memory of the container) |
| **`removestagefiles`** | **remove a stage file once the next step has written its own** - less disk and page cache |
| **`inmemory`** | **load the configuration once, run every step on it in memory, save it once at the end** - see below |
| `help` | the arguments |

## Large configurations: time (`inmemory`)

Without options every step reads the configuration from a file, works, compares the whole configuration for the set
commands (`outputformatset`) and writes it into a stage file for the next step. On a large configuration that is most of
the time of a run: a playbook of 34 steps reads, compares and writes the configuration 34 times.

With `inmemory` the configuration is read once and stays in memory for every step (as in the config viewer); it is
written once at the end into `out=`. The result is the same configuration and the same set commands in the same files.

* **Set commands** are not calculated per step, but once per run of steps that write into the same `outputformatset`
  file: a copy of the configuration when such a run of steps starts, one comparison when it ends. The lines of a file
  are the same, their order inside the file follows the comparison, not the steps. A change a later step takes back is
  not in the file.
* **Steps that work on the file** run as without `inmemory`, between them the configuration is written and read again:
  `xml-issue`, `html-merger`, `tsf`, `diff` and the other types without a configuration, and a step that names its own
  `in=` / `out=`. A read-only step (`stats`) runs on the configuration in memory.
* **`type=device`** actions create objects as XML (`logforwardingprofile-create-bp`, `sp_spg-create-alert-only-bp`, …).
  After such a step the objects of pan-os-php are built again from the XML in memory, so the next step sees what was
  created - without reading a file.
* **Memory**: the loaded configuration, and with `outputformatset` a second copy of its XML. It does not grow with the
  number of steps.
* Not together with `subprocess` / `continue-on-error` (every step is its own process there) and not for `in=api://`:
  the log says "inmemory: not used". `memorythreshold` never makes a step its own process with `inmemory`.

* A step that works on the file runs as its own process, so its memory is free again before the configuration is loaded
  for the steps in memory.

Measured on a synthetic Panorama configuration (54 MB, 75,000 security rules, 34 steps of a visibility playbook, 2 CPU
cores): 23.5 minutes and up to 5.9 GB without options, **2.3 minutes** and 3.5 GB with `inmemory` - the same
configuration (byte for byte) and the same 161,000 set commands. Of the 2.3 minutes the 30 steps on rules, profiles and
zones take 14 seconds; the rest is `xml-issue` on the file, three `type=device` steps and three comparisons.

## A page of a plug-in for the whole run (`report=`)

With `inmemory` a plug-in can write one document for the run - e.g. a change plan from the set commands of all steps:

```bash
php pan-os-php.php type=playbook in=config.xml out=applied.xml json=plugin:<playbook> inmemory \
    outputformatset=set-commands.txt report=<name>:<file> loadplugin=/path/plugin/actions-playbook.php
```

| Argument | What |
|---|---|
| `report=<name>:<file>` | the page `<name>` a plug-in registered, written to `<file>` (a plain file name, in the project folder) when the last step is done - before the configuration is saved. Needs `inmemory`; a name no plug-in registered stops the run before the first step |
| `report-options=<json>` | options for the page: a JSON object, or a file with one |
| `json=plugin:<name>` | a playbook a plug-in registered, instead of a JSON file |
| `loadplugin=<file>` | the PHP file of the plug-in (also `PANOSPHP_LOADPLUGIN`, as for the actions of a type) |

The plug-in file registers both:

```php
PLAYBOOK__::$playbooks['my-playbook'] = json_decode( file_get_contents( __DIR__ . '/playbook.json' ), TRUE );
PLAYBOOK__::$reportPages['my-page'] = function( array $data ): string { return '<html>…</html>'; };
```

A page that needs the statistics of every location registers `array( 'page' => function, 'stats' => 'all' )` - on a
large Panorama these take minutes; the default is the whole configuration only (`'none'`: no statistics).

`$data`: `input`, `output`, `projectfolder`, `file`, `options`, `playbook`, `commands`, `setcommands` (outputformatset
file => its lines, every file of the run), `setfile` (the file of the playbook itself), `statsBefore` / `statsAfter`
(the statistic blocks of the configuration before the first step in memory and after the last: `[0]` the whole
configuration, with `'stats' => 'all'` then shared and every device group, or every vsys), `pan` and `xmlDoc` (the configuration after the last step),
`configType`, `diagram` (folder of the adoption diagram of pan-os-php). The statistics after the run are those of the
saved configuration loaded again.

## Large configurations: memory

A large Panorama configuration is loaded once per step and can need several GB. Without options, all steps run in one
PHP process; memory freed after a step is not always given back, so the use grows step by step.

| Option | When |
|---|---|
| `subprocess` | the run is killed or gets slow: the safest choice, every step starts with empty memory |
| `memorythreshold=<MB>` | faster than `subprocess`: steps run in one process until the use passes `<MB>`, then a step runs on its own. Set it clearly below the limit of the container (e.g. limit 4 GB → `memorythreshold=2500`) |
| `removestagefiles` | together with one of the two: the page cache of old stage files counts as memory of the container (cgroup `memory.current`) |
| `debugmemory` | to see how much each step needs (in the log) |

Notes:

* `memorythreshold` reads the memory of the **container** (cgroup `memory.current`, v1: `memory.usage_in_bytes`).
  Outside a container (e.g. macOS without Docker) there is nothing to read, and `memorythreshold` never switches -
  use `subprocess` there.
* A step that is killed as a subprocess (exit code 137) stops the playbook with "the process was killed, most likely
  out of memory".
* PHP's own `memory_limit` is set high by pan-os-php (`lib/pan_php_framework.php`); the real limit is the container or
  the computer. A killed process / container ends with exit code 137.
* `removestagefiles`: the input file and the last stage file are kept; a later step that names an earlier stage file
  itself will not find it.

## In the config viewer

* Predefined playbooks (this folder) are offered for runs when an administrator turned them on (Account → Predefined
  playbooks; by default `visibility.json`). Playbooks with steps the viewer does not allow (mergers, own `in=`,
  `projectfolder`) can not be turned on.
* The run form has **Options for large configurations**: `inmemory`, `subprocess`, `memorythreshold`, `debugmemory`,
  `removestagefiles` (API: body fields of the same names, e.g. `{"predefined":"visibility.json","subprocess":true}`).
* The memory one run may use is the limit of its container: `VIEWER_RUN_MEMORY` in the `.env` of the viewer (default
  `2g`). A run killed for memory is shown as **out of memory** (API: `"reason": "memory"`).

See [utils/develop/config-viewer/README.md](../../../develop/config-viewer/README.md).
