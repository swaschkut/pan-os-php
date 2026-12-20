# Config viewer, PANW data: the hardware page per model (panels, components, key figures)

Status: steps 1 to 3 built (2026-12-19). Code: `lib/misc-classes/panw-data/PanwDataHardware.php`, `PanwDataPorts.php`
(`parts()`, `partsForModel()`), `utils/develop/config-viewer/js/panw-data.js` (`panwModelCard`), docs
`utils/develop/config-viewer/docs/13-panw-data.md`.

Goal: a model of the hardware is shown as one page - the views of the device, the components of each panel next to the
drawing, the key figures, the life cycle - instead of one table row with a small picture.

## Step 1 (built)

* back panel pages of the hardware reference are read (pictures `<family>-back-<n>`)
* every row of the panel tables is kept with the item number of the drawing: data ports, HA, management, console, USB,
  LEDs, drives, fans, power - per model (`parts`), with category and short form
* the models that share a drawing (`shared`, `shared_back`)
* viewer: model view (product view / front panel / back panel, components, description of a component, life cycle)

## Step 2 (built, 2026-12-19)

* values of the source Compare as number + unit (`PanwDataProductComparison::number()`; rows carry `num`, `short`,
  `figure`) - only a value that is one number; "1/11" and texts stay texts
* Compare: bars per row of numbers, "Check a requirement with growth"
* model view: key figures (`FIGURES`: by the name of the row) and a button into Compare

Open: the names of the rows of the live comparison were not read for this step (`FIGURES` follows the names of the copy
of 2021 and of the aliases) - a key figure that does not show: its row is named otherwise now.

## Step 3 (built, 2026-12-19): the explorer

* tab Hardware | Explorer of the config viewer: a second view of the source `hardware` (no source of its own, the same
  data): overview of the families, a page per model (`panwExplorerPage`)
* files of our own in `lib/resources/panw-hardware/` (`PanwDataHardware::withOverrides`): markers per drawing, texts /
  notes / review date per model; rows carry `pins`, `notes`, `reviewed`, `missing`
* markers on the drawing (position set by script - the page allows no inline style), "Marker positions" for
  administrators, the data check

Decided 2026-12-19: inside the config viewer, not a separate repository / static site (the data is already there).
A static export of the pages can follow later.

Run on the real data (2026-12-20, 80 firewall rows): fixed - drawings per group of models, family names as models,
tables without models, product pictures on black. Seen and open:

* the drawings of the vendor carry numbered call-outs already (black discs with the item number and a line to the
  component) - markers of our own sit on these discs: their positions can be found in the picture (dark discs), the
  number per disc is checked by eye. Next step: `drawings/<picture>.json` for every firewall drawing
* PA-800 Series, PA-220R: no drawings - the update of that installation could not reach the pages (time-out, DNS); a
  new update
* PA-5250 / 5260 / 5280: the back panel table of the reference names the PA-5220 only; PA-455, PA-450R, PA-450R-5G:
  no back panel table
* PA-1510 back panel: fixed 2026-12-20 (one picture in the sections of two models); `models/pa-1510.json` ("like") can go
  once every installation has run an update
* PA-520 / PA-540: item 2 of the front panel table is missing (a row of another form)
* "top" / "bottom" / "side" / SIM views: left out since 2026-12-20 (by the name of the picture)
* legacy families (PA-200, PA-2000, PA-3000, PA-4000, PA-5000): PDF only, no drawing, no components

Markers (2026-12-20): 71 files in `lib/resources/panw-hardware/drawings/`, made from the drawings of the PANW data of
2026-12-18 - call-outs found in the picture (circles on the white of the page, filled or outlined), the number read
(OCR and comparison with the digits of drawings read without doubt), matched with the item numbers of the panel table,
every disc checked by eye. Every firewall model with a front drawing has front markers (the outlined call-outs of PA-220, PA-3200, PA-5200,
PA-7050 AC were added in a second pass). Without markers:

* PA-7050 / PA-7080 DC drawings (front and back): their call-outs were not found
* views that are no panel (top, bottom, side, SIM): PA-3520 / PA-3540 / PA-5510 top, PA-50R bottom / side, PA-7500 power
  supplies - they have tables of their own in the reference that are not read yet
* a drawing the vendor replaces: its name changes, the markers are gone until a new file - the data check does not
  report this yet

Cards of a chassis (2026-12-20): looked at after the first update - PA-5400 (4 cards) and PA-7000 (7 cards) read;
PA-7500 has another name of the chapter (`…-module-and-interface-card-descriptions/`), read since then. Marker files
for the drawings of the PA-5400 / PA-7000 cards exist. Open:

* PA-7500: look at the cards after the next update, marker files for their drawings (MPC, NPC, DPC, SFC)
* PA-7000 20GXM NPC / 20GQXM NPC: no table of components in the reference - components of our own by the labels of the drawing
* the slot numbers of the front panel are not linked with the cards yet (front panel item "Networking Cards" -> the tab
  of the NC)

AC / DC and specifications (2026-12-20): AC / DC buttons for PA-7050 / PA-7080, the pages of the specifications read
with the update (`specOf()`, `PanwDataPorts::specs()` / `specsForModel()` / `power()`). Built from the form of the
PA-3400 / PA-3500 / PA-7500 pages (table "Specification | Value", cells with paragraphs and bullets). Open:

* look at the specifications of every family after the first update with them (other forms of table, pages not found
  by their address)
* a filter / column "power" in the table of the hardware and in the explorer
* key values out of the specifications (maximum power, weight, rack units) as fields of their own

Open after step 3:

* no marker file exists yet - positions per drawing, family by family (with the real drawings)
* our own numbering (several port ranges under one marker) or the item numbers of the reference as they are
* PAN-OS per model: the supported releases (compatibility matrix "supported OS releases by model") with their support
  windows (source `eol-software`) - needs a new source for the matrix
* datasheet values: power, dimensions, weight, PoE budget, the release of the benchmarks - needs a reader of the
  datasheets; two documents that differ are shown as such
* fixed sections for the limits instead of the groups of the vendor page
* not tried in a browser; not run on the real data

## Next

1. Values of two numbers ("1/11": base / maximum of virtual systems) as two rows or two numbers.
2. Family tiles (picture, number of models, end-of-sale note) instead of the row of family buttons.
3. Markers of our own on the drawing (click on the drawing selects the component) - needs coordinates per drawing: the
   vendor prints the numbers into the picture, their position is not in the page. Open: by hand per drawing (a small
   file in the repo) or not at all.
4. Colour drawing of the device ("product view" of the Visio stencils of the vendor) - open: source and licence of the
   stencils; today the product view is the picture of the family tile.
5. Command line: the components below the row (as the data ports today).
6. A check step of an update: models without a drawing / without components, a table whose rows have no item number -
   as warnings of the update.

## Not verified

* the panel tables of the references other than the PA-3200 Series were not read for this step (the docs host is not
  reachable from the build environment): tables of another form (no item column, several numbers per row written
  another way) give no components - see the warnings / the log of the update
* the model view was not tried in a browser
