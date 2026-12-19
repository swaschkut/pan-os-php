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
