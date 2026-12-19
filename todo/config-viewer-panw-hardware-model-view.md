# Config viewer, PANW data: the hardware page per model (panels, components, key figures)

Status: step 1 built (2026-12-19). Code: `lib/misc-classes/panw-data/PanwDataHardware.php`, `PanwDataPorts.php`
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

## Next

1. Key figures of the model in its view (firewall / threat prevention / IPsec throughput, sessions, new sessions per
   second) - the data is in the source Compare (`product-comparison`); needs the values as number + unit (today text
   of the vendor page), which is also the base for bars in Compare and a "requirement + growth" check per limit.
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
