# lib/resources/panw-hardware - what no page of the vendor gives

Files of our own for the hardware of the PANW data (`type=panw-data source=hardware`, config viewer: PANW data | Hardware
| Explorer). Public hardware information only; nothing here is copied from another site. The files are read with every
request - no update of the data is needed after a change. Reader: `PanwDataHardware::withOverrides()`.

## drawings/<picture>.json - the markers of a drawing

`<picture>`: the name of the picture **at the vendor**, in lower case, without its ending (`pa-1420-front` for
`…/hardware/pa-1400/PA-1420-front.png`; other characters than `a-z 0-9 . _ -` become `-`). It is the same in every
installation - the file name in the cache of the PANW data (`pa-1400-series-front-1.png`) is not. The rows of the source
carry it (`names`: cache file => name). One file per drawing - models that share a drawing share it.

```json
{
  "pins": [
    { "n": "1", "x": 19.75, "y": 76.27, "items": ["1", "2"] },
    { "n": "2", "x": 40.5,  "y": 76.27 }
  ]
}
```

* `n`: the number shown in the marker
* `x`, `y`: the centre of the marker in percent of the drawing (0-100). In the explorer an administrator gets them with
  the button **Marker positions** of a model: every click on the drawing prints one line to copy into the file.
* `items`: the item numbers of the panel table of the hardware reference the marker stands for (default: `n`). A marker
  is shown for a model only when the model has one of these components.
* `name` (with `category`, `summary`, `text`; no `items`): a component of our own - for a drawing the hardware
  reference has no table of components for (the 20GXM / 20GQXM NPC of the PA-7000 Series). The marker and its
  component get the number `n`. Only what the drawing itself shows (its labels) - nothing from other sources.

A drawing without call-outs (the DC drawings of PA-7050 / PA-7080) gets markers placed on the components themselves,
with the numbers of the table of the AC drawing.

## models/<model key>.json - one model

`<model key>`: the model in lower case, other characters `-` (`pa-1510-poe`).

```json
{
  "reviewed": "2026-12-19",
  "notes": ["The datasheet and the hardware reference differ in the weight."],
  "parts": {
    "front:5": { "name": "HA1-A / HA1-B", "summary": "2x RJ-45 10M/100M/1G", "text": "A sentence of our own." },
    "back:4": { "hide": true }
  }
}
```

* `reviewed`: the date somebody compared the model with the documents of the vendor (shown with the model)
* `notes`: shown above the views (e.g. two vendor documents that differ)
* `parts`: per `<panel>:<item>` a name / category / summary / text of our own instead of the one of the reference, or
  `hide`

The drawings of the vendor carry numbered call-outs already (a disc with the item number and a line to the component):
a marker sits on that disc, with its number. The files of this folder were made from the drawings of the PANW data of
2026-12-18 - the discs found in the picture, the number of every disc checked by eye. A drawing the vendor replaces by
another file has no markers until its file is added.

The drawings of Prisma SD-WAN ION carry outlined call-outs (a circle line with a black number) below the device: the
markers sit on them (ION 5200, ION 9200, ION 1200, ION 1200-S, ION 3200, ION 3200H - PANW data of 2026-12-20). The
drawings of the variants (cellular, 5G) have none: their tables number the components differently from the table of the
model, which is the one shown.

## models/<model key>.json - "like"

`"like": { "back": "PA-5220" }` (or `"front"`): the panel of this model is the one of that model - its drawings and its
components are shown for this model too. For a panel the reference shows and lists for one model only although the
others have the same (PA-5250 / PA-5260 / PA-5280: decided by the maintainer 2026-12-20).

A file that is no JSON object, and a marker without a valid position, show up in the data check of the explorer
(administrators) and in the row (`missing`).
