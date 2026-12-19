# lib/resources/panw-hardware - what no page of the vendor gives

Files of our own for the hardware of the PANW data (`type=panw-data source=hardware`, config viewer: PANW data | Hardware
| Explorer). Public hardware information only; nothing here is copied from another site. The files are read with every
request - no update of the data is needed after a change. Reader: `PanwDataHardware::withOverrides()`.

## drawings/<picture>.json - the markers of a drawing

`<picture>`: the file name of the drawing in the PANW data in lower case, without its ending (e.g.
`pa-3200-series-front-1`). One file per drawing - models that share a drawing share it.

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

A file that is no JSON object, and a marker without a valid position, show up in the data check of the explorer
(administrators) and in the row (`missing`).
