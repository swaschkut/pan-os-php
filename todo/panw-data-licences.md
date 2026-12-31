# PANW data: licences (part numbers of a price list)

State 2026-12-20: built - `lib/misc-classes/panw-data/PanwDataLicences.php` (source `licences`: views overview, part
numbers, matrix; composition = calcForm / calculate), our catalogue `lib/resources/panw-licences/licences.json`, viewer
`utils/develop/config-viewer/js/panw-data.js` (`panwLicencePage`, `panwModelLicences`, tabs of the views, price lists in
the update part), docs `utils/develop/config-viewer/docs/13-panw-data.md` (Licences), tests `tests/test_panw_data.php`,
`tests/test_config_viewer_panw_data.php` (synthetic price lists only).

Decisions:

* the price list is downloaded with the update (a PDF of a reseller, read with `lib/misc-classes/PdfText.php`); no price list, no price and
  nothing derived from one is in the repository - only the parser and our own catalogue of what a subscription covers
* every row, the page, the explorer block and the composition name the list the data comes from and when it was
  downloaded
* a list marked confidential is not a default source and no fixture; which lists an installation loads besides the
  default is the decision of its administrator (field "Price lists" of the update / `update start=`)
* HA pair: hardware and support per device; a subscription per pair = first device + HA part number (-HA2); no HA part
  number in the list: full price with a warning (bundles have none in the lists seen)

Open:

* product lines: the size tiers of one licence (Prisma Access site add-ons 25 / 50 / 250 Mbps ...) are rows of their own -
  one row with the tiers as values?

* the catalogue: licences without an entry (Prisma Access, Cortex, SD-WAN / ION, VM-Series credits ...) show the name of
  the list only - extend `licences.json` where the content is known
* support levels: what Standard / Premium / Platinum / 4-hour / partner enabled cover (the vendor's support page)
* the cards of a chassis in the composition (PA-5450 / PA-7500: NC, DPC, MPC part numbers) - today "further part numbers"
* a cluster of more than two devices (PA-7500 / PA-5450 clustering): today an HA pair x quantity
* part numbers written over two lines in the PDF are not read (counted in the warnings of the update)
* the composition as a file (CSV / sheet) - today the table on the page and the command line (calc, json-out)
* models of the hardware that are not in a list (PA-1500 Series in the lists of 2026-02 / 2026-07): nothing to compose
