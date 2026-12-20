# PANW data: licences (part numbers of a price list)

State 2026-12-20: built - `lib/misc-classes/panw-data/PanwDataLicences.php` (source `licences`), our catalogue
`lib/resources/panw-licences/licences.json`, docs `utils/develop/config-viewer/docs/13-panw-data.md` (Licences), tests
`tests/test_panw_data.php`, `tests/test_config_viewer_panw_data.php` (synthetic price lists only).

Decisions:

* the price list is downloaded with the update (a PDF of a reseller, read with pdftotext); no price list, no price and
  nothing derived from one is in the repository - only the parser and our own catalogue of what a subscription covers
* every row and the page name the list the data comes from and when it was downloaded
* a list marked confidential is not a default source and no fixture; which lists an installation loads besides the
  default is the decision of its administrator (`update start=`)

Open:

* hardware explorer: a block "Licences" per model (subscriptions, bundles with their content, support levels, prices)
* a matrix model x licence
* the catalogue: licences without an entry (Prisma Access, Cortex, SD-WAN / ION, VM-Series credits ...) show the name of
  the list only - extend `licences.json` where the content is known
* support levels: what Standard / Premium / Platinum / 4-hour cover
* a second list in the viewer (today: command line `start=`); the address of the default list changes with every new
  list of the reseller - a setting of the installation instead of the constant
* part numbers written over two lines in the PDF are not read (counted in the warnings of the update)
