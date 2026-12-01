# PANW data shipped with pan-os-php

Folder of `pan-os-php type=panw-data` (`lib/misc-classes/PanwData.php`): one folder per source
(`<source>/meta.json`, `<source>/data/*.json`, pictures `<source>/data/*.png|jpg|gif` of the hardware) - public data of Palo Alto Networks only (release notes, security
advisories, …). Made with

```
pan-os-php type=panw-data source=<source> update dir=lib/resources/panw-data
```

The config viewer and `type=panw-data` read it when there is no newer data (`PANOSPHP_PANW_DATA_DIR`, the data of a
viewer installation).
