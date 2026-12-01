# PANW archive - firewall data from the datasheets

The archive `lib/resources/panw-archive/firewalls.json` keeps the values of firewalls Palo Alto Networks no longer lists
in its product comparison (PA-200, PA-500, PA-2000, PA-3000, PA-4000, PA-5000, PA-7000, …) and the data ports of
models without an HTML hardware reference. The comparison of PANW data (Hardware - Compare) shows them, the row **Data**
says "archive of pan-os-php". Only values of **public** documents of Palo Alto Networks, each with its document and page.

## The page

```bash
# optional: the PANW data to compare with - an export of the viewer (PANW data → Export)
pan-os-php type=panw-data import=panw-data-export-<date>Z.zip dir=/tmp/panw

PANOSPHP_PANW_DATA_DIR=/tmp/panw php -S 127.0.0.1:8095 utils/develop/panw-archive/index.php
# then http://127.0.0.1:8095/
```

* **Overview**: every firewall - old models, the models of the product comparison, of the copy of 2021, of the hardware
  - with what exists for it: values of the comparison now (or "no longer listed"), of the copy of 2021, of the archive,
  data ports (hardware reference / archive). Filter: **no values**, **no data ports**, **in the archive**, **with values**.
* **A model** (click it): left the form - family, the documents (address of a datasheet / hardware reference PDF of
  Palo Alto Networks), one row per value of the comparison (and of the copy of 2021): value as the document writes it,
  document #, page; next to it the value of the comparison now, of the copy of 2021 and of the check file. A value that
  differs from them is marked. Data ports one line per range (`ethernet1/1-1/12: 12x RJ-45 10M/100M/1G`). Right the PDF
  (a copy in `.cache/` here - not in git; only https documents of `*.paloaltonetworks.com`). A value row with the
  document shown and a page: the PDF jumps to that page when you click into the value.
* **Save** writes `lib/resources/panw-archive/firewalls.json` (sorted, one value per line) - commit it as usual.

Only on this computer (127.0.0.1; a request with another Host is refused).

## Freeze: the archive complete

**Freeze PANW data into the archive** (button of the overview) or on the command line:

```bash
php utils/develop/panw-archive/freeze.php data=/tmp/panw
```

writes into the archive what PANW data has: every firewall (PA-…) of the product comparison with its values (document
"PANW product comparison (as of <date>)"; a model the comparison no longer lists: the date it dropped out), the data
ports of the hardware references ("Hardware reference (as of <date>)") and the values of the copy of 2021 ("PANW product
comparison (copy of 2021)") the model has nowhere else. A value entered from another document (a spec sheet) is never
replaced; the values of an earlier freeze are. A model of copied values only is marked checked (nothing was typed).
Freeze again after each update of PANW data - then pan-os-php has the values of every firewall also without internet
and after Palo Alto Networks removes a model.

## A local check file (never in git)

`PANW_ARCHIVE_CHECK=<file.json>`: values to check against, shown in the column **check**, never saved -
`{ "PA-3050": { "Security rules": "5000", … }, … }` with the names of the rows. For values from documents that are not
public: they help to find typos, but a value goes into the archive only with a public document.
