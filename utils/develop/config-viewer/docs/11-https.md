# HTTPS and addresses

For the administrator of the computer the viewer runs on. With HTTPS (`./panosphp-viewer setup`: "other computers
too") a proxy (Caddy) is in front of the viewer and is the only way in.

## The settings

In `.env` next to `panosphp-viewer` - `./panosphp-viewer setup` asks for them, or change them there and run
`./panosphp-viewer restart`:

| Setting | Example | What it is |
|---|---|---|
| `VIEWER_DOMAIN` | `viewer.example.com` or `localhost` | the name the users type into the browser |
| `VIEWER_TLS` | `internal` | the certificate of the name: `internal` (own CA of the viewer), `"/certs/cert.pem /certs/key.pem"` (own certificate, folder `VIEWER_CERTS`), an e-mail address (Let's Encrypt) |
| `VIEWER_LOCAL_SITES` | `"127.0.0.1, 192.168.188.14"` | further addresses with HTTPS - always with the own CA of the viewer |
| `VIEWER_DEFAULT_SNI` | `192.168.188.14` | the certificate for a client that names no server (see below) |

`setup` proposes for `VIEWER_LOCAL_SITES`: `localhost`, `127.0.0.1` and the IPv4 addresses of the interfaces of the
computer (not the bridges of Docker / VMs), and for `VIEWER_DEFAULT_SNI` the first interface address of the list.
`./panosphp-viewer status` shows the addresses ("HTTPS as well").

**`VIEWER_DOMAIN` must not be in `VIEWER_LOCAL_SITES`** - with `VIEWER_DOMAIN=localhost` the list is
`"127.0.0.1, <IP>"`, not `"localhost, …"`. Otherwise the proxy does not start (`./panosphp-viewer logs proxy`:
"ambiguous site definition") and no address works. `setup` leaves it out; `start` / `restart` leave it out as well (and
say so) when the list was written by hand.

## Which address

| You open | Certificate |
|---|---|
| `https://<VIEWER_DOMAIN>/` | the one of `VIEWER_TLS` |
| `https://localhost/`, a name of `VIEWER_LOCAL_SITES` | own CA, for that name |
| `https://<IP>/` (browser, Postman, curl) | an IP address in the address sends no server name (SNI): the certificate of `VIEWER_DEFAULT_SNI` - right for that IP, for another IP the name does not match (warning) |

On the computer itself: `https://localhost/`. From other computers: the name, or the IP of `VIEWER_DEFAULT_SNI`.

The own CA of the viewer is not known to browsers - they warn until it is trusted. The certificate of the CA:

```
docker compose -f docker-compose.yml -f docker-compose.https.yml exec proxy cat /data/caddy/pki/authorities/local/root.crt
```

(import it into the browser / the system as a trusted CA, or in Postman: Settings → Certificates).

## When it does not work

- **No address works:** `./panosphp-viewer logs proxy`. "ambiguous site definition: <name>" - the name is twice (in
  `VIEWER_DOMAIN` and in `VIEWER_LOCAL_SITES`): take it out of the list, `./panosphp-viewer restart`.
- **`https://<IP>/` shows an empty page:** the IP is not in `VIEWER_LOCAL_SITES` - add it, `restart`.
- **"SSL alert number 80" / TLSV1_ALERT_INTERNAL_ERROR (Postman, curl):** no certificate for the address - the address
  is not in `VIEWER_LOCAL_SITES`, or `VIEWER_DEFAULT_SNI` is empty / none of the addresses.
- **Certificate warning:** expected with the own CA - trust the CA (above) or confirm the warning; Postman: switch off
  "SSL certificate verification".
- **After an update of the files** (`docker/Caddyfile`, `docker-compose.https.yml`, `panosphp-viewer`): run the
  installer again (it keeps `.env` and the data), then `./panosphp-viewer restart`.
