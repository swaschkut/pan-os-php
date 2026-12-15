# ssh-connector – switch to a current phpseclib without local changes

**Status:** built 2026-12-15 (phpseclib 3 by composer, `^3.0.59`) - test against PAN-OS firewall / Panorama open (step 6)
**Code reference:** `alpha` `72fbd62`

Goal: `type=ssh-connector` (and every other SSH / phpseclib user) runs on a current phpseclib release. The library is
used **unchanged** – no manual edits inside the pan-os-php repo.

## Current state

The copy in `phpseclib/` (repo root) is **phpseclib 1.0.19 (2020)** with local edits (see `phpseclib/version`).
Diff against upstream tag `1.0.19`:

| File | Local change | Kind |
|---|---|---|
| `Net/SSH2.php` | `include_once 'Math/…'` / `'Crypt/…'` → `'phpseclib/Math/…'` / `'phpseclib/Crypt/…'` | include path |
| `Net/SSH2.php` | `_keyboard_interactive_process()`: on `NET_SSH2_MSG_USERAUTH_SUCCESS` also `$this->bitmap \|= NET_SSH2_MASK_LOGIN;` ("added swaschkut 20201015") | **functional** – login via keyboard-interactive (PAN-OS) |
| `File/ANSI.php` | `htmlspecialchars()` → `PH::panosphp_htmlspecialchars()` | functional, dependency on pan-os-php |
| `Crypt/Hash.php`, `Crypt/Rijndael.php` | added `public $name;` / `public $key_size;` | PHP 8.2+ dynamic property deprecation |
| `Net/SFTP.php`, `Net/SFTP/Stream.php`, `Net/SSH1.php`, `Net/SSH2.php` | `echo` → `print` | style (pan-os-php rule "no echo") |
| `Crypt/*`, `Math/BigInteger.php`, `System/SSH/Agent.php` | `echo` → `print` in doc comments only | comments |

Notes:
- upstream `_keyboard_interactive_process()` still returns without setting the login bit in 1.0.31 and 3.0.58 –
  test with PAN-OS whether the edit is still needed with 3.x; if yes: report upstream, not patch locally
- the dynamic property and `echo` edits are not needed with a current release

### Who uses phpseclib

| Code | Uses |
|---|---|
| `lib/misc-classes/SshCliSession.php` | `Net_SSH2` `read()` (regex) / `write()` / `isTimeout()` / `setTimeout()` – every answer read up to the prompt; used by `RUNSSH` and `type=url-check lookup=ssh` |
| `utils/lib/RUNSSH.php` | `Net_SSH2` – connect, login; the commands through `SshCliSession` |
| `utils/lib/SSH_CONNECTOR__.php` (`type=ssh-connector`) | `RUNSSH`; `Crypt_RSA::loadKey()` for login with private key |
| `utils/lib/GARPSEND.php` (`type=gratuitous-arp`) | `RUNSSH` |
| `utils/lib/UTIL.php` | `require_once` `Net/SSH2.php`, `Crypt/RSA.php` for all types |
| `lib/pan_php_framework.php` → `lib/helper-classes/cidr.php` | `Math_BigInteger` in `inet_ptoi()` / `inet_itop()` – only fallback when `bcadd()` is missing; `ext-bcmath` is required in `composer.json` and `install.sh` |
| `utils/develop/cyclePanorama_ssh.php` | ssh to all firewalls of a Panorama (see [TODO-develop-scripts.md](../TODO-develop-scripts.md)) |
| `docker/Dockerfile*` | `COPY phpseclib …` |

Needed first for the config viewer: `type=ssh-connector` as a run and the SSH console in the browser
([config-viewer-device-access.md](config-viewer-device-access.md), I and J).

## Target

phpseclib releases today (tags): 1.0.31, 2.0.56, **3.0.58**, **4.0.3**.

| | 3.0.x | 4.0.x |
|---|---|---|
| PHP | >= 5.6.1 | >= 8.1 |
| namespace | `phpseclib3\` | `phpseclib4\` |
| dependencies | `paragonie/constant_time_encoding`, `paragonie/random_compat` | `paragonie/constant_time_encoding`, `symfony/polyfill-php82` |

pan-os-php requires PHP >= 8.5 (`composer.json`), so both fit. 3.0 is the long-running line; 4.0 is new.

API changes for pan-os-php (1.0 → 3.x / 4.x):
- `new Net_SSH2($ip, $port, $timeout)` → `new \phpseclib3\Net\SSH2(...)`
- `new Crypt_RSA(); ->loadKey($key)` → `\phpseclib3\Crypt\PublicKeyLoader::load($key [, $passphrase])`
- `read()` / `write()` / `setTimeout()` / `isTimeout()` stay; the prompt handling is in `SshCliSession` (prompt learnt
  after the login, answers read up to it, configure blocks of `$setcommandMaxLine` lines) - `tests/test_ssh_cli_session.php`
  simulates the `read()` of phpseclib 1.0; check that 3.x answers `read()` with a regex the same way
- `Math_BigInteger` fallback in `cidr.php`: remove (bcmath is required) instead of porting

## Plan

1. decide the delivery (open decision 1)
2. add phpseclib as dependency (`composer.json` `require`), no copy with edits
3. switch `RUNSSH.php`, `SSH_CONNECTOR__.php` (private key), `UTIL.php` / `GARPSEND.php` includes to the
   namespaced classes / autoloader
4. `cidr.php`: drop the `Math_BigInteger` branch, `lib/pan_php_framework.php`: drop the `require_once`
5. `File/ANSI.php` (with the `PH::panosphp_htmlspecialchars` edit) is not used by pan-os-php – nothing to port
6. test against PAN-OS firewall and Panorama: password login (keyboard-interactive), private key login,
   `type=ssh-connector` with op and configure commands, `type=gratuitous-arp`
7. remove `phpseclib/` folder, update `docker/Dockerfile*` (`COPY phpseclib`), install scripts, `README` /
   `READMEdocker.md`

## Open decisions

1. Delivery: `composer install` (vendor not in git; install scripts, Docker and `update_pan-os-php.sh` have to run it)
   **or** vendor the **unchanged** release into the repo (e.g. `vendor/` committed, only updated by composer) – the
   second keeps "git clone and run" working.
2. phpseclib 3.0 or 4.0.
3. If the keyboard-interactive fix is still needed with 3.x / 4.x: workaround in `RUNSSH` (e.g. check
   `isAuthenticated()` / login method) or upstream issue / PR.

## Decisions (2026-12-15)

1. Delivery: **`composer install`** – `vendor/` is not in git (`.gitignore`); `composer.json` requires
   `phpseclib/phpseclib` `^3.0.59`. Docker: a `composer:2` stage builds `vendor/` and every Dockerfile copies it;
   `install_script_*.sh`, `install.sh` and `update_pan-os-php.sh` run `composer install --no-dev` when composer is there.
2. Version: **3.0** (the long-running line).

## Done

- `phpseclib/` removed; `lib/pan_php_framework.php` loads `vendor/autoload.php` when it is there
- `SshCliSession::newSsh()` / `loadKey()` (`PublicKeyLoader`, also with a passphrase) / `requirePhpseclib()` (message
  "composer install" when phpseclib is missing) – used by `RUNSSH`, `SSH_CONNECTOR__` (`key=`), `URL_CHECK__`
  (`ssh-key=`)
- keyboard-interactive (PAN-OS): phpseclib 3 sets the login bit itself after a keyboard-interactive login (3.0.59:
  `sublogin()` → `self::MASK_LOGIN`) – the local edit of 1.0.19 is not needed
- `cidr.php`: without bcmath the IPv6 calculation uses `\phpseclib3\Math\BigInteger` (instead of `Math_BigInteger`)
- `composer.json`: the authors have no e-mail any more (`_AT_` is no valid e-mail for composer: `composer install`
  stopped with "does not match the expected JSON schema")
- `tests/test_ssh_cli_session.php`: with phpseclib 3 also `READ_REGEX`, private key files (OpenSSH, PKCS#8 with
  passphrase)

## Open

- step 6: test against PAN-OS firewall and Panorama (password / keyboard-interactive, private key, op and configure
  commands, `gratuitous-arp`)
- `composer.lock`: create once with `composer update` and commit it (reproducible images / installs)
- old images with PHP 7 (`Dockerfile-cli-ubuntu16`, `-ubuntu20`, `Dockerfile-php74`): `paragonie/constant_time_encoding`
  3.x needs PHP 8 – pan-os-php itself requires PHP >= 8.5
