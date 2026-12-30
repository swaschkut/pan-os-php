#!/usr/bin/env bash
# pan-os-php on macOS (Ventura and newer, Apple silicon and Intel), without Docker: Homebrew, PHP 8.5, git, jq, composer,
# pan-os-php itself, the command "pan-os-php" and its completion in the Terminal (zsh and bash).
#
#   bash install_script_mac_ventura.sh [folder]        folder: default ~/pan-os-php, a clone that is there is kept
#
# Not as root / with sudo: Homebrew refuses that. It can run again, nothing is entered twice.
set -euo pipefail

PHP_VAR="8.5"
FOLDER_PATH="${1:-$HOME/pan-os-php}"
MARK="# pan-os-php"

if [ "$(id -u)" = "0" ]; then echo "please run it as your own user, without sudo" >&2; exit 1; fi
case "$FOLDER_PATH" in
    *[!A-Za-z0-9/._-]*) echo "folder: only letters, digits and / . _ - (it goes into php.ini and the shell profile): $FOLDER_PATH" >&2; exit 1 ;;
    /*) ;;
    *) FOLDER_PATH="$PWD/$FOLDER_PATH" ;;
esac

echo "== Homebrew"
find_brew() { command -v brew || ls /opt/homebrew/bin/brew 2>/dev/null || ls /usr/local/bin/brew 2>/dev/null || true; }
BREW="$(find_brew)"
if [ -z "$BREW" ]; then
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    BREW="$(find_brew)"
fi
if [ -z "$BREW" ]; then echo "Homebrew is not installed: https://brew.sh" >&2; exit 1; fi
PREFIX="$("$BREW" --prefix)"

echo "== PHP $PHP_VAR, git, jq, composer"
"$BREW" install "php@$PHP_VAR" git jq composer
# php@8.5 is not linked by Homebrew when it is not its newest PHP: always by its own path, another PHP on this Mac stays as it is
PHP="$PREFIX/opt/php@$PHP_VAR/bin/php"
"$PHP" -v

echo "== pan-os-php in $FOLDER_PATH"
if [ -d "$FOLDER_PATH/.git" ]; then
    echo "already there - an update: git -C $FOLDER_PATH pull"
else
    git clone https://github.com/swaschkut/pan-os-php.git "$FOLDER_PATH"
fi
"$PHP" "$PREFIX/bin/composer" install --no-dev --no-interaction --working-dir="$FOLDER_PATH"

echo "== include_path"
mkdir -p "$PREFIX/etc/php/$PHP_VAR/conf.d"
echo "include_path = \".:$FOLDER_PATH\"" > "$PREFIX/etc/php/$PHP_VAR/conf.d/pan-os-php.ini"

echo "== shell profile"
for profile in "$HOME/.zshrc" "$HOME/.bash_profile"; do
    if grep -qF "$MARK" "$profile" 2>/dev/null; then echo "already in $profile"; continue; fi
    {
        echo ""
        echo "$MARK"
        echo "pan-os-php() { \"$PHP\" \"$FOLDER_PATH/utils/pan-os-php.php\" \"\$@\"; }"
        case "$profile" in *.zshrc) echo "autoload -Uz compinit && compinit" ;; esac
        # the completion needs zsh or bash 5 (the bash of macOS is 3.2)
        echo "if [ -n \"\${ZSH_VERSION:-}\" ] || [ \"\${BASH_VERSINFO:-0}\" -ge 5 ]; then source \"$FOLDER_PATH/utils/bash_autocompletion/pan-os-php.sh\"; fi"
    } >> "$profile"
    echo "written: $profile"
done

echo "== check"
"$PHP" "$FOLDER_PATH/utils/pan-os-php.php" version
echo
echo "done - open a new Terminal window, then: pan-os-php type=address in=config.xml actions=display"
