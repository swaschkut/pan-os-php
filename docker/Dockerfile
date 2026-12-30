ARG IMAGE=ubuntu:26.04
# docker client (no daemon) for the config viewer: its job runner starts one container per run
# the composer dependencies in the versions of composer.lock (phpseclib 3 for SSH) - copied to vendor/ below
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --ignore-platform-reqs --optimize-autoloader

FROM docker:cli AS dockercli

FROM ${IMAGE}

#apt-cache search python3-mpmath
#apt-get install python3-mpmath
#python3-mpmath is already the newest version (1.2.1-3).
#Python 3.12.3
#unaffected version mpmath 1.3.0-1
#https://launchpad.net/ubuntu/+source/mpmath

ARG php_var="8.5"
ARG user_var="ubuntu"
ARG DEBIAN_FRONTEND=noninteractive

SHELL ["/bin/bash", "-c"]


RUN apt-get update --fix-missing \
  && apt-get install -y --fix-missing \
    tzdata \
    git \
    bash-completion \
    vim \
    inetutils-ping \
    inetutils-traceroute \
    php$php_var \
    php$php_var-curl \
    php$php_var-zip \
    php$php_var-dom \
    php$php_var-mbstring \
    php$php_var-bcmath \
    php$php_var-yaml \
    php$php_var-ldap \
    php$php_var-sqlite3 \
    php$php_var-gd \
    poppler-utils \
    python3 \
    python3-pandas \
    python3-bs4 \
    python3-xlsxwriter \
    python3-netaddr \
    python3-requests \
    python3-plotly \
    python3-pip \
    jq \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/*

#RUN pip3 install kaleido

WORKDIR /tools/pan-os-php

# Rechte direkt beim Kopieren setzen statt spaeter mit "chmod -R 777"
# (ein separates chmod -R dupliziert alle Dateien in einem neuen Layer)
COPY --chmod=777 appid-toolbox ./appid-toolbox
COPY --chmod=777 lib ./lib
COPY --chmod=777 --from=vendor /app/vendor ./vendor
COPY --chmod=777 git-php ./git-php
COPY --chmod=777 utils ./utils
COPY --chmod=777 tests ./tests
COPY --chmod=777 CHANGELOG.txt .


# the branch of this image (PH::frameworkRelease(): its version from the table in PH.php - the same in every branch):
# --build-arg PANOSPHP_RELEASE=<branch>, else the branch checked out in the build context (.git/HEAD); not found: the
# image shows the newest version as "unknown"
ARG PANOSPHP_RELEASE=""
RUN --mount=type=bind,source=.,target=/build-context \
    release="$PANOSPHP_RELEASE"; \
    if [ -z "$release" ] && [ -f /build-context/.git/HEAD ]; then release=$(sed -n 's#^ref: refs/heads/##p' /build-context/.git/HEAD); fi; \
    if [ -n "$release" ]; then echo "$release" > /tools/pan-os-php/lib/RELEASE; echo "pan-os-php release: $release"; else echo "pan-os-php release: not known (use --build-arg PANOSPHP_RELEASE=<branch>)"; fi

# PHP library of pan-os-php
RUN echo 'include_path = "/usr/share/php:/tools/pan-os-php"' >> /etc/php/$php_var/cli/php.ini \
  && chmod 777 /tools/pan-os-php \
  && ln -s /tools/pan-os-php/utils/bash_autocompletion/pan-os-php.sh /usr/share/bash-completion/completions/pan-os-php

# config viewer (utils/develop/config-viewer/docker-compose.yml): docker client, data directory owned by the runtime
# user so that a new volume mounted there gets the same owner. The Compose plugin: the helper container of an update
# from the browser runs ./panosphp-viewer update (docker compose) with this image
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN docker compose version
RUN mkdir /data && chown $user_var:$user_var /data && chmod 700 /data

USER $user_var

# Git-Konfiguration fuer den Laufzeit-User
RUN git config --global user.email "test@test.com" \
  && git config --global user.name "test"

# UTIL alias for pan-os-php
RUN cat /tools/pan-os-php/utils/alias.sh >> /home/$user_var/.bashrc \
  && cat /tools/pan-os-php/utils/bash_autocompletion/enable_bash.txt >> /home/$user_var/.bashrc

# Entrypoint script
WORKDIR /scripts
COPY docker/entrypoint.sh .

# Working dir for the app
VOLUME /share
WORKDIR /share


ENTRYPOINT [ "/bin/bash", "/scripts/entrypoint.sh" ]
