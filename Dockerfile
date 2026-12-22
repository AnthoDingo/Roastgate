# syntax=docker/dockerfile:1

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Restore first so that this layer is cached until a project file changes.
COPY Directory.Build.props .editorconfig ./
COPY src/Roastgate.Core/Roastgate.Core.csproj src/Roastgate.Core/
COPY src/Roastgate.Web/Roastgate.Web.csproj src/Roastgate.Web/
RUN dotnet restore src/Roastgate.Web/Roastgate.Web.csproj

COPY scripts/ scripts/
COPY src/ src/

# No --no-restore on purpose: the layer above restored without wwwroot present, and publishing on top of that
# silently drops the Blazor framework scripts (_framework/blazor.web.js), which leaves a page that never becomes interactive.
# VERSION is what the settings page shows. The workflow takes it from the git tag.
ARG VERSION=dev
RUN dotnet publish src/Roastgate.Web/Roastgate.Web.csproj -c Release -o /out -p:InformationalVersion="$VERSION" \
    && test -f /out/wwwroot/_framework/blazor.web.js

FROM mcr.microsoft.com/dotnet/aspnet:10.0
# nginx is the embedded one, started by the entrypoint unless DISABLE_NGINX=true.
# util-linux gives nsenter, which runs the host nginx (and the host's certbot) in the host namespaces (DISABLE_NGINX=true).
# certbot is the embedded one, used when the host has none (or when the settings choose it).
RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx util-linux certbot \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/share/roastgate \
    && cp -a /etc/nginx /usr/share/roastgate/nginx-default

# Roastgate runs one for each site with single sign-on (static binary, every platform of the image).
COPY --from=quay.io/oauth2-proxy/oauth2-proxy:v7.15.6 /bin/oauth2-proxy /usr/local/bin/oauth2-proxy

WORKDIR /app
COPY --from=build /out .

# `docker exec -it roastgate roastgate reset-password`
RUN printf '#!/bin/sh\nexec /app/Roastgate.Web "$@"\n' > /usr/local/bin/roastgate \
    && chmod +x /usr/local/bin/roastgate

COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# DISABLE_NGINX=true: do not start the embedded nginx, drive the host one instead (ROASTGATE_HOST_EXEC=nsenter).
ENV ASPNETCORE_HTTP_PORTS=8181 \
    ROASTGATE_DATA_DIR=/data \
    DISABLE_NGINX=false

# Roastgate needs root: nginx binds 80/443, and nsenter into the host namespaces requires it.
VOLUME /data
EXPOSE 80 443 8181
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
