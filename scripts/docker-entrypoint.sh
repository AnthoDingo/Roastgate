#!/bin/sh
set -e

# DISABLE_NGINX=true: drive the host nginx (bind /etc/nginx, privileged + pid: host).
# Otherwise: run the nginx embedded in the image.
case "$(echo "${DISABLE_NGINX:-false}" | tr '[:upper:]' '[:lower:]')" in
    true|1|yes)
        export ROASTGATE_HOST_EXEC="${ROASTGATE_HOST_EXEC:-nsenter}"
        ;;
    *)
        export ROASTGATE_HOST_EXEC="${ROASTGATE_HOST_EXEC:-direct}"
        # An empty /etc/nginx (a new bind mount) gets the image's default configuration, so nginx can start.
        if [ ! -f /etc/nginx/nginx.conf ]; then
            echo "/etc/nginx is empty: copying the default nginx configuration" >&2
            cp -a /usr/share/roastgate/nginx-default/. /etc/nginx/
        fi
        mkdir -p /var/log/nginx /var/www/certbot
        nginx -t
        # Supervisor: restart nginx whenever its master process exits (crash, or `nginx -s stop`).
        # `nginx -s reload` keeps the same master, so it does not trigger a restart.
        (
            while true; do
                nginx -g 'daemon off;' || echo "nginx exited with code $?" >&2
                echo "restarting nginx in 2s" >&2
                sleep 2
            done
        ) &
        ;;
esac

exec /app/Roastgate.Web "$@"
