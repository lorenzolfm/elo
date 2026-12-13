FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6
COPY --chown=0:0 --chmod=0444 index.html styles.css app.js favicon.svg /usr/share/nginx/html/
