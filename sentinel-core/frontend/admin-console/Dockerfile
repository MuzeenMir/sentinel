FROM node:20-alpine AS build
LABEL maintainer="SENTINEL Team"

WORKDIR /app

COPY package.json package-lock.json* ./
# npm can crash on a slow or broken IPv6 route and still exit 0, which only shows
# up later as a missing command. Prefer IPv4, retry, and check the result.
ENV NODE_OPTIONS="--dns-result-order=ipv4first --no-network-family-autoselection"
RUN for try in 1 2 3; do \
        npm ci --ignore-scripts --no-audit --no-fund --maxsockets 8 && [ -x node_modules/.bin/tsc ] && break; \
    done; [ -x node_modules/.bin/tsc ]

COPY . .
RUN npm run build

# ── Production image ─────────────────────────────────────────────────────────
FROM nginx:1.27-alpine
LABEL maintainer="SENTINEL Team"
LABEL description="SENTINEL admin console — security operations dashboard"

RUN rm /etc/nginx/conf.d/default.conf
# Filled in when the container starts.
COPY nginx.conf.template /etc/nginx/templates/sentinel.conf.template
ENV SENTINEL_API_PROXY=http://api-gateway:8080 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(NGINX_LOCAL_RESOLVERS|SENTINEL_API_PROXY)$"
COPY --from=build /app/dist /usr/share/nginx/html

RUN chown -R nginx:nginx /usr/share/nginx/html \
    && chmod -R 755 /usr/share/nginx/html

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
