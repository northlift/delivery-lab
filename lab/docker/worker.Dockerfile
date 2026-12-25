FROM __NODE_IMAGE__ AS node
FROM __PYTHON_IMAGE__

ARG REVISION=local
ARG SOURCE_URL=local

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN mkdir -p /opt/northlift/tools
COPY tools-bin/ /opt/northlift/tools/
RUN chmod 0755 /opt/northlift/tools/*
ENV NORTHLIFT_TOOLS=/opt/northlift/tools
ENV PATH=/opt/northlift/tools:/usr/local/bin:${PATH}
ENV PYTHONPATH=/app/tools:/app/ci

RUN mkdir -p /app
LABEL org.opencontainers.image.revision=${REVISION}
LABEL org.opencontainers.image.source=${SOURCE_URL}
WORKDIR /app
ENTRYPOINT []
CMD ["python3.12", "--version"]
