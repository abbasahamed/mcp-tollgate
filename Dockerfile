FROM ghcr.io/astral-sh/uv:python3.12-trixie-slim AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --extra aws --no-install-project
COPY src src
RUN uv sync --locked --no-dev --extra aws --no-editable

FROM python:3.12-slim-trixie
RUN useradd --system --uid 10001 --no-create-home tollgate \
    && mkdir /data /config && chown tollgate /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
VOLUME /data
EXPOSE 8080
# Expects tollgate.yaml, policy.yaml and tools.lock.json in /config. Bake them into a child image,
# so that a policy change is a reviewed, versioned deployment.
ENTRYPOINT ["tollgate"]
CMD ["serve", "--config", "/config/tollgate.yaml"]
