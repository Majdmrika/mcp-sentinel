# DEPENDENCY_GROUP : « lab » (serveur et simulateur) ou « agent » (ajoute PydanticAI).
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS build
ARG DEPENDENCY_GROUP=lab
COPY tools/requirements/uv.txt /tmp/uv.txt
RUN python -m venv /opt/uv \
    && /opt/uv/bin/pip install --no-cache-dir --disable-pip-version-check --require-hashes -r /tmp/uv.txt
WORKDIR /app
COPY pyproject.toml uv.lock ./
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
RUN /opt/uv/bin/uv sync --locked --only-group "$DEPENDENCY_GROUP" --no-cache

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
RUN useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin laboratory
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY laboratory ./laboratory
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
USER 10002
CMD ["python", "-m", "laboratory.mcp_servers.documents"]
