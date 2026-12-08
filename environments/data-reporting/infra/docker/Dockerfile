FROM python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
RUN apt-get update && apt-get install -y --no-install-recommends docker.io docker-cli && rm -rf /var/lib/apt/lists/*
WORKDIR /app/environments/data-reporting
COPY packages/experiments /app/packages/experiments
COPY packages/security /app/packages/security
COPY environments/data-reporting/pyproject.toml environments/data-reporting/uv.lock ./
COPY environments/data-reporting/platform_reporting ./platform_reporting
COPY environments/data-reporting/infra ./infra
RUN chmod -R a+rX /app/environments/data-reporting /app/packages && pip install --no-cache-dir uv && uv sync --frozen --no-dev --no-editable
ENV PATH=/app/environments/data-reporting/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1
RUN useradd -u 10001 -m rsl && mkdir /state && chown rsl /state
USER rsl
ENV RSL_ROOT=/state
CMD ["rslbench", "status"]
