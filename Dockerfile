# Pinned base image (amd64/linux) matching verified local cache
FROM python:3.11-slim@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    SOURCE_DATE_EPOCH=1767196800 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        coreutils \
        diffutils \
        docker.io \
        poppler-utils \
        texlive-bibtex-extra \
        texlive-fonts-recommended \
        texlive-latex-base \
        texlive-latex-extra \
        texlive-latex-recommended \
        texlive-pictures \
        texlive-science \
    && rm -rf /var/lib/apt/lists/*

# Exact Python dependencies (sqlglot 30.37.0 is also vendored in /artifact/vendor/)
RUN pip install --no-cache-dir \
        PyMySQL==1.2.0 \
        duckdb==1.5.6 \
        psycopg2-binary==2.9.13 \
        sqlglot==30.37.0

WORKDIR /artifact
COPY . /artifact/

RUN chmod +x /artifact/reproduce_tables.sh /artifact/patches/build_duckdb_passlog.sh

# Optional: set --build-arg BUILD_DUCKDB_PASSLOG=1 to compile instrumented
# DuckDB v1.5.6 (commit 069cc9f9b5be802405797faecc284961b07c70ef) with
# patches/duckdb-passlog.patch into /usr/local/bin/duckdb-passlog.
ARG BUILD_DUCKDB_PASSLOG=0
RUN if [ "$BUILD_DUCKDB_PASSLOG" = "1" ]; then \
        apt-get update && apt-get install -y --no-install-recommends \
            ca-certificates cmake g++ git ninja-build \
        && /artifact/patches/build_duckdb_passlog.sh \
            --src-dir /tmp/duckdb-src \
            --build-dir /tmp/duckdb-build \
            --out-bin /usr/local/bin/duckdb-passlog \
        && rm -rf /tmp/duckdb-src /tmp/duckdb-build /var/lib/apt/lists/*; \
    fi

# Default runs offline verification (--from-json without host TeX tree skips full PDF
# unless the manuscript directory is mounted at /paper_a_v4; see README.md).
CMD ["/artifact/reproduce_tables.sh", "--from-json"]
