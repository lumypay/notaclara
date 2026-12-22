FROM localstack/localstack:3.8@sha256:b279c01f4cfb8f985a482e4014cabc1e2697b9d7a6c8c8db2e40f4d9f93687c7
COPY requirements.lock /tmp/requirements.lock
RUN python=/opt/code/localstack/.venv/bin/python && \
    "$python" -m pip uninstall -y awscli && \
    "$python" -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: --no-deps -r /tmp/requirements.lock && \
    "$python" -m pip check
ENV SKIP_SSL_CERT_DOWNLOAD=1 DISABLE_EVENTS=1 SERVICES=s3
COPY start.sh /opt/notaclara-start.sh
ENTRYPOINT ["/bin/sh", "/opt/notaclara-start.sh"]
