FROM postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93 AS pg
RUN mkdir /driver && cp -L /usr/local/lib/libpq.so.5 /driver/ && \
    ldd /usr/local/lib/libpq.so.5 | awk '/=> \/usr\/lib/ && !/libssl|libcrypto/ {print $3}' | xargs cp -L -t /driver

FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS build
WORKDIR /build
COPY native.sha256 python.lock ./
RUN apk add --no-cache build-base curl patch xz openssl-dev pkgconf zlib-dev
ENV LD_LIBRARY_PATH=/usr/local/lib PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
RUN set -eu; curl -fsSLO https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz; \
    curl -fsSLO https://github.com/lsh123/xmlsec/releases/download/1.3.13/xmlsec1-1.3.13.tar.gz; \
    curl -fsSLO https://download.gnome.org/sources/libxslt/1.1/libxslt-1.1.45.tar.xz; \
    for id in 2025-10911 2026-9947 2026-87636 2026-125350; do \
      curl -fsSLO "https://raw.githubusercontent.com/alpinelinux/aports/0a6c89a0bf3ff60d301007f1ad7366d985da3283/main/libxslt/CVE-$id.patch"; \
    done; sha256sum -c native.sha256; tar -xf libxml2-2.15.4.tar.xz; \
    (cd libxml2-2.15.4 && ./configure --prefix=/usr/local --without-python --disable-static && make -j3 && make install); \
    tar -xf libxslt-1.1.45.tar.xz; cd libxslt-1.1.45; \
    for id in 2025-10911 2026-9947 2026-87636 2026-125350; do patch -p1 < "../CVE-$id.patch"; done; \
    ./configure --prefix=/usr/local --without-python --without-crypto --disable-static && make -j2 && make install
RUN tar -xf xmlsec1-1.3.13.tar.gz && cd xmlsec1-1.3.13 && \
    ./configure --prefix=/usr/local --disable-static --disable-crypto-dl --with-openssl --without-libxslt && make -j3 && make install
RUN head -n 1 python.lock > pip.txt && pip install --no-cache-dir --require-hashes -r pip.txt && \
    sed -n '2,5p' python.lock > deps.txt && \
    CFLAGS="-O1 -g0" pip install --no-cache-dir --require-hashes --no-binary lxml -r deps.txt && \
    tail -n 1 python.lock > xmlsec.txt && \
    pip install --no-cache-dir --require-hashes --no-deps --no-binary xmlsec -r xmlsec.txt && pip check

FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
RUN \
    rm -rf /usr/local/lib/python3.12/site-packages/pip* /usr/local/lib/python3.12/ensurepip/_bundled/pip*
COPY --from=build /usr/local/lib/lib*.so* /usr/local/lib/
COPY --from=build /usr/local/lib/python3.12/site-packages/ /usr/local/lib/python3.12/site-packages/
COPY --from=pg /driver/ /usr/local/lib/
ENV LD_LIBRARY_PATH=/usr/local/lib
RUN python -c 'import ctypes,lxml.etree as e,xmlsec; ctypes.CDLL("libpq.so.5"); assert e.LIBXSLT_VERSION==(1,1,45) and e.LIBXML_VERSION==xmlsec.get_libxml_version()' && python -m pip check
