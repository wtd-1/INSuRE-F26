FROM debian:buster AS builder
# Debian buster is EOL; its packages now live on archive.debian.org.
RUN echo "deb http://archive.debian.org/debian buster main" > /etc/apt/sources.list && echo "deb http://archive.debian.org/debian-security buster/updates main" >> /etc/apt/sources.list

RUN apt-get update && apt-get install -y --no-install-recommends git perl gcc make libc6-dev ca-certificates && apt-get clean

WORKDIR /openssl
ARG COMMIT
RUN git clone --branch ${COMMIT} --depth 1 https://github.com/openssl/openssl.git .

# The same steps build OpenSSL 1.0.x, 1.1.x and 3.0.x, installed under /tmp/destdir/usr/local/{include,lib}:
# - 1.0.x cannot build in parallel (make -j fails at random) and installs with INSTALL_PREFIX, not DESTDIR;
#   its default prefix is /usr/local/ssl, hence --prefix. It builds only static, non-PIC libraries, which
#   neither libcurl.so nor gcc's default PIE executables can link: -fPIC.
# - 3.0.x (and some 1.0.x releases) install into lib64 on x86-64, where curl's configure does not look:
#   --libdir=lib for 3.0, and a lib -> lib64 link for any release that still used lib64.
RUN case "$COMMIT" in \
      OpenSSL_1_0_*) ./config -fPIC --prefix=/usr/local && make && make install_sw INSTALL_PREFIX=/tmp/destdir ;; \
      *)             ./config --libdir=lib && make -j && make install_sw DESTDIR=/tmp/destdir ;; \
    esac && \
    cd /tmp/destdir/usr/local && if [ ! -e lib ]; then ln -s lib64 lib; fi

RUN apt install -y --no-install-recommends autoconf automake libtool m4

RUN git clone https://github.com/curl/curl
# Pinned like the curl-gnutls and curl-wolfssl stacks: current curl requires OpenSSL >= 3.
RUN cd curl && git checkout -b current curl-7_75_0
RUN cd curl && autoreconf -fi
# curl 7.75.0 names this option --with-ssl (--with-openssl came later and would be ignored).
# The rpath lets the linker (and later curl itself) find this OpenSSL's shared libraries: without it, linking
# the curl program fails for OpenSSL 3.0, whose libssl.so.3 is not in any system folder.
RUN cd curl && ./configure --with-ssl=/tmp/destdir/usr/local LDFLAGS=-Wl,-rpath,/tmp/destdir/usr/local/lib
RUN cd curl && make -j
RUN cd curl && make install

RUN apt-get update && apt-get install -y --no-install-recommends ncat && apt-get clean
RUN ldconfig
RUN ldconfig /tmp/destdir/usr/local/lib
COPY run_client.sh /run_client.sh
