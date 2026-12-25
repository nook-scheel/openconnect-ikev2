FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential pkg-config automake autoconf libtool gettext libxml2-dev libgnutls28-dev zlib1g-dev ca-certificates && rm -rf /var/lib/apt/lists/*
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libssl-dev libgmp-dev iproute2 iputils-ping openssl flex bison gperf && rm -rf /var/lib/apt/lists/*
COPY strongswan-6.2.0.tar.bz2 /tmp/strongswan.tar.bz2
RUN echo "d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c  /tmp/strongswan.tar.bz2" | sha256sum -c - && \
    mkdir /opt/strongswan && cd /opt/strongswan && tar xjf /tmp/strongswan.tar.bz2 --strip-components=1 && \
    ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/lib --with-piddir=/run \
      --disable-defaults --enable-charon --enable-ikev2 --enable-kernel-netlink --enable-socket-default \
      --enable-swanctl --enable-vici --enable-random --enable-nonce --enable-aes --enable-sha1 --enable-sha2 \
      --enable-hmac --enable-kdf --enable-curve25519 --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-pubkey \
      --enable-x509 --enable-openssl --enable-constraints --enable-gmp --enable-mgf1 && make -j3 && make install
ENV CPPFLAGS=-I/opt/strongswan/src/libcharon/plugins/vici LDFLAGS=-L/usr/lib/ipsec LD_LIBRARY_PATH=/usr/lib/ipsec
# Keep the two adjacent format string literals together in the IKE log call.
RUN cd /opt/strongswan/src/libcharon && \
    file=sa/ikev2/authenticators/eap_authenticator.c && \
    sed -i '/server requested vendor specific EAP method/s/",$/"/' "$file" && \
    make -j3 && make install
COPY oc-eap-bind.patch /tmp/oc-eap-bind.patch
RUN cd /opt/strongswan/src/libcharon && patch --fuzz=0 -p1 < /tmp/oc-eap-bind.patch && make -j3 && make install
COPY oc-cisco-compat.patch /tmp/oc-cisco-compat.patch
RUN cd /opt/strongswan && patch --fuzz=0 -p1 < /tmp/oc-cisco-compat.patch && make -j3 && make install
