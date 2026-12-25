FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential pkg-config automake autoconf libtool gettext libxml2-dev libgnutls28-dev zlib1g-dev ca-certificates && rm -rf /var/lib/apt/lists/*
RUN sed -i 's/^Types: deb$/Types: deb deb-src/;s/^Components:.*/Components: main universe/' /etc/apt/sources.list.d/ubuntu.sources && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libssl-dev flex bison gperf strongswan-charon strongswan-swanctl libstrongswan-extra-plugins libcharon-extra-plugins && cd /opt && apt-get source strongswan && mv strongswan-*/ strongswan && rm -rf /var/lib/apt/lists/*
ENV CPPFLAGS=-I/opt/strongswan/src/libcharon/plugins/vici LDFLAGS=-L/usr/lib/ipsec LD_LIBRARY_PATH=/usr/lib/ipsec
RUN apt-get update -qq && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
