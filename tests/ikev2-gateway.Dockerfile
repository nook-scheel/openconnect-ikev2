FROM oc-ike-dev:local
RUN apt-get update -qq && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*
