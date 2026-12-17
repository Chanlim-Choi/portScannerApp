# Image for the a-Shell menu tests (see ../test.sh): Python, plus iptables
# and avahi for the stand-in devices.
ARG PYTHON=3.13
FROM python:${PYTHON}-alpine
RUN apk add --no-cache iptables avahi
COPY portscan.py /src/portscan.py
COPY tests/ /src/tests/
