# The MikroTik (RouterOS container) image of ostp-tiny: the static binary and
# the `ip` command. The build context holds only the binary `ostp-tiny`
# (release.yml builds one image per architecture; RouterOS imports a docker
# archive of a single architecture):
#
#   docker buildx build --platform linux/arm64 -f Dockerfile \
#     --output type=docker,dest=ostp-tiny-mikrotik-arm64.tar -t ostp-tiny:latest .
#
# Why not `FROM scratch`: in TUN mode the client sets the address and the routes
# of the TUN device by running `ip` (ostp-tun/src/linux.rs), which an image
# with nothing but the binary lacks. proxy mode does not need it.
#
# Configured by environment variables (RouterOS: /container/envs): OSTP_LINK,
# OSTP_MODE, OSTP_LISTEN, OSTP_CONFIG, OSTP_ROOM, OSTP_NICK.
FROM alpine:3.20
RUN apk add --no-cache iproute2-minimal
COPY ostp-tiny /usr/local/bin/ostp-tiny
ENTRYPOINT ["/usr/local/bin/ostp-tiny", "connect"]
