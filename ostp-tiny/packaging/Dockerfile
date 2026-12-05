# The MikroTik (RouterOS container) image of ostp-tiny: the static binary and
# nothing else. The build context holds only the binary `ostp-tiny` (release.yml
# builds one image per architecture; RouterOS imports a docker archive of a
# single architecture):
#
#   docker buildx build --platform linux/arm64 -f Dockerfile \
#     --output type=docker,dest=ostp-tiny-mikrotik-arm64.tar -t ostp-tiny:latest .
#
# Configured by environment variables (RouterOS: /container/envs): OSTP_LINK,
# OSTP_MODE, OSTP_LISTEN, OSTP_CONFIG, OSTP_ROOM, OSTP_NICK.
FROM scratch
COPY ostp-tiny /ostp-tiny
ENTRYPOINT ["/ostp-tiny", "connect"]
