# Probe of tests/p3v/test_f_images.py: the build context of the repository
# root as a builder sees it after .dockerignore, copied whole into a
# throwaway image (the test lists /ctx and removes the image). Not an image
# of the product: the pinned base is the one of image/vpn/base/Dockerfile.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY . /ctx
