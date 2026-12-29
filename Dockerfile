# Host simulator of the CoolWallet Pro applet (jCardSim), serving APDUs over
# HTTP on port 9527. It replaces the coolwallet-jcvm image:
#
#   docker run -d -p 9527:9527 <image>
#
# The image holds no NXP library. The simulator builds from lib/ and the
# stand-ins in host-sim/ (see scripts/build.sh --sim), and .dockerignore keeps
# local_lib/ out of the build context.
#
# Build from a checkout that has the crypto submodule:
#   git submodule update --init && docker build -t jcvm .

# Java class files do not depend on the CPU, so compile once on the build
# machine's own platform, whatever the target platforms are.
FROM --platform=$BUILDPLATFORM eclipse-temurin:17-jdk AS build
WORKDIR /build
COPY . .
RUN ./scripts/run-web-server.sh --build-only --no-debug

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /build/bin bin
COPY --from=build /build/host-sim/bin host-sim/bin
COPY --from=build /build/lib/jcardsim-*.jar /build/lib/bcprov-jdk15on-1.70.jar lib/
EXPOSE 9527
CMD ["java", "-cp", "host-sim/bin:bin:lib/*", "SimHttpServer"]
