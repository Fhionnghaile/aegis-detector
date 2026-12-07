# The detector as a container: consumes events.raw, publishes detections (see DetectorApp).
# Build:  docker build -t aegis-detector .     Run: set AEGIS_KAFKA_BROKERS (default localhost:9092).
FROM maven:3.10.0-eclipse-temurin-27 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src src
RUN mvn -q -B -DskipTests package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=target/lib

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/target/classes classes
COPY --from=build /src/target/lib lib
COPY rules rules
USER 65534:65534
ENTRYPOINT ["java", "-cp", "classes:lib/*", "aegis.detect.DetectorApp"]
