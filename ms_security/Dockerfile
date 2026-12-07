# syntax=docker/dockerfile:1
# Contexto de construcción: ms-security/ms_security (raíz Maven, no la raíz Git).
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY pom.xml .
COPY src ./src
# Las pruebas se ejecutan aparte (.\mvnw.cmd test); el build de imagen las omite.
RUN --mount=type=cache,target=/root/.m2 mvn -B -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app
RUN useradd --system --uid 10001 spring
COPY --from=build /build/target/ms_security-0.0.1-SNAPSHOT.jar /app/app.jar
USER spring
EXPOSE 8181
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
