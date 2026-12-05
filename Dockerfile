# Build stage: compile the jar with the Maven wrapper (tests run in CI/locally, not here).
FROM eclipse-temurin:21-jdk AS build
WORKDIR /app
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN chmod +x mvnw && ./mvnw -q -B dependency:go-offline
COPY src src
RUN ./mvnw -q -B -DskipTests package && cp target/trustvault-*.jar app.jar

# Run stage: small JRE image, non-root user, no secrets baked in.
FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --uid 10001 trustvault
COPY --from=build /app/app.jar app.jar
USER trustvault
# Free hosts give ~512 MB RAM: cap the heap so the JVM fits.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70 -XX:+UseSerialGC -Xss512k"
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
