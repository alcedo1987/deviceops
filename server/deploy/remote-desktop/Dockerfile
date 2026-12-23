FROM --platform=$BUILDPLATFORM eclipse-temurin:21-jdk AS extension
WORKDIR /src
COPY android-nav/ ./
RUN jar --create --file /deviceops-android-nav.jar --no-manifest \
    guac-manifest.json android-nav.js android-nav.css console-return.js console-return.css

FROM guacamole/guacamole:1.5.5
ENV GUACAMOLE_HOME=/opt/deviceops-guacamole
COPY --from=extension /deviceops-android-nav.jar /opt/deviceops-guacamole/extensions/
