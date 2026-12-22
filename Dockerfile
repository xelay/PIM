FROM mcr.microsoft.com/playwright/java:v1.58.0-noble

WORKDIR /opt/pim
RUN groupadd --system pim && useradd --system --create-home --home-dir /home/pim --gid pim pim \
    && mkdir -p /opt/pim/data && chown -R pim:pim /opt/pim /home/pim
COPY --chown=pim:pim target/pim-0.1.0-SNAPSHOT.jar /opt/pim/app.jar
ENV HOME=/home/pim PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
USER pim
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "/opt/pim/app.jar"]
