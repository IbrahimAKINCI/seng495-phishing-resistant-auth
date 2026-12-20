# One image for the service and for the tests (NFR-5). The base image already holds
# Chromium and its libraries for the Playwright version in requirements.txt.
FROM mcr.microsoft.com/playwright/python:v1.63.0-noble

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Result files record the commit hash, so git and the .git folder are needed. A checkout made
# on Windows has CRLF line endings; without this setting git would call every file changed.
RUN git config --system core.autocrlf input && git config --system --add safe.directory /srv
COPY . .
