FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
# colour-utils is not on PyPI. Never build this image against the public index:
# anyone could register that name. Point PIP_INDEX_URL at the local test index.
ARG PIP_INDEX_URL
RUN test -n "$PIP_INDEX_URL" && pip install --no-cache-dir -r requirements.txt
COPY app/ app/
USER nobody
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
