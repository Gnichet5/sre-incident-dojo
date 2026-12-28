FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apk add --no-cache postgresql16-client

WORKDIR /app
COPY app/ /app/
RUN chmod -R a+rX /app

EXPOSE 8080
CMD ["python", "-u", "/app/server.py"]
