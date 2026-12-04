FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir "requests==2.32.3"

COPY parser.py .

# без root: порт 1514 > 1024, привилегии не нужны
RUN useradd --system --no-create-home --shell /usr/sbin/nologin parser
USER parser

EXPOSE 1514

CMD ["python", "parser.py"]
