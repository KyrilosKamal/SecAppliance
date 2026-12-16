FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY core/ core/
COPY config/ config/
COPY reporting/ reporting/
COPY utils/ utils/
COPY pyproject.toml README.md LICENSE ./

RUN useradd --create-home scanner && chown -R scanner /app
USER scanner

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
