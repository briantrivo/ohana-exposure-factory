FROM python:3.11-slim
WORKDIR /app
RUN mkdir -p /data
ENV DB_PATH=/data/db.sqlite
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT}"]
