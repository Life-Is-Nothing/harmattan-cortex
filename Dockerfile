FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
  && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV CORTEX_HOST=0.0.0.0 CORTEX_PORT=8100 CORTEX_AUTO_TOKEN=1
EXPOSE 8100
CMD ["bash", "-c", "python train/train_all.py && python app.py"]
