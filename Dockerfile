FROM python:3.11-slim

WORKDIR /app

# Prevent Python from writing .pyc files and ensure logs print immediately
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Install dependencies first (leverages Docker layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY fraud_detector.py .

# Run the fraud detection engine on container startup
CMD ["python", "fraud_detector.py"]
