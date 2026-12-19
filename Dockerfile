# One image for both public demo services (see render.yaml):
#   the TrustedLink demo service and the separate independent verifier.
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
CMD ["python", "demo.py", "--no-browser", "--fresh", "--host", "0.0.0.0"]
