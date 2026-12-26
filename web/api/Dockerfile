FROM public.ecr.aws/docker/library/python:3.13-slim-bookworm
# Runs this ordinary web server on Lambda and streams its replies.
COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:1.1.0 /lambda-adapter /opt/extensions/lambda-adapter
ENV AWS_LWA_INVOKE_MODE=response_stream AWS_LWA_READINESS_CHECK_PATH=/api/health PORT=8080 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -q -r requirements.txt && python -m compileall -q /usr/local/lib/python3.13/site-packages
# Lambda runs the image as its own unprivileged user. This one covers every other place.
RUN useradd -m -u 1000 web
USER web
# truth.json is there only when the demo switches are on.
COPY *.py *.json* ./
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--log-level", "warning"]
