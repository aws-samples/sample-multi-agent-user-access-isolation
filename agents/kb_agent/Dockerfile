FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm
RUN pip install --no-cache-dir -q bedrock-agentcore==1.30.0 boto3==1.45.8 mcp==2.4.1 pydantic
RUN useradd -m -u 1000 agent
USER agent
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app
COPY common/ /app/common/
COPY kb_agent/server.py /app/
EXPOSE 8000
CMD ["python", "server.py"]
