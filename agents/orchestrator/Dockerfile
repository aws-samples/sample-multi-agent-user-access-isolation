FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm
RUN pip install --no-cache-dir -q bedrock-agentcore==1.30.0 strands-agents==1.71.0 boto3==1.45.8 pydantic
RUN useradd -m -u 1000 agent
USER agent
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app
COPY common/ /app/common/
COPY orchestrator/*.py /app/
EXPOSE 8080
CMD ["python", "server.py"]
