FROM python:3.13-slim
COPY prism_platform-0.14.0rc2-py3-none-any.whl /tmp/prism.whl.dir/
RUN pip install --no-cache-dir /tmp/prism.whl.dir/*.whl && rm -r /tmp/prism.whl.dir
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["prism-worker"]
