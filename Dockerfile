FROM python:3.12-slim
LABEL org.opencontainers.image.title="authz-matrix" \
      org.opencontainers.image.description="Suíte de pentest autorizado com IA embutida (uso apenas com autorização)" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY authz_matrix ./authz_matrix
RUN pip install --no-cache-dir . && useradd --create-home scanner
USER scanner
WORKDIR /home/scanner
ENTRYPOINT ["authz-matrix"]
CMD ["--help"]
