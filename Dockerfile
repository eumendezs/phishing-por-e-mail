FROM python:3.11-slim
ENV TLD_EXTRACT_CACHE=''
ENV TLD_EXTRACT_SUFFIX_LIST_URLS=''
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY README.md ./README.md
CMD ["python", "-m", "analyzer.cli", "--help"]
