# Phishing EML Analyzer
Ferramenta acadêmica para análise forense básica de e-mails (.eml) e geração de artefatos locais.

## Instalação
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

## CLI
python -m analyzer.cli --eml examples/sample.eml --operator "Aluno Exemplo" --out outputs --export-iocs

## Web
python -m analyzer.webapp --host 127.0.0.1 --port 5000 --out outputs
