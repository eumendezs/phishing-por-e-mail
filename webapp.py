from flask import Flask, request, render_template_string
from pathlib import Path
import tempfile
from .core import process_eml

HTML = """
<!doctype html>
<title>EML Analyzer</title>
<h1>Upload de arquivo .eml</h1>
<form method=post enctype=multipart/form-data>
  Operador: <input name=operator required>
  <br><br>
  <input type=file name=eml accept=".eml" required>
  <input type=submit value="Analisar">
</form>
{% if done %}
  <h2>Concluído</h2>
  <p>Pasta de saída: <code>{{ outdir }}</code></p>
  <p>Relatório JSON: <code>{{ report_path }}</code></p>
{% endif %}
"""

def create_app(out_dir: Path):
    app = Flask(__name__)

    @app.route("/", methods=["GET", "POST"])
    def index():
        done = False
        outdir = None
        report_path = None
        if request.method == "POST":
            operator = request.form.get("operator","").strip()
            file = request.files.get("eml")
            if not operator or not file or not file.filename.endswith(".eml"):
                return render_template_string(HTML, done=False)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
                file.save(tmp.name)
                sample_folder, report = process_eml(Path(tmp.name), operator=operator, out_dir=out_dir, export_iocs=True)
                done = True
                outdir = str(sample_folder)
                report_path = str(sample_folder/"relatorio.json")
        return render_template_string(HTML, done=done, outdir=outdir, report_path=report_path)

    return app

def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--out", default="outputs")
    args = p.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    app = create_app(out_dir)
    app.run(host=args.host, port=args.port)

if __name__ == "__main__":
    main()
