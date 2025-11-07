import argparse
from pathlib import Path
from .core import process_eml

def main():
    p = argparse.ArgumentParser(description="Analyze .eml for phishing indicators and produce artifacts")
    p.add_argument("--eml", required=True, help="Path to .eml file")
    p.add_argument("--operator", required=True, help="Operator name to record in audit log")
    p.add_argument("--out", default="outputs", help="Base output directory")
    p.add_argument("--export-iocs", action="store_true", help="Also export IoCs (iocs.json/iocs.txt)")
    args = p.parse_args()

    eml = Path(args.eml)
    if not eml.exists() or not eml.is_file() or eml.suffix.lower() != ".eml":
        raise SystemExit("Arquivo .eml inválido.")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    sample_folder, report = process_eml(eml, operator=args.operator, out_dir=out_dir, export_iocs=args.export_iocs)
    print("Processamento concluído.")
    print("Pasta de saída:", sample_folder)
    print("Relatório JSON:", sample_folder/'relatorio.json')

if __name__ == "__main__":
    main()
