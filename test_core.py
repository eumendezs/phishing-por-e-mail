from pathlib import Path
from src.analyzer.core import parse_eml, extract_urls_and_domains, _hashes

def test_hashes():
    data = b"abc"
    dig = _hashes(data)
    assert dig["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert dig["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert dig["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

def test_urls_domains_extraction():
    text = "Confira http://exemplo.com/login e https://xn--exmplo-qta.com"
    html = '<a href="https://bank.example.com">example.com</a>'
    urls, doms = extract_urls_and_domains(text, html)
    assert "http://exemplo.com/login" in urls
    assert "https://xn--exmplo-qta.com" in urls
    assert any(d.endswith("exemplo.com") for d in doms)

def test_parse_eml_headers():
    sample = Path("examples/sample.eml")
    headers_raw, fields, text_content, html_content, attachments, urls, domains = parse_eml(sample)
    assert "From:" in headers_raw
    assert fields["from"]
    assert isinstance(attachments, list)
