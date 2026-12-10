import click
import sys
import os
import webbrowser
from pathlib import Path
from cryptoradar.m1_discovery.python_scanner import scan_python_file
from cryptoradar.m1_discovery.models import CycloneDXCBOM
from cryptoradar.m2_assessment.analyzer import assess_cbom
from cryptoradar.m3_remediation.fixer import remediate_file
from cryptoradar.m4_dashboard.generator import generate_html_report

@click.group()
def cli():
    """CryptoRadar: Post-Quantum Cryptography Posture Management"""
    pass

@cli.command()
@click.argument('path', type=click.Path(exists=True))
def scan(path):
    all_components = _run_scan(path)
    if all_components:
        cbom = CycloneDXCBOM(components=all_components)
        print(cbom.model_dump_json(by_alias=True, indent=2))

@cli.command()
@click.argument('path', type=click.Path(exists=True))
def audit(path):
    all_components = _run_scan(path)
    if not all_components: return
    cbom = CycloneDXCBOM(components=all_components)
    report = assess_cbom(cbom)
    if not report: return
    click.secho("[!] Pipeline Blocked: Weak cryptography detected!", fg="red", bold=True)
    sys.exit(1)

@cli.command()
@click.argument('path', type=click.Path(exists=True))
def remediate(path):
    path_obj = Path(path)
    files_to_check = [path_obj] if path_obj.is_file() else list(path_obj.rglob('*.py'))
    fixed_count = sum(1 for f in files_to_check if "_secured" not in f.name and remediate_file(str(f))[0])
    click.secho(f"\n[🚀] Remediation complete. Fixed: {fixed_count} files", fg="cyan")

@cli.command()
def shield():
    pass # (الكود موجود مسبقاً، تم اختصاره هنا فقط لتنظيف الملف)

@cli.command()
@click.argument('path', type=click.Path(exists=True))
def dashboard(path):
    """Generate a visual HTML Dashboard for Cryptographic Risk."""
    click.secho(f"[*] Generating Visual Dashboard for {path}...", fg="cyan")
    
    all_components = _run_scan(path)
    if not all_components:
        click.secho("[-] No assets found to display.", fg="yellow")
        return

    cbom = CycloneDXCBOM(components=all_components)
    report = assess_cbom(cbom)
    
    html_content = generate_html_report(report, len(all_components))
    
    output_file = Path("cryptoradar_dashboard.html")
    output_file.write_text(html_content, encoding="utf-8")
    
    click.secho(f"[+] Dashboard generated successfully: {output_file.absolute()}", fg="green", bold=True)
    
    # محاولة فتح التقرير تلقائياً في المتصفح
    try:
        webbrowser.open(f"file://{output_file.absolute()}")
    except:
        pass

def _run_scan(path):
    all_components = []
    path_obj = Path(path)
    if path_obj.is_file() and path_obj.suffix == '.py':
        all_components.extend(scan_python_file(str(path_obj)))
    elif path_obj.is_dir():
        for py_file in path_obj.rglob('*.py'):
            if "_secured" not in py_file.name:
                all_components.extend(scan_python_file(str(py_file)))
    return all_components

if __name__ == '__main__':
    cli()
