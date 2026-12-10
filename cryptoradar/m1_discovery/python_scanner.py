import ast
from .models import Component, CryptoProperties, AlgorithmProperties

class PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, filename: str):
        self.filename = filename
        self.components = []

    def visit_Call(self, node):
        # 1. اكتشاف مفاتيح RSA و ECC
        if isinstance(node.func, ast.Attribute) and node.func.attr == 'generate_private_key':
            if hasattr(node.func.value, 'id') and node.func.value.id == 'rsa':
                self._handle_rsa(node)
            elif hasattr(node.func.value, 'id') and node.func.value.id == 'ec':
                self._handle_ec(node)
        
        # 2. اكتشاف خوارزميات الهاش
        if isinstance(node.func, ast.Attribute) and node.func.attr in ['SHA1', 'MD5', 'SHA256']:
            self._handle_hash(node)

        self.generic_visit(node)

    def _handle_rsa(self, node):
        key_size = "Unknown"
        for keyword in node.keywords:
            if keyword.arg == 'key_size':
                key_size = str(keyword.value.value)
        
        security_level = 112 if key_size == "2048" else (80 if key_size == "1024" else 128)
        
        comp = Component(
            **{"bom-ref": f"algo-rsa-{key_size}-{node.lineno}"},
            name=f"RSA-{key_size} Key Generation",
            description=f"Found in {self.filename} at line {node.lineno}",
            cryptoProperties=CryptoProperties(
                assetType="algorithm", oid="1.2.840.113549.1.1.1",
                algorithmProperties=AlgorithmProperties(
                    primitive="pke", parameterSetIdentifier=key_size,
                    classicalSecurityLevel=security_level, nistQuantumSecurityLevel=0
                )
            )
        )
        self.components.append(comp)

    def _handle_ec(self, node):
        curve = "Unknown"
        if node.args and isinstance(node.args[0], ast.Call):
            if isinstance(node.args[0].func, ast.Attribute):
                curve = node.args[0].func.attr
        
        comp = Component(
            **{"bom-ref": f"algo-ec-{curve}-{node.lineno}"},
            name=f"Elliptic Curve ({curve})",
            description=f"Found in {self.filename} at line {node.lineno}",
            cryptoProperties=CryptoProperties(
                assetType="algorithm",
                algorithmProperties=AlgorithmProperties(
                    primitive="pke", parameterSetIdentifier=curve,
                    classicalSecurityLevel=128, nistQuantumSecurityLevel=0
                )
            )
        )
        self.components.append(comp)

    def _handle_hash(self, node):
        alg_name = node.func.attr
        security_level = 0 if alg_name in ['MD5', 'SHA1'] else 128
        comp = Component(
            **{"bom-ref": f"algo-{alg_name.lower()}-{node.lineno}"},
            name=alg_name,
            description=f"Found in {self.filename} at line {node.lineno}",
            cryptoProperties=CryptoProperties(
                assetType="algorithm",
                algorithmProperties=AlgorithmProperties(
                    primitive="hash", parameterSetIdentifier=alg_name,
                    classicalSecurityLevel=security_level, nistQuantumSecurityLevel=0
                )
            )
        )
        self.components.append(comp)

def scan_python_file(filepath: str) -> list:
    with open(filepath, "r", encoding="utf-8") as f:
        try:
            tree = ast.parse(f.read(), filename=filepath)
        except SyntaxError:
            return []
    
    visitor = PythonCryptoVisitor(filepath)
    visitor.visit(tree)
    return visitor.components
