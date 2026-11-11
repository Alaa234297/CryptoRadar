import ast

class PQCASTRewriter(ast.NodeTransformer):
    def visit_Call(self, node):
        self.generic_visit(node)
        if isinstance(node.func, ast.Attribute) and node.func.attr == 'generate':
            if isinstance(node.func.value, ast.Name) and node.func.value.id == 'RSA':
                return ast.copy_location(ast.Call(
                    func=ast.Attribute(value=ast.Name(id='PQC_Hybrid_Wrapper', ctx=ast.Load()), attr='generate_keypair', ctx=ast.Load()),
                    args=[ast.Constant(value='ML-KEM-768')], keywords=[]
                ), node)
        return node

if __name__ == "__main__":
    code = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)"
    patched = ast.unparse(PQCASTRewriter().visit(ast.parse(code)))
    print(f"[M7] AST Patching Result:\n{patched}")
