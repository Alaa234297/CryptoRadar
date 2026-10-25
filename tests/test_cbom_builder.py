"""
اختبارات cbom_builder الحقيقي (m1_discover) - يجمع نتائج الأربع parsers
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m1_discover"))

from cbom_builder import build_cbom


def test_build_cbom_with_all_sample_files():
    sources = {
        "certificates": ["data/samples/sample_cert.pem"],
        "ssh_keys": ["data/samples/sample_ssh_key.pub"],
        "jwt_tokens": ["data/samples/sample_token.jwt"],
        "code_files": ["data/samples/sample_app_code.py"],
    }
    cbom = build_cbom(sources)
    assert len(cbom) == 4


def test_build_cbom_assigns_unique_asset_ids():
    sources = {
        "certificates": ["data/samples/sample_cert.pem"],
        "ssh_keys": ["data/samples/sample_ssh_key.pub"],
    }
    cbom = build_cbom(sources)
    asset_ids = [a["asset_id"] for a in cbom]
    assert len(asset_ids) == len(set(asset_ids))
    assert all(aid.startswith("ASSET-") for aid in asset_ids)


def test_build_cbom_detects_rsa_in_certificate():
    sources = {"certificates": ["data/samples/sample_cert.pem"]}
    cbom = build_cbom(sources)
    assert cbom[0]["is_rsa"] is True
    assert cbom[0]["algorithm"] == "RSA"


def test_build_cbom_classifies_ssh_as_authentication():
    sources = {"ssh_keys": ["data/samples/sample_ssh_key.pub"]}
    cbom = build_cbom(sources)
    assert "مصادقة" in cbom[0]["usage_type"]


def test_build_cbom_handles_missing_file_gracefully():
    sources = {
        "certificates": ["data/samples/sample_cert.pem", "data/samples/does_not_exist.pem"],
    }
    cbom = build_cbom(sources)
    assert len(cbom) == 1


def test_build_cbom_empty_sources_returns_empty_list():
    cbom = build_cbom({})
    assert cbom == []
