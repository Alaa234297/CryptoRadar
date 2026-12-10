from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime
import uuid

class AlgorithmProperties(BaseModel):
    primitive: str
    parameterSetIdentifier: str
    classicalSecurityLevel: int
    nistQuantumSecurityLevel: int

class CryptoProperties(BaseModel):
    assetType: str
    oid: Optional[str] = None
    algorithmProperties: Optional[AlgorithmProperties] = None

class Component(BaseModel):
    bom_ref: str = Field(alias="bom-ref")
    type: str = "cryptographic-asset"
    name: str
    cryptoProperties: CryptoProperties
    description: Optional[str] = None

class CycloneDXCBOM(BaseModel):
    bomFormat: str = "CycloneDX"
    specVersion: str = "1.6"
    serialNumber: str = Field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")
    version: int = 1
    components: List[Component] = []
