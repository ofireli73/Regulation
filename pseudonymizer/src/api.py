"""
FastAPI service – internal only (not exposed to internet).
Endpoints are intentionally minimal: pseudonymize + resolve.
"""

from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel, field_validator
import re

from .pseudonymizer import pseudonymize, resolve, PseudonymizationError
from .audit import log_event

app = FastAPI(
    title="Pseudonymization Service",
    docs_url=None,   # disable Swagger UI in production
    redoc_url=None,
)

ID_PATTERN = re.compile(r"^\d{9}$")  # Israeli ת"ז – 9 digits
PSEUDONYM_PATTERN = re.compile(r"^[0-9a-f]{32}$")


class PseudonymizeRequest(BaseModel):
    id: str

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not ID_PATTERN.match(v):
            raise ValueError("Invalid ID format")
        return v


class ResolveRequest(BaseModel):
    pseudonym: str

    @field_validator("pseudonym")
    @classmethod
    def validate_pseudonym(cls, v: str) -> str:
        if not PSEUDONYM_PATTERN.match(v):
            raise ValueError("Invalid pseudonym format")
        return v


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/pseudonymize", status_code=status.HTTP_200_OK)
def api_pseudonymize(body: PseudonymizeRequest, request: Request) -> dict:
    caller = request.client.host if request.client else "unknown"
    try:
        pseudonym = pseudonymize(body.id)
        log_event("pseudonymize", pseudonym, caller, success=True)
        return {"pseudonym": pseudonym}
    except PseudonymizationError as e:
        log_event("pseudonymize", "", caller, success=False, detail=str(e))
        raise HTTPException(status_code=500, detail="Internal error")


@app.post("/resolve", status_code=status.HTTP_200_OK)
def api_resolve(body: ResolveRequest, request: Request) -> dict:
    """
    Resolve is the sensitive operation – restricted to internal callers only.
    Add network-level restriction via Docker/QNAP firewall rules as well.
    """
    caller = request.client.host if request.client else "unknown"
    try:
        real_id = resolve(body.pseudonym)
        log_event("resolve", body.pseudonym, caller, success=real_id is not None)
        if real_id is None:
            raise HTTPException(status_code=404, detail="Not found")
        return {"id": real_id}
    except PseudonymizationError as e:
        log_event("resolve", body.pseudonym, caller, success=False, detail=str(e))
        raise HTTPException(status_code=500, detail="Internal error")
