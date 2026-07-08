import os
import jwt
from typing import Any, Dict, Optional
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel
import yaml

app = FastAPI(
    title="CNDP Compliance Checklist Skill",
    description="Data protection compliance assistant for Morocco's Law 09-08 and CNDP guidelines",
    version="1.0.0"
)

# JWT verification configuration
JWT_SECRET = os.getenv("JWT_SECRET", "default_secret")

def verify_token(x_internal_auth: Optional[str] = Header(None)) -> Dict[str, Any]:
    # In production, verify the token if JWT_SECRET is configured
    if not x_internal_auth:
        # For development / local testing, allow bypassing if secret is default or not strictly required
        if os.getenv("REQUIRE_JWT", "false").lower() == "true":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="X-Internal-Auth header is missing"
            )
        return {"status": "unverified_dev_mode"}
    
    try:
        payload = jwt.decode(x_internal_auth, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.PyJWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {str(e)}"
        )

# --- Static CNDP Knowledge Base ---
LAW_ARTICLES = [
    {
        "id": "Article 4",
        "title": "Consent Requirement",
        "description": "Processing of personal data is only permitted if the data subject has given their unambiguous consent. Exceptions include execution of a contract, legal obligation, or legitimate interest.",
        "category": "Consent",
        "keywords": ["consent", "unambiguous", "autorisation", "accord"]
    },
    {
        "id": "Article 5",
        "title": "Right to Information",
        "description": "Data controllers must provide data subjects with: identity of the controller, purposes of processing, recipients of the data, whether answers are mandatory/optional, and the existence of rights to access, rectification, and opposition.",
        "category": "Information",
        "keywords": ["information", "right to information", "rights", "mention", "identity"]
    },
    {
        "id": "Article 7",
        "title": "Right of Access",
        "description": "Every data subject has the right to obtain from the data controller confirmation as to whether or not data relating to them is being processed, and details of such processing.",
        "category": "Rights",
        "keywords": ["access", "right of access", "details", "consultation"]
    },
    {
        "id": "Article 8",
        "title": "Right to Rectification",
        "description": "Data subjects can request the rectification, completion, updating, locking, or erasure of personal data that is incomplete, inaccurate, or outdated.",
        "category": "Rights",
        "keywords": ["rectification", "correction", "update", "erasure", "deletion"]
    },
    {
        "id": "Article 9",
        "title": "Right to Object",
        "description": "Data subjects have the right to object, on legitimate grounds, to the processing of data relating to them. They can object to marketing processing without justification.",
        "category": "Rights",
        "keywords": ["opposition", "object", "marketing", "refuse", "opt-out"]
    },
    {
        "id": "Article 12",
        "title": "Prior Declaration",
        "description": "Processing of personal data not subject to prior authorization must be declared to the CNDP prior to its implementation (Standard notification).",
        "category": "Formalities",
        "keywords": ["declaration", "notification", "standard", "formalite"]
    },
    {
        "id": "Article 21 & 22",
        "title": "Prior Authorization",
        "description": "Prior CNDP authorization is required for processing sensitive data (health, genetic, biometrics, national ID card number), processing related to state security, defense, judicial infractions, and the interconnection of registers.",
        "category": "Formalities",
        "keywords": ["authorization", "sensitive", "biometrics", "health", "infraction", "judicial", "cin", "national id"]
    },
    {
        "id": "Article 23",
        "title": "Security and Confidentiality",
        "description": "The data controller must implement technical and organizational measures to protect personal data against destruction, loss, alteration, unauthorized disclosure, or access. Subcontractors must offer similar guarantees under written contract.",
        "category": "Security",
        "keywords": ["security", "confidentiality", "measures", "subcontractor", "processor", "contract"]
    },
    {
        "id": "Article 43 & 44",
        "title": "Cross-Border Transfer",
        "description": "Data transfer to a foreign country is prohibited unless that country ensures an adequate level of protection (Article 43). In other cases, the transfer can be authorized by the CNDP under specific exceptions (Article 44) or using approved contractual clauses.",
        "category": "Transfer",
        "keywords": ["transfer", "abroad", "foreign", "border", "adequate", "protection"]
    }
]

CHECKLIST = {
    "sections": [
        {
            "id": "consent_purpose",
            "title": "1. Purpose and Consent (Articles 4 & 5)",
            "questions": [
                {
                    "id": "q1_1",
                    "text": "Are data subjects informed clearly about the identity of the controller and the explicit purpose of data collection?",
                    "law_ref": "Article 5"
                },
                {
                    "id": "q1_2",
                    "text": "Is explicit, unambiguous consent obtained from individuals before processing their data (unless an exemption applies)?",
                    "law_ref": "Article 4"
                }
            ]
        },
        {
            "id": "cndp_formalities",
            "title": "2. CNDP Formalities (Articles 12, 21, & 22)",
            "questions": [
                {
                    "id": "q2_1",
                    "text": "Have you identified whether your data processing requires a standard Prior Declaration or a strict Prior Authorization?",
                    "law_ref": "Article 12 & 22"
                },
                {
                    "id": "q2_2",
                    "text": "If you process sensitive data (such as health, biometrics, criminal records, or National Identity Card numbers), have you requested CNDP Authorization?",
                    "law_ref": "Article 22"
                }
            ]
        },
        {
            "id": "data_subject_rights",
            "title": "3. Data Subject Rights (Articles 7, 8, & 9)",
            "questions": [
                {
                    "id": "q3_1",
                    "text": "Do you have internal procedures to respond to data access and rectification requests within a reasonable timeframe?",
                    "law_ref": "Article 7 & 8"
                },
                {
                    "id": "q3_2",
                    "text": "Are users able to object to the processing of their data, especially for direct marketing/prospection?",
                    "law_ref": "Article 9"
                }
            ]
        },
        {
            "id": "security_processors",
            "title": "4. Security & Processor Agreements (Article 23)",
            "questions": [
                {
                    "id": "q4_1",
                    "text": "Have technical security measures (encryption, access controls, backups) been documented and implemented?",
                    "law_ref": "Article 23"
                },
                {
                    "id": "q4_2",
                    "text": "Are all subcontractors/processors bound by written contracts enforcing CNDP-level security obligations?",
                    "law_ref": "Article 23"
                }
            ]
        },
        {
            "id": "international_transfers",
            "title": "5. International Data Transfers (Articles 43 & 44)",
            "questions": [
                {
                    "id": "q5_1",
                    "text": "If data is hosted or transferred outside Morocco, have you obtained prior CNDP authorization for international transfer?",
                    "law_ref": "Article 43 & 44"
                }
            ]
        }
    ]
}

# --- Core Container Endpoints ---

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.get("/.well-known/isli-manifest")
def get_manifest():
    manifest_path = os.path.join(os.path.dirname(__file__), "isli-skill.yaml")
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    raise HTTPException(status_code=404, detail="isli-skill.yaml manifest not found")

# --- Tool Endpoints ---

class ProcessingDetails(BaseModel):
    processes_sensitive_data: bool
    transfers_data_abroad: bool
    processes_state_security: Optional[bool] = False
    has_implemented_security_policy: bool
    informed_data_subjects: bool
    has_dpo: Optional[bool] = False

class EvaluateRequest(BaseModel):
    processing_details: ProcessingDetails

class SearchRequest(BaseModel):
    query: str

@app.post("/get-checklist")
def get_checklist(x_internal_auth: Optional[str] = Header(None)):
    # Optional authentication check
    verify_token(x_internal_auth)
    return CHECKLIST

@app.post("/evaluate")
def evaluate_compliance(request: EvaluateRequest, x_internal_auth: Optional[str] = Header(None)):
    verify_token(x_internal_auth)
    
    details = request.processing_details
    risk_level = "Low"
    required_formalities = []
    recommendations = []
    
    # Check formalities requirements
    if details.processes_sensitive_data or details.transfers_data_abroad or details.processes_state_security:
        risk_level = "High"
        if details.processes_sensitive_data:
            required_formalities.append("Prior Authorization (Sensitive Data - Article 22)")
            recommendations.append("Apply for Prior Authorization for sensitive data processing. This requires submitting Form authorization request (Demande d'autorisation) to CNDP.")
        if details.transfers_data_abroad:
            required_formalities.append("Prior Authorization for Cross-Border Transfer (Article 43/44)")
            recommendations.append("Apply for Transfer Authorization. Ensure adequate protection or standard contractual clauses approved by CNDP are in place.")
        if details.processes_state_security:
            required_formalities.append("Prior Authorization or Dahir (Article 21)")
            recommendations.append("Verify if processing is governed by special laws/decrees, and submit an authorization request to CNDP.")
    else:
        # Standard processing
        risk_level = "Medium"
        required_formalities.append("Prior Declaration (Article 12)")
        recommendations.append("Submit a standard Prior Declaration (Déclaration préalable) to the CNDP prior to deploying or launching the system.")
        
    # Check security
    if not details.has_implemented_security_policy:
        recommendations.append("IMMEDIATE ACTION: Define and implement a security policy outlining technical controls (access limits, encryption, logs) as mandated by Article 23.")
    
    # Check data subjects rights & consent
    if not details.informed_data_subjects:
        recommendations.append("ACTION REQUIRED: Setup clear legal notices and privacy policies on all interfaces. Collect explicit consent (opt-in) from users under Articles 4 & 5.")
        
    # Check DPO
    if not details.has_dpo:
        recommendations.append("RECOMMENDED: Appoint a Data Protection Officer (DPO) or compliance manager to oversee CNDP alignment and interact with the regulator.")
        
    status_summary = "Fully Compliant" if (
        details.informed_data_subjects and details.has_implemented_security_policy and details.has_dpo
    ) else "Action Needed"

    return {
        "evaluation": {
            "risk_level": risk_level,
            "status": status_summary,
            "required_formalities": required_formalities,
            "recommendations": recommendations
        }
    }

@app.post("/search-rules")
def search_rules(request: SearchRequest, x_internal_auth: Optional[str] = Header(None)):
    verify_token(x_internal_auth)
    
    query = request.query.lower()
    results = []
    
    for article in LAW_ARTICLES:
        # Search match score based on keywords and description
        match = False
        if query in article["id"].lower() or query in article["title"].lower() or query in article["description"].lower():
            match = True
        else:
            for kw in article["keywords"]:
                if query in kw.lower():
                    match = True
                    break
        
        if match:
            results.append(article)
            
    return {"results": results}
